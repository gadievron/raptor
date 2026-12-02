"""Ordinary source requests keep the original review producer and route."""

import pytest

from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, StudyQueue
from core.audit.refutation_source import capture_source_identity
from core.llm.providers import StructuredResponse


_SOURCES = (
    ("unit.c", "c", "unsigned f(unsigned value) { return value; }"),
    ("unit.cpp", "cpp", "unsigned f(unsigned value) { return value; }"),
    ("unit.py", "python", "def f(value): return value"),
)


class _ScriptedReviewClient:
    """Replace only the configured review transport, never the producer."""

    _attempt_admission_protocol = 1

    def __init__(self, response):
        self.response = response
        self.calls = []

    def generate_structured(self, prompt, schema, **kwargs):
        assert kwargs.pop("accounting_attempt_admission")() is True
        self.calls.append((prompt, schema, kwargs))
        return StructuredResponse(
            result=self.response(), raw="", cost=0, model="scripted-routing"
        )


def _body(filename):
    return {
        "status": "suspicious",
        "body": "The declaration and language rule need additional context.",
        "reading_list": [{
            "subject": "value",
            "resolution": "identifier",
            "context": "declaration of the input value",
            "request_id": "response-supplied-id",
            "pass_id": "response-supplied-pass",
        }],
        "language_reference_requests": [{
            "topic": "integer arithmetic definedness",
            "entry_id": "c.integer-definedness",
            "source_anchor": {"file": filename, "line": 1},
            "request_id": "response-supplied-id",
        }],
    }


def _review(runtime, client, config, filename, language, source):
    return runtime.wrap_review(make_review_fn(client, escalate_clean=False))({
        "file": filename,
        "function": "f",
        "line_start": 1,
        "line_end": 1,
        "source": source,
        "language": language,
    }, config)


@pytest.mark.parametrize("filename,language,source", _SOURCES)
def test_original_source_review_routes_each_request_to_its_own_channel(
    tmp_path, monkeypatch, filename, language, source
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    (tmp_path / filename).write_text(source + "\n")
    identity = capture_source_identity(tmp_path, filename)
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"))
    config = OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out")
    client = _ScriptedReviewClient(lambda: _body(filename))
    try:
        outcome = _review(runtime, client, config, filename, language, source)
        requests = runtime.requests()
        assert len(client.calls) == 1
        assert client.calls[0][2]["task_type"] == "audit"
        assert [request.kind for request in requests] == [
            "target_study", "language_reference"
        ]
        study, reference = requests
        assert study.origin is reference.origin
        assert study.origin.source_identity == identity
        assert study.origin.file == filename
        assert study.origin.function == "f"
        assert (study.origin.line_start, study.origin.line_end) == (1, 1)
        assert study.origin.pass_id != "response-supplied-pass"
        assert len({request.request_id for request in requests}) == 2
        assert all(request.request_id != "response-supplied-id" for request in requests)
        queued = queue.dequeue_batch(timeout=0)
        assert len(queued) == 1 and queued[0] is study
        answers = [event["answer"] for event in runtime.events()
                   if event["event"] == "reference_answer"]
        assert len(answers) == 1
        assert answers[0]["request_id"] == reference.request_id
        # A local C pack must not become a target-study request or establish
        # C language semantics for another source language.
        if language == "c":
            assert "c.integer-definedness" in {
                entry["entry_id"] for entry in answers[0]["entries"]
            }
            assert answers[0]["status"] == "needs_target_facts"
        else:
            assert answers[0]["entries"] == ()
            assert answers[0]["status"] == "unsupported"
        assert outcome.status == "suspicious"
        assert not outcome.evidence_tool
    finally:
        runtime.close()


def test_original_registration_rejects_invalid_siblings_without_rerouting(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    filename, language, source = _SOURCES[0]
    (tmp_path / filename).write_text(source + "\n")
    body = _body(filename)
    body["reading_list"].append({
        "subject": "does this caller check the bound", "resolution": "concept"
    })
    body["language_reference_requests"].append({
        "topic": "conversion", "source_anchor": {"file": "other.c", "line": 1}
    })
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"))
    client = _ScriptedReviewClient(lambda: body)
    try:
        _review(runtime, client, OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path / "out"
        ), filename, language, source)
        registered, = [event for event in runtime.events()
                       if event["event"] == "requests_registered"]
        assert {(row["field"], row["index"], row["reason"])
                for row in registered["rejected"]} == {
            ("reading_list", 1, "study_requires_subject_not_question"),
            ("language_reference_requests", 1, "anchor_outside_review_material"),
        }
        study, reference = runtime.requests()
        assert study.kind == "target_study" and reference.kind == "language_reference"
        assert queue.dequeue_batch(timeout=0) == [study]
        answers = [event["answer"] for event in runtime.events()
                   if event["event"] == "reference_answer"]
        assert [answer["request_id"] for answer in answers] == [reference.request_id]
        assert len(client.calls) == 1
    finally:
        runtime.close()


def test_source_change_during_original_review_keeps_old_origin_and_stops_study(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    filename, language, source = _SOURCES[0]
    path = tmp_path / filename
    path.write_text(source + "\n")
    original = capture_source_identity(tmp_path, filename)

    def changed_response():
        path.write_text(source + "\n/* changed after the review input was captured */\n")
        return _body(filename)

    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"))
    client = _ScriptedReviewClient(changed_response)
    try:
        outcome = _review(runtime, client, OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path / "out"
        ), filename, language, source)
        requests = runtime.requests()
        assert len(requests) == 2
        assert all(request.origin.source_identity == original for request in requests)
        assert capture_source_identity(tmp_path, filename) != original
        assert queue.dequeue_batch(timeout=0) == []
        study, = [request for request in requests if request.kind == "target_study"]
        assert any(
            event["event"] == "study_deferred"
            and event.get("request_id") == study.request_id
            and event.get("reason") == "source_changed_during_review"
            for event in runtime.events()
        )
        assert len(client.calls) == 1
        assert not outcome.evidence_tool
    finally:
        runtime.close()


def test_separate_original_invocations_do_not_share_source_or_request_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"))
    config = OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out")
    clients = []
    try:
        for filename, language, source in _SOURCES[:2]:
            (tmp_path / filename).write_text(source + "\n")
            client = _ScriptedReviewClient(lambda filename=filename: _body(filename))
            clients.append(client)
            _review(runtime, client, config, filename, language, source)
        requests = runtime.requests()
        assert len(requests) == 4
        assert len({request.request_id for request in requests}) == 4
        assert len({request.origin.pass_id for request in requests}) == 2
        assert {request.origin.file for request in requests} == {"unit.c", "unit.cpp"}
        for request in requests:
            assert request.origin.source_identity == capture_source_identity(
                tmp_path, request.origin.file
            )
        queued = queue.dequeue_batch(timeout=0)
        expected = [request for request in requests if request.kind == "target_study"]
        assert queued == expected
        assert all(left is right for left, right in zip(queued, expected, strict=True))
        assert [len(client.calls) for client in clients] == [1, 1]
    finally:
        runtime.close()


def test_identical_request_text_keeps_target_and_reference_channels_distinct(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    filename, language, source = _SOURCES[0]
    (tmp_path / filename).write_text(source + "\n")
    text = "integer arithmetic definedness"
    body = _body(filename)
    body["reading_list"] = [{
        "subject": text, "resolution": "concept", "context": "target-specific use"
    }]
    body["language_reference_requests"][0]["topic"] = text
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"))
    client = _ScriptedReviewClient(lambda: body)
    try:
        _review(runtime, client, OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path / "out"
        ), filename, language, source)
        study, reference = runtime.requests()
        assert study.subject == reference.subject == text
        assert study.kind == "target_study" and reference.kind == "language_reference"
        assert study.origin is reference.origin
        assert study.request_id != reference.request_id
        queued = queue.dequeue_batch(timeout=0)
        assert len(queued) == 1 and queued[0] is study
        answers = [event["answer"] for event in runtime.events()
                   if event["event"] == "reference_answer"]
        assert len(answers) == 1 and answers[0]["request_id"] == reference.request_id
        assert "c.integer-definedness" in {
            entry["entry_id"] for entry in answers[0]["entries"]
        }
        assert not any(event["event"] == "request_duplicate" for event in runtime.events())
        assert len(client.calls) == 1
    finally:
        runtime.close()
