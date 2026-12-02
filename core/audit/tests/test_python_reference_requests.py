"""Python reference requests reach owned continuation prompts without source fiction."""

from dataclasses import replace
from time import monotonic

import pytest

from core.audit import knowledge_study, reference_inputs
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.context import format_context_for_prompt
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, OrchestratorResult, StudyQueue
from core.audit.knowledge_context import reference_delivery, reference_sections
from core.language_reference import ReferenceContext, lookup
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


QUESTIONS = {
    "reading_list": [
        {"subject": "sqlite3.cursor.execute", "resolution": "identifier", "context": "API argument binding"},
        {"subject": "SQL injection via string concatenation", "resolution": "concept", "context": "SQL structure and data"},
        {"subject": "pathlib.Path path traversal", "resolution": "concept", "context": "Path containment"},
    ],
    "language_reference_requests": [
        {"topic": "Python string concatenation and f-strings in SQL context"},
        {"topic": "sqlite3 parameterized queries (placeholders)"},
    ],
}


def source_case(tmp_path):
    source = "def query(name):\n    return name\n"
    (tmp_path / "unit.py").write_text(source)
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"), window=0)
    ctx = {"file": "unit.py", "function": "query", "line_start": 1, "line_end": 2,
           "source": source, "language": "python"}
    config = OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out",
                                automatic_witnesses=False)
    runtime._register(runtime._origin(ctx), ctx, QUESTIONS)
    return runtime, queue, ctx, config




@pytest.mark.parametrize("topic,entry", [
    ("sqlite3.cursor.execute", "python.sqlite3-parameters"),
    ("SQL injection via string concatenation", "python.sqlite3-parameters"),
    ("pathlib.Path path traversal", "python.pathlib-joining"),
    ("Python string concatenation and f-strings in SQL context", "python.string-composition"),
    ("sqlite3 parameterized queries (placeholders)", "python.sqlite3-parameters"),
])
def test_reviewed_python_topics_keep_conditions_and_unknown_target_facts(topic, entry):
    answer = lookup("owned", topic, ReferenceContext("python"))
    assert entry in {e.entry_id for e in answer.entries}
    assert answer.status in {"needs_target_facts", "ambiguous"}
    assert answer.missing_facts == ("language edition",)
    assert all(e.conditions and e.required_target_facts and e.citations for e in answer.entries)


def test_python_reference_contents_constrain_reuse_and_prompt_omission(tmp_path, monkeypatch):
    from core.language_reference import python_library
    answer = lookup("owned", "sqlite3 parameters", ReferenceContext("python"))
    manifest = reference_inputs.reference_inputs_from_delivery(
        reference_delivery((answer,), reference_sections((answer,))), (answer,))
    assert reference_inputs.reference_inputs_current(manifest)
    monkeypatch.setattr(python_library, "ENTRIES", tuple(
        replace(e, rule=e.rule + " Changed reviewed condition.") if e.entry_id == "python.sqlite3-parameters" else e
        for e in python_library.ENTRIES))
    assert not reference_inputs.reference_inputs_current(manifest)
    ctx = {"file": "unit.py", "function": "query", "line_start": 1,
           "source": "def query(name): return name", "language_reference_answers": (answer,)}
    full = format_context_for_prompt(ctx, budget_limit=100_000)
    assert all(e.render_core() in full for e in answer.entries)
    assert ctx["language_reference_delivery"][0]["delivered"]
    prompt = format_context_for_prompt(ctx, budget_limit=100)
    assert all(e.rule not in prompt and e.citations[0] not in prompt for e in answer.entries)
    assert not ctx["language_reference_delivery"][0]["delivered"]


@pytest.mark.parametrize("change", ["changed-source", "unqualified-identifier", "unknown-concept"])
def test_target_study_never_becomes_reference_reading(tmp_path, change):
    runtime, queue, ctx, config = source_case(tmp_path)
    try:
        if change == "changed-source":
            (tmp_path / "unit.py").write_text("def query(name): return 'changed'\n")
        else:
            # A separate genuine question rather than replacing registered ownership.
            runtime.close()
            runtime = AuditKnowledgeRuntime(tmp_path, queue := StudyQueue(), deadline=float("inf"), window=0)
            row = {"subject": "execute" if change == "unqualified-identifier" else "unrecognised frobnicator",
                   "resolution": "identifier" if change == "unqualified-identifier" else "concept"}
            runtime._register(runtime._origin(ctx), ctx, {"reading_list": [row]})
        requests = queue.dequeue_batch(timeout=0)
        knowledge_study.study_batch(requests, runtime, config, OrchestratorResult(),
                                    checklist={"files": [{"path": "unit.py"}]}, should_stop=lambda: False)
        assert not any(e["event"] == "reference_fallback_registered" for e in runtime.events())
        assert len(runtime.requests()) == (5 if change == "changed-source" else 1)
    finally:
        runtime.close()


def test_unknown_language_topic_and_entry_remain_unsupported():
    assert not lookup("r", "quux frobnicator", ReferenceContext("python")).entries
    assert not lookup("r", "sqlite3", ReferenceContext("python"), entry_id="python.invented").entries
    assert not lookup("r", "sqlite3 parameters", ReferenceContext("binary")).entries


@pytest.mark.parametrize("change_source", [False, True])
def test_actual_parser_routes_five_questions_without_inventing_target_answers(sdk_clients, tmp_path, change_source):
    """Original native factory/accounting and HTTPX SDK fixture, no paid transport."""
    import json
    schema = {"type": "object", "properties": {
        "status": {"type": "string", "enum": ["clean"]}, "body": {"type": "string"},
        "reading_list": {"type": "array", "items": {"type": "object", "properties": {
            "subject": {"type": "string"}, "context": {"type": "string"},
            "resolution": {"type": "string", "enum": ["identifier", "concept"]}},
            "required": ["subject", "context"], "additionalProperties": False}},
        "language_reference_requests": {"type": "array", "items": {"type": "object", "properties": {
            "topic": {"type": "string"}}, "required": ["topic"], "additionalProperties": False}},
    }, "required": ["status", "body", "reading_list", "language_reference_requests"],
        "additionalProperties": False}
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        responses = []

        def transform(response):
            first = not responses
            payload = {"status": "clean", "body": "Provisional reference-informed review",
                       "reading_list": QUESTIONS["reading_list"] if first else [],
                       "language_reference_requests": QUESTIONS["language_reference_requests"] if first else []}
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            responses.append(payload)
            return response

        bundle.state["transform"] = transform
        selected = runtime.wrap_primary_source_review(make_review_fn(
            bundle.client, system_prompt="Review the actual source; references are context only.",
            schema=schema, escalate_clean=False))
        gap = {"file": "unit.py", "name": "caller", "line_start": 3}
        runtime.wrap_unit(lambda _: selected(ctx, config))(gap)
        requests = tuple(r for r in runtime.requests() if r.kind == "target_study")
        assert len(requests) == 3 and len(bundle.state["requests"]) == 1
        knowledge_study.study_batch(requests, runtime, config, OrchestratorResult(),
                                    checklist={"files": [{"path": "unit.py"}]}, should_stop=lambda: False)
        assert len(bundle.state["requests"]) == 1  # Unresolved source used no model call.
        reservation, = runtime.ready_continuations(admission=lambda: True, now=monotonic() + 20)
        assert runtime.can_publish(reservation)
        if change_source:
            (runtime.target_root / "unit.py").write_text("def caller(): return 'changed'\n")
            assert not runtime.can_publish(reservation)
            assert not runtime.enrich_context(ctx, reservation)
            assert len(bundle.state["requests"]) == 1
            assert not ctx.get("language_reference_delivery")
            return
        assert runtime.enrich_context(ctx, reservation)
        assert len(reservation.packet.references) == 2
        assert len(runtime.requests()) == 5
        events = runtime.events()
        assert not any(e["event"] == "reference_fallback_registered" for e in events)
        answers = [e["answer"] for e in events if e["event"] == "source_answer"]
        assert len(answers) == 3 and all(a["status"] == "unavailable" and not a["materials"] for a in answers)
        reasons = {a["request_id"]: a["reason"] for a in answers}
        assert reasons == {r.request_id: (
            "source_subject_unresolved_in_bounded_scope" if r.resolution == "identifier"
            else "source_concept_documentation_unavailable") for r in requests}
        references = reservation.packet.references
        assert all(a.entries and a.pack_version == "python-library-2" for a in references)
        assert all(not a.correspondence_ids for a in references)
        original_handler = bundle.state["handler"]

        def observe_continuation(request):
            original_handler(request)
            body = json.loads(request.content)
            user = "\n".join(m["content"] for m in body["messages"] if m["role"] == "user")
            assert "conditional Python 3 rules" in user and "conditional C11 rules" not in user
            assert all(e.render_core() in user for a in references for e in a.entries)

        bundle.state["handler"] = observe_continuation
        result = runtime.wrap_unit(lambda _: selected(ctx, config))(gap)
        assert len(bundle.state["requests"]) == 2 and len(responses) == 2
        receipts = result.review_result["language_reference_delivery"]
        assert {row["request_id"] for row in receipts if row["delivered"]} == {a.request_id for a in references}
        manifest = result.review_result["review_claims"]["reference_inputs"]
        assert manifest["complete"] and reference_inputs.reference_inputs_current(manifest)
        assert not result.evidence_tool and not result.review_result.get("immediate_verified")
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.config.max_cost_per_scan == 0.12
        assert bundle.client.config.max_tokens_per_scan == 10000


def test_native_resume_fingerprint_tracks_python_pack_without_guessing_target_version(
        sdk_clients, tmp_path, monkeypatch):
    from core.audit.knowledge_resume_normal import current_normal_checkpoint_context
    from core.language_reference import python_library

    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        before = current_normal_checkpoint_context(
            runtime, config, files=("unit.py",), deadline_monotonic=monotonic() + 10)
        monkeypatch.setattr(python_library, "PACK_VERSION", "python-library-reviewed-successor")
        after = current_normal_checkpoint_context(
            runtime, config, files=("unit.py",), deadline_monotonic=monotonic() + 10)
        assert before["source_fingerprint"] == after["source_fingerprint"]
        assert before["configuration_fingerprint"] == after["configuration_fingerprint"]
        assert before["dependency_fingerprints"]["reference_pack"] != after["dependency_fingerprints"]["reference_pack"]
        assert bundle.state["requests"] == []


@pytest.mark.parametrize("context,entry", [
    (ReferenceContext("python", "python2"), "python.sqlite3-parameters"),
    (ReferenceContext("c"), "python.sqlite3-parameters"),
    (ReferenceContext("python"), "c.integer-definedness"),
    (ReferenceContext("binary"), "python.sqlite3-parameters"),
])
def test_explicit_language_edition_and_entry_never_fall_back(context, entry):
    answer = lookup("r", "sqlite3 parameters", context, entry_id=entry)
    assert answer.status == "unsupported" and not answer.entries
    assert answer.selection_kind == "entry_id"
    assert answer.pack_version == {"python": "python-library-2", "c": "c-integers-2"}.get(context.language, "")


def test_python_pack_version_invalidates_delivered_content(monkeypatch):
    from core.language_reference import python_library
    answer = lookup("r", "sqlite3 parameters", ReferenceContext("python"))
    manifest = reference_inputs.reference_inputs_from_delivery(
        reference_delivery((answer,), reference_sections((answer,))), (answer,))
    assert reference_inputs.reference_inputs_current(manifest)
    monkeypatch.setattr(python_library, "PACK_VERSION", "python-library-reviewed-successor")
    assert not reference_inputs.reference_inputs_current(manifest)
    newer = lookup("s", "sqlite3 parameters", ReferenceContext("python"))
    assert newer.entries == answer.entries and newer.pack_version != answer.pack_version
    assert newer.status == "needs_target_facts" and newer.missing_facts == ("language edition",)
