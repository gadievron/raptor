"""Concrete source resolution keeps audited origins and dependency roots distinct."""

from contextlib import contextmanager

from core.audit.knowledge_requests import KnowledgeOrigin, KnowledgeRequest
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.knowledge_study import _prepare, study_batch
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, OrchestratorResult, StudyQueue
from core.audit.refutation_source import capture_source_identity
from core.audit.study_inputs import StudyInputBindings
from core.concepts.study import run_phase2
from core.concepts.subject_study import StudySubject, StudySubjects
from core.llm.providers import StructuredResponse


@contextmanager
def _legacy_runtime(target, *, study_root=None):
    # Same genuine legacy owner as test_knowledge_runtime::_source_study_case.
    # No native checkpoint/accounting or paid-SDK authority is claimed here.
    config = OrchestratorConfig(target_path=target, out_dir=target / "out",
                                study_root=study_root)
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(target, queue, deadline=float("inf"),
                                    accounting_config=None)
    try:
        yield runtime, config, queue
    finally:
        runtime.close()


def _issue_source_requests(runtime, config, queue, units):
    """Let the original review parser assign IDs, cycles and ownership."""
    calls = []

    class ReviewClient:
        _attempt_admission_protocol = 1
        _call_cost_history = None

        def is_budget_exhausted(self):
            return False

        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            assert kwargs["task_type"] == "audit"
            calls.append(prompt)
            return StructuredResponse(result={
                "status": "suspicious", "body": "Provisional source context needed.",
                "reading_list": [{"subject": "foo_t", "resolution": "identifier",
                                  "context": "construction"}]},
                raw="", cost=0, model="scripted")

    client = ReviewClient()
    config.llm_budget_client = client
    review = runtime.wrap_review(make_review_fn(client, escalate_clean=False))
    for name, start in units:
        review({"file": "unit.py", "function": name, "line_start": start,
                "line_end": start + 1,
                "source": f"def {name}():\n    return foo_t()\n",
                "language": "python"}, config)
    requests = queue.dequeue_batch(timeout=0)
    assert len(calls) == len(requests) == len(units)
    assert {r.origin.function for r in requests} == {name for name, _ in units}
    assert len({r.request_id for r in requests}) == len(requests)
    assert all(r.kind == "target_study" and r.subject == "foo_t" for r in requests)
    return requests


def _observe_jobs(monkeypatch, runtime):
    """Observe actual admissions and completion without replacing their policy."""
    attempts, finished = [], []
    admit = runtime.admit_source_attempt
    finish = runtime.finish_source_job

    def observe_admit(submitted, **kwargs):
        admitted = admit(submitted, **kwargs)
        attempts.append((tuple(r.request_id for r in submitted), admitted))
        return admitted

    def observe_finish(job):
        finish(job)
        finished.append(job)

    monkeypatch.setattr(runtime, "admit_source_attempt", observe_admit)
    monkeypatch.setattr(runtime, "finish_source_job", observe_finish)
    return attempts, finished


def test_separate_study_root_supplies_declaration_and_current_target_origin(tmp_path):
    target, study = tmp_path / "target", tmp_path / "dependency"
    target.mkdir()
    study.mkdir()
    (target / "same.py").write_text("def audit_target():\n    return external_type()\n")
    (study / "same.py").write_text("class external_type:\n    pass\n")
    origin = KnowledgeOrigin("p", "same.py", "audit_target", 1, 2,
                             capture_source_identity(target, "same.py"))
    request = KnowledgeRequest("r", origin, "target_study", "external_type", "construction", "normal", "identifier")
    bindings = StudyInputBindings(target)
    bindings.register_root("study", study)
    with _legacy_runtime(target, study_root=study) as (runtime, config, _):
        plan = _prepare((request,), runtime, config)
        assert not plan.unavailable
        subjects = StudySubjects((StudySubject("r", "external_type", "construction", "identifier", "same.py"),),
            bind_packet=lambda packet: bindings.bind(packet, expected=plan.expected),
            request_items=plan.request_items, material_roots=plan.material_roots, request_context=plan.request_context)
        calls = []

        class Client:
            def generate_structured(self, prompt, schema, **kwargs):
                calls.append(prompt)
                packet = subjects.current_packet()
                assert {m.source_root for m in packet.materials} == {"target", "study"}
                assert {m.file for m in packet.materials} == {"same.py"}
                return {"subject_answers": [{"request_id": "r", "status": "partial",
                    "explanation": "A class; construction behavior is not shown.", "reason": "limited source",
                    "material_ids": [m.material_id for m in packet.materials]}]}

        run_phase2(plan.items, str(study), Client(), subjects=subjects)
        assert len(calls) == 1
        assert "def audit_target" in calls[0] and "class external_type" in calls[0]
        answer = subjects.snapshot()[0]
        assert bindings.admit(answer)[0]
        (target / "same.py").write_text("def audit_target():\n    return other_type()\n")
        assert not bindings.admit(answer)[0]


def test_late_source_change_refuses_actual_attempt_and_finishes_job(tmp_path, monkeypatch):
    from core.audit import orchestrator

    path = tmp_path / "unit.py"
    path.write_text("class foo_t:\n    pass\ndef use():\n    return foo_t()\n")
    calls = []

    class Client:
        _call_cost_history = {}

        def generate_structured(self, *args, **kwargs):
            calls.append(args)
            raise AssertionError("stale input must not reach provider")

    class Throttle:
        @contextmanager
        def acquire_sync(self, **kwargs):
            path.write_text(path.read_text() + "# edit while queued\n")
            yield

    with _legacy_runtime(tmp_path) as (runtime, config, queue):
        requests = _issue_source_requests(runtime, config, queue, (("use", 3),))
        attempts, finished = _observe_jobs(monkeypatch, runtime)
        client = Client()
        config.llm_budget_client = client
        monkeypatch.setattr(orchestrator, "_run_llm_client", lambda config: client)
        result = OrchestratorResult()
        study_batch(requests, runtime, config, result,
                    checklist={}, should_stop=lambda: False, throttle=Throttle())
        assert not calls and not attempts
        assert len(finished) == 1 and runtime._source_jobs == []
        answers = [e["answer"] for e in runtime.events() if e["event"] == "source_answer"]
        assert len(answers) == 1 and answers[0]["producer"] == "pipeline"
        assert answers[0]["request_id"] == requests[0].request_id
        assert answers[0]["reason"] == "study_material_changed"
        assert result.total_cost_usd == 0


def test_qualified_identifier_does_not_fall_back_to_unrelated_method(tmp_path):
    (tmp_path / "unit.py").write_text("class Other:\n    def run(self):\n        pass\ndef caller():\n    pass\n")
    origin = KnowledgeOrigin("p", "unit.py", "caller", 4, 5, capture_source_identity(tmp_path, "unit.py"))
    request = KnowledgeRequest("r", origin, "target_study", "Missing.run", "dispatch", "normal", "identifier")
    with _legacy_runtime(tmp_path) as (runtime, config, _):
        plan = _prepare((request,), runtime, config)
        assert not plan.items
        assert plan.unavailable == {"r": "source_subject_unresolved_in_bounded_scope"}


def test_two_current_declarations_are_explicitly_ambiguous(tmp_path):
    (tmp_path / "unit.py").write_text("def caller():\n    pass\n")
    for name in ("one.py", "two.py"):
        (tmp_path / name).write_text("class foo_t:\n    pass\n")
    origin = KnowledgeOrigin("p", "unit.py", "caller", 1, 2, capture_source_identity(tmp_path, "unit.py"))
    request = KnowledgeRequest("r", origin, "target_study", "foo_t", "construction", "normal", "identifier")
    with _legacy_runtime(tmp_path) as (runtime, config, _):
        plan = _prepare((request,), runtime, config)
        assert not plan.items
        assert plan.unavailable == {"r": "ambiguous_identifier_material"}


def test_real_phase_failure_books_existing_ledger_and_actual_waiters(tmp_path, monkeypatch):
    from core.audit import orchestrator

    (tmp_path / "unit.py").write_text("class foo_t:\n    pass\ndef first():\n    return foo_t()\ndef second():\n    return foo_t()\n")
    booked, calls, unknown = [], [], []

    class Client:
        def __init__(self):
            self._call_cost_history = {}

        def generate_structured(self, prompt, schema, **kwargs):
            calls.append(prompt)
            self._call_cost_history["study"] = (1, 0.25)
            raise RuntimeError("scripted provider failure")

    with _legacy_runtime(tmp_path) as (runtime, config, queue):
        requests = _issue_source_requests(runtime, config, queue, (("first", 3), ("second", 5)))
        attempts, finished = _observe_jobs(monkeypatch, runtime)
        original_unknown = runtime.mark_call_count_unknown

        def observe_unknown(gap, reason="unowned_model_helper"):
            original_unknown(gap, reason)
            unknown.append((gap["file"], gap["name"], gap["line_start"], reason))

        monkeypatch.setattr(runtime, "mark_call_count_unknown", observe_unknown)
        client = Client()
        config.llm_budget_client = client
        monkeypatch.setattr(orchestrator, "_run_llm_client", lambda config: client)
        result = OrchestratorResult()
        record_call = result.cost_tracker.record_call

        def observe_record(*args, **kwargs):
            record_call(*args, **kwargs)
            booked.append((args, kwargs))

        monkeypatch.setattr(result.cost_tracker, "record_call", observe_record)
        study_batch(requests, runtime, config, result, checklist={}, should_stop=lambda: False)
        ids = tuple(r.request_id for r in requests)
        assert attempts == [(ids, True)]
        assert len(calls) == 1
        expected_unknown = {("unit.py", "first", 3, "opaque_study_client_attempts"),
                            ("unit.py", "second", 5, "opaque_study_client_attempts")}
        assert len(unknown) == 2 and set(unknown) == expected_unknown
        actual_unknown = [e for e in runtime.events() if e["event"] == "attempt_count_unknown"]
        assert {(tuple(e["unit"]), e["reason"]) for e in actual_unknown} == {
            (row[:3], row[3]) for row in expected_unknown}
        assert "def first" in calls[0] and "def second" in calls[0]
        answers = [e["answer"] for e in runtime.events() if e["event"] == "source_answer"]
        assert len(answers) == 2 and {a["request_id"] for a in answers} == set(ids)
        assert all(a["status"] == "unavailable" for a in answers)
        assert result.total_cost_usd == 0.25 and booked == [(("study",), {"cost_usd": 0.25})]
        assert result.cost_tracker.phases["study"].calls == 1
        assert result.cost_tracker.phases["study"].cost_usd == 0.25
        assert len(finished) == 1 and runtime._source_jobs == []
