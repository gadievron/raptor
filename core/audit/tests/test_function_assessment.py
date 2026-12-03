"""Actual completed review → gates/resolution → shadow assessment comparison."""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from core.audit import orchestrator as orch
from core.audit.findings_export import export_findings, write_graded_findings
from core.audit.function_assessment import compare_function_assessments
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.pipeline import ReviewMode
from core.audit.shared_state import SharedState
from core.audit.tests.test_llm_review import FakeStructuredResponse
from core.llm.config import ModelConfig
from core.llm.providers import _dict_schema_to_pydantic


@pytest.fixture
def captured(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    from core.sage import hooks
    monkeypatch.setattr(hooks, "_get_client", lambda: None)
    root, out = tmp_path / "target", tmp_path / "run"
    root.mkdir()
    out.mkdir()
    source = "void copy_payload(char *dst, const char *src, unsigned n) { memcpy(dst, src, n); }\n"
    (root / "copy.c").write_text(source)
    config = orch.OrchestratorConfig(root, out, immediate_verify=False)
    config.prefilter = False
    config.max_refinements = 0
    config.sage_recall = False
    config.propagate_constraints = False
    config.sweep_validate_findings = False
    monkeypatch.setattr(orch, "_correlated_mech_detector_tool", lambda *a: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda *a: [])
    monkeypatch.setattr(orch, "_get_llm_client", lambda *a: None)
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **kw: outcome)
    monkeypatch.setattr(orch, "_has_mechanical_corroboration", lambda *a, **kw: False)
    calls = []
    last = {}
    def forbidden(*a, **kw):
        pytest.fail("assessment comparison reached an analysis engine/provider")
    monkeypatch.setattr(orch, "_run_tool_chain", forbidden)
    runtime = AuditKnowledgeRuntime(root, orch.StudyQueue(), deadline=float("inf"))
    def run(status="finding"):
        concern = "Copy length is not checked against the destination extent." if status in {"finding", "suspicious"} else ""
        class ScriptedDecode:
            _attempt_admission_protocol = 1
            config = SimpleNamespace(config_for_model=lambda name: ModelConfig(provider="anthropic", model_name=name))
            def supports_prompt_caching_for(self):
                return True
            def generate_structured(self, prompt, schema, **kwargs):
                assert kwargs.pop("accounting_attempt_admission")() is True
                payload = {"status": status, "body": "Owned source review; destination extent is not established.",
                           "hypothesis": concern, "hypotheses": [], "cwe": "CWE-120",
                           "counter_hypothesis": "", "counter_direction": "refutes_vuln",
                           # This default response asks for no additional material.
                           # Preserve explicit malformed request controls elsewhere.
                           "reading_list": [], "language_reference_requests": [],
                           "verdict_rationale": "A model assessment, with no mechanical verification."}
                parsed = _dict_schema_to_pydantic(schema).model_validate(payload).model_dump()
                calls.append(status)
                return FakeStructuredResponse(result=parsed, cost=0)
        reviewer = make_review_fn(ScriptedDecode(), task_type="audit", model_name="scripted-local",
                                  mode=ReviewMode.SECURITY, out_dir=out, escalate_clean=False)
        item = {"kind": "function", "name": "copy_payload", "line_start": 1, "line_end": 1, "sloc": 1}
        shared = SharedState(checklist={"files": [{"path": "copy.c", "items": [item]}]})
        outcome = orch.review_one_function({"file": "copy.c", **item, "pinned": True}, shared,
            config, reviewer, orch.OrchestratorResult(), knowledge_runtime=runtime)
        assert outcome.line == 1 and outcome.review_input_scope is not None
        assert outcome.review_input_scope.assessment is not None
        last["reviewer"] = reviewer
        last["context"] = {"file": "copy.c", "function": "copy_payload", "line_start": 1,
                           "line_end": 1, "language": "c", "source": source}
        return outcome
    return SimpleNamespace(root=root, out=out, config=config, runtime=runtime, run=run, calls=calls, last=last)


def resolve(c, outcome):
    result = orch.OrchestratorResult(outcomes=[outcome], suspicious=int(outcome.status == "suspicious"),
                                     clean=int(outcome.status == "clean"))
    orch._resolve_gate_demoted(result, c.config, available_tools={"joern": True})
    return result.outcomes[0]


def test_real_producer_gates_resolver_export_compare_reasoned_concern_without_activation(captured):
    c = captured
    initial = c.run()
    assert initial.status == "suspicious" and "G2" in initial.body
    final = resolve(c, initial)
    assert final.status == "dark"
    before = deepcopy((final.status, final.review_result, final.evidence_tool))
    exported = export_findings([final], assessment_target=c.root)
    row, = exported["assessment_policy_comparison"]["assessments"]
    assert row["legacy_status"] == "dark" and row["proposed_status"] == "suspicious", row
    assert row["review_status"] == "finding" and row["assurance"] == "reasoned_review_only"
    assert row["comparison"] == "different" and row["authoritative"] is False
    assert exported["findings"][0]["status"] == "dark"
    assert exported["findings"][0]["verification_tier"] != "confirmed"
    write_graded_findings(exported, c.out)
    saved = json.loads((c.out / "findings-graded.json").read_text())
    assert saved["assessment_policy_comparison"] == exported["assessment_policy_comparison"]
    assert saved["stats"]["dark"] == 1
    assert (final.status, final.review_result, final.evidence_tool) == before
    assert c.calls == ["finding"]


def test_completed_clean_remains_reasoned_clean_without_universal_safety(captured):
    outcome = captured.run("clean")
    assert outcome.status == "clean"
    record, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert record["proposed_status"] == "clean" and record["basis"] == "model_judgment"
    assert record["assurance"] == "reasoned_review_only"
    assert "whole-function safety" in record["limitation"]


def test_stale_source_withholds_assessment_proposal(captured):
    outcome = captured.run()
    path = captured.root / "copy.c"
    path.write_text(path.read_text() + "/* changed */\n")
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None and row["reason"] == "review_source_changed"


def test_saved_history_cannot_restore_live_decision(captured):
    outcome = captured.run()
    outcome.review_input_scope = None
    outcome.review_result = json.loads(json.dumps(outcome.review_result))
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None and row["reason"] == "live_source_scope_unavailable"


def test_changed_hypothesis_cannot_borrow_original_review(captured):
    outcome = captured.run()
    outcome.hypothesis = "A new unrelated theory"
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None
    assert row["reason"] == "completed_reviewer_decision_unavailable_or_changed"


def test_mixed_review_history_cannot_select_old_contributor(captured):
    from core.audit.review_claims import merge_history
    first, second = captured.run(), captured.run()
    first.review_result["review_claims"] = merge_history(first.review_result["review_claims"],
                                                        second.review_result["review_claims"])
    row, = compare_function_assessments([first], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None
    assert row["reason"] == "single_completed_reviewer_decision_unavailable"


def test_duplicate_occurrences_have_no_latest_writer_winner(captured):
    outcomes = [captured.run(), captured.run()]
    left = compare_function_assessments(outcomes, target_root=captured.root)
    right = compare_function_assessments(list(reversed(outcomes)), target_root=captured.root)
    assert all(row["proposed_status"] is None and row["reason"] == "ambiguous_publication_occurrence"
               for row in left["assessments"] + right["assessments"])


def test_machine_raised_concern_does_not_borrow_clean_model_decision(captured):
    outcome = captured.run("clean")
    raised = replace(outcome, status="suspicious", hypothesis="Machine-generated lead")
    row, = compare_function_assessments([raised], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None


def test_conditionals_and_forged_legacy_receipts_cannot_grant_assessment_authority(captured):
    outcome = captured.run()
    outcome.review_input_scope = None
    outcome.evidence_tool = "conditional:confirmed"
    outcome.review_result["assessment_policy_comparison"] = {"proposed_status": "finding", "authoritative": True}
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None and row["authoritative"] is False


@pytest.mark.parametrize("field,value", [("file", "other.c"), ("function", "other"),
                                        ("source_identity", None)])
def test_same_pass_attempt_cannot_capture_or_compare_wrong_origin(captured, field, value):
    from core.audit.function_assessment import capture_completed_assessment
    outcome = captured.run()
    scope = outcome.review_input_scope
    decision = scope.assessment
    wrong = replace(scope.origin, **{field: value})
    assert capture_completed_assessment(outcome, origin=wrong, attempt_id=decision.attempt_id) is None
    history = outcome.review_result["review_claims"]
    # A saved origin edit cannot acquire the live scope's immutable decision.
    history["review"]["origin"][field] = value
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None


def test_existing_exact_scoped_refutation_stays_clean_without_new_negative_authority(captured):
    from core.audit.verification_results import ToolChainResult
    from core.audit.refutation_source import capture_source_identity
    outcome = captured.run()
    check = ToolChainResult(file=outcome.file, function=outcome.function, line_start=outcome.line,
        hypothesis=outcome.hypothesis, source_identity=capture_source_identity(captured.root, outcome.file))
    check.observe("semgrep", "refuted", "query-bound", "owned scripted scoped refutation")
    assert orch._retain_claim_refutation(outcome, check, captured.config,
                                        hypothesis=outcome.hypothesis, phase="test")
    outcome.semantic_confidence = "medium"
    final = resolve(captured, outcome)
    assert final.status == "clean" and final.clean_basis == "gate_resolved"
    row, = compare_function_assessments([final], target_root=captured.root)["assessments"]
    assert row["proposed_status"] == "clean" and row["basis"] == "enumerated_claims_refuted"
    assert row["assurance"] == "existing_scoped_refutation"
    (captured.root / "copy.c").write_text("/* changed */\n")
    row, = compare_function_assessments([final], target_root=captured.root)["assessments"]
    assert row["proposed_status"] is None


def test_final_shared_barrier_withdraws_decision_changed_by_later_read(captured, monkeypatch):
    from core.audit.review_input_scope import ReviewInputScope
    outcome = captured.run()
    original = ReviewInputScope.current
    calls = []
    def current(scope, target_root):
        calls.append(True)
        if len(calls) == 2:
            path = captured.root / "copy.c"
            path.write_text(path.read_text() + "/* changed at final barrier */\n")
        return original(scope, target_root)
    monkeypatch.setattr(ReviewInputScope, "current", current)
    row, = compare_function_assessments([outcome], target_root=captured.root)["assessments"]
    assert calls == [True, True]
    assert row["proposed_status"] is None and row["reason"] == "review_source_changed_during_comparison"



def test_real_reserved_continuation_retains_its_own_completed_decision(captured):
    from core.audit.late_joern_continuation import LateJoernContinuations
    first = captured.run()
    context = dict(captured.last["context"], mechanical_evidence="Owned scoped observation; no security proof.")
    owner = LateJoernContinuations(captured.runtime, captured.last["reviewer"], admission=lambda: True)
    try:
        fresh = owner.dispatch(0, context, captured.config)
        fresh.line = 1  # continuation caller owns the same inventoried coordinates
        reservation = owner.reservation(0)
        assert reservation is not None and owner.can_publish(0)
        original = fresh.review_input_scope.assessment
        assert original is not None and original.origin.pass_id != first.review_input_scope.origin.pass_id
        captured.runtime.bind_review_input_scope(fresh)
        assert fresh.review_input_scope.assessment is original
        assert fresh.review_input_scope.origin == original.origin
        row, = compare_function_assessments([fresh], target_root=captured.root)["assessments"]
        # Fresh model finding may still await existing G2; this comparison never
        # supplies finding authority. Mark the legacy demotion as its caller does.
        assert row["reason"] == "stronger_finding_policy_not_migrated"
        demoted = replace(fresh, status="dark")
        row, = compare_function_assessments([demoted], target_root=captured.root)["assessments"]
        assert row["proposed_status"] == "suspicious" and row["pass_id"] == original.origin.pass_id
        assert owner.complete(0, fresh.status)
    finally:
        owner.close()
    assert captured.calls == ["finding", "finding"]
