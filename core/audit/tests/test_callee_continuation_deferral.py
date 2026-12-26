"""A callee pass can defer an unissued contributor without aborting the audit."""

import json
from types import SimpleNamespace

from core.audit import callee_assessment_context, orchestrator as orch
from core.audit.report import generate_report
from core.audit.review_availability import CALLEE_CONTINUATION_DEFERRED


def test_unissued_callee_participant_is_reported_and_not_dispatched(monkeypatch, tmp_path):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    config = orch.OrchestratorConfig(target_path=target, out_dir=out)
    caller = orch.ReviewOutcome(file="unit.py", function="caller", line=1,
                                status="clean", body="reviewed")
    contributor = orch.ReviewOutcome(file="unit.py", function="callee", line=3,
                                     status="suspicious", body="re-reviewed")
    result = orch.OrchestratorResult(outcomes=[caller, contributor])
    monkeypatch.setattr(callee_assessment_context, "snapshot_callee_declarations",
                        lambda *_: {})
    monkeypatch.setattr(callee_assessment_context, "build_callee_assessment_bundle",
                        lambda *a, **k: SimpleNamespace(contributors=(contributor,)))
    from core.audit import knowledge_resume_normal
    runtime = object()
    monkeypatch.setattr(knowledge_resume_normal, "original_normal_runtime",
                        lambda *_: runtime)
    dispatched = []
    monkeypatch.setattr(orch, "_run_callee_continuations",
                        lambda *a, **k: dispatched.append(a) or [])

    orch._requeue_ready_callee_assessments(
        result, config, lambda *a: None, checklist={"files": []},
        context_map=None, fuzz_coverage=None, evidence_index={},
        discovered_evidence=[], start_time=0, runtime=runtime,
    )

    assert dispatched and dispatched[0][3] == []
    assert result.outcomes == [caller, contributor]
    assert result.processing_limitations == [CALLEE_CONTINUATION_DEFERRED]
    events = [json.loads(line) for line in (out / ".audit-log.jsonl").read_text().splitlines()]
    assert any(event.get("action") == "callee_continuation_deferred"
               and event.get("reason") == "original_publication_unavailable"
               for event in events)
    report = generate_report(out, processing_limitations=result.processing_limitations)
    assert report["completeness"]["partial"] is True
    assert CALLEE_CONTINUATION_DEFERRED in report["completeness"]["missing"]
