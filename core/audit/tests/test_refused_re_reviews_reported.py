"""The report names a follow-up review that was refused or failed, not only the log."""
import json
import time
from unittest.mock import MagicMock

import pytest

from core.audit import orchestrator as orch, review_availability as availability
from core.audit.report import generate_report
from core.audit.tests.test_disagreement_continuation import actual  # noqa: F401 (fixture)
from core.audit.tests.test_live_sink_pipeline import setup_pipeline
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.wallclock import wall_deadline

pytestmark = pytest.mark.fresh_process(whole_file=True)

def refuse(ctx, cfg):
    raise ValueError("late_joern_continuation_deferred")


def _report_of(result, out):
    return generate_report(out, processing_limitations=list(result.processing_limitations))["completeness"]


def _assert_reported(result, out):
    assert result.processing_limitations.count(availability.RE_REVIEW_INCOMPLETE) == 1
    completeness = _report_of(result, out)
    assert availability.RE_REVIEW_INCOMPLETE in completeness["missing"]
    assert completeness["partial"] is True


def joern_pass(monkeypatch, tmp_path, reviewer):
    monkeypatch.setattr(orch, "_build_context", lambda *a, **k: {
        "file": "a.c", "function": "f", "source": "int f(void) { return 0; }", "line_start": 1})
    monkeypatch.setattr(orch, "_commit_outcome", lambda *a, **k: None)
    prior = orch.ReviewOutcome(file="a.c", function="f", status="clean", body="first")
    result = orch.OrchestratorResult(outcomes=[prior], clean=1)
    record = MagicMock()
    record.all_joern_flows.return_value = [{"flow": "x"}]
    orch._re_review_joern_enriched(
        result, orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path, sweep_validate_findings=False),
        reviewer, checklist={"files": []}, context_map=None, fuzz_coverage=None,
        evidence_index={"a.c:f": record}, sarif_cache=None, entry_points=set(),
        gaps_before_joern=[{"file": "a.c", "name": "f", "line_start": 1}],
        start_time=time.monotonic(), on_progress=None)
    return result, prior


def test_a_refused_joern_re_review_is_reported(monkeypatch, tmp_path):
    result, prior = joern_pass(monkeypatch, tmp_path, refuse)
    assert result.outcomes == [prior]
    _assert_reported(result, tmp_path)


def test_a_completed_joern_re_review_is_not(monkeypatch, tmp_path):
    result, _ = joern_pass(monkeypatch, tmp_path, lambda ctx, cfg: orch.ReviewOutcome(
        file="a.c", function="f", status="clean", body="second"))
    assert result.processing_limitations == []


def test_a_refused_disagreement_re_review_is_reported(actual):  # noqa: F811
    _, cfg, runtime, _, result, prior, _, run = actual
    run(refuse)
    assert result.outcomes[0] is prior and not runtime._active
    _assert_reported(result, cfg.out_dir)


def test_a_disagreement_re_review_without_a_runtime_is_reported_too(actual, monkeypatch):  # noqa: F811
    _, cfg, _, _, result, prior, checklist, run = actual
    disagreements = run.__closure__[[*run.__code__.co_freevars].index("disagreement")].cell_contents
    orch._re_review_disagreements([disagreements], result, cfg, refuse, checklist, None, {}, 0, None)
    assert result.outcomes[0] is prior
    _assert_reported(result, cfg.out_dir)


@pytest.mark.slow
@pytest.mark.fresh_process
def test_a_refused_live_sink_re_review_is_reported(tmp_path, monkeypatch):
    config = setup_pipeline(tmp_path, monkeypatch)
    calls = []

    def review(ctx, cfg):
        calls.append(ctx["function"])
        return orch.ReviewOutcome(file=ctx["file"], function=ctx["function"], line=ctx["line_start"],
                                  status="clean", body="Initial assessment")

    with isolated_audit_shutdown(orch), wall_deadline(60, code_bound_s=float("inf"), what="live-sink audit"):
        result = orch.run_orchestrator(config, review)
    # The runtime itself refuses the second dispatch to a plain callback.
    assert calls == ["caller"]
    assert result.outcomes[0].body == "Initial assessment"
    _assert_reported(result, config.out_dir)


@pytest.mark.parametrize("name", [
    "CALLEE_FOLLOW_UP_OMITTED", "CALLEE_FOLLOW_UP_INTERRUPTED", "CALL_GRAPH_MISSING", "AUDIT_HISTORY_INCOMPLETE",
    "SIGNING_KEY_KEPT_BUSY", "DEEPEN_INCOMPLETE", "DEEPEN_UNSUPPORTED", "RE_REVIEW_INCOMPLETE",
    "SYNTHESIS_DEFERRED", "PROMOTION_UNAVAILABLE", "REFERENCE_PACKET_UNAVAILABLE",
    "CONTINUATION_UNSUPPORTED"])
def test_the_report_shows_every_fixed_limitation(tmp_path, name):
    text = getattr(availability, name)
    completeness = generate_report(tmp_path, processing_limitations=[text])["completeness"]
    assert text in completeness["missing"] and completeness["partial"] is True
    assert "free text" not in json.dumps(generate_report(tmp_path, processing_limitations=["free text"]))
