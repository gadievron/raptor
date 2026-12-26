"""Tests for the generic dispatch framework (dispatch.py + tasks.py)."""

import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# packages/llm_analysis/tests/test_dispatch.py -> repo root
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[3]))

from packages.llm_analysis.dispatch import (
    DispatchTask, DispatchResult, dispatch_task, _format_elapsed,
    _classify_error, _breaker_should_open, _BREAKER_PROVEN_THRESHOLD,
)
from packages.llm_analysis.tasks import (
    AggregationTask, AnalysisTask, ExploitTask, PatchTask, ConsensusTask,
    GroupAnalysisTask, JudgeTask, RetryTask,
)
from packages.llm_analysis.orchestrator import CostTracker


@pytest.fixture(autouse=True)
def _isolated_defense_telemetry(monkeypatch):
    from core.testing.telemetry import pin_defense_telemetry

    pin_defense_telemetry(monkeypatch)


def _make_finding(finding_id, rule_id="sqli", file_path="db.py", start_line=42):
    return {
        "finding_id": finding_id,
        "rule_id": rule_id,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": start_line + 3,
        "level": "error",
        "message": f"Potential {rule_id}",
        "code": "bad()",
        "surrounding_context": "context",
    }


def _make_dispatch_result(exploitable=True, score=0.85, model="test-model"):
    return DispatchResult(
        result={
            "is_true_positive": True,
            "is_exploitable": exploitable,
            "exploitability_score": score,
            "reasoning": "test reasoning",
        },
        cost=0.10, tokens=500, model=model, duration=5.0,
    )


class TestDispatchTask:
    def test_base_class_raises_on_build_prompt(self):
        task = DispatchTask()
        with pytest.raises(NotImplementedError):
            task.build_prompt({})

    def test_select_items_default_returns_all(self):
        task = DispatchTask()
        items = [{"a": 1}, {"b": 2}]
        assert task.select_items(items, {}) == items

    def test_get_models_from_role_resolution(self):
        task = DispatchTask()
        task.model_role = "analysis"
        model = MagicMock()
        resolution = {"analysis_model": model}
        assert task.get_models(resolution) == [model]

    def test_get_models_returns_none_list_when_missing(self):
        task = DispatchTask()
        task.model_role = "analysis"
        assert task.get_models({}) == []

    def test_process_result_adds_metadata(self):
        task = DispatchTask()
        item = {"finding_id": "f-001"}
        dr = _make_dispatch_result()
        processed = task.process_result(item, dr)
        assert processed["cost_usd"] == 0.10
        assert processed["analysed_by"] == "test-model"
        assert processed["duration_seconds"] == 5.0

    def test_process_result_omits_quality_on_happy_path(self):
        # quality defaults to 1.0; happy path must NOT pollute every
        # result dict with a "quality" field. gh #549.
        task = DispatchTask()
        dr = DispatchResult(result={"is_true_positive": True}, quality=1.0)
        out = task.process_result({}, dr)
        assert "quality" not in out

    def test_process_result_surfaces_low_quality(self):
        # The zephrfish-shape case (q=0.08 from cc_dispatch leaves
        # is_true_positive=None): quality must surface in the dict so
        # downstream report consumers can see *why* it's unverdicted.
        task = DispatchTask()
        dr = DispatchResult(result={"is_true_positive": None}, quality=0.08)
        out = task.process_result({}, dr)
        assert out["quality"] == 0.08

    def test_process_result_quality_rounds_to_two_decimals(self):
        # q=0.999 would display as "1.00" if surfaced — that's
        # indistinguishable from the happy path, so the branch must
        # gate on the *rounded* value, not the raw one.
        task = DispatchTask()
        dr = DispatchResult(result={}, quality=0.999)
        out = task.process_result({}, dr)
        assert "quality" not in out

    def test_finalize_default_noop(self):
        task = DispatchTask()
        results = [{"a": 1}]
        assert task.finalize(results, {}) is results


class TestAnalysisTask:
    def test_builds_prompt(self):
        task = AnalysisTask()
        finding = _make_finding("f-001")
        prompt = task.build_prompt(finding)
        assert "sqli" in prompt
        assert "db.py" in prompt

    def test_has_schema(self):
        task = AnalysisTask()
        schema = task.get_schema(_make_finding("f-001"))
        assert "is_exploitable" in schema

    def test_system_prompt(self):
        task = AnalysisTask()
        assert task.get_system_prompt() is not None


    def test_get_models_returns_analysis_models_list(self):
        task = AnalysisTask()
        m1 = MagicMock()
        m2 = MagicMock()
        resolution = {"analysis_models": [m1, m2]}
        assert task.get_models(resolution) == [m1, m2]

    def test_get_models_fallback_to_singular(self):
        task = AnalysisTask()
        m1 = MagicMock()
        resolution = {"analysis_model": m1}
        assert task.get_models(resolution) == [m1]


class TestSelectPrimaryResult:
    """Coverage of FindingAdapter.select_primary, the substrate-backed
    replacement for the legacy _select_primary_result function.

    PR3 Option A migrated /agentic's selection logic to the multi-model
    substrate. Behaviour is preserved: prefer is_exploitable=True, then
    higher _quality, then higher exploitability_score.

    Substrate's select_primary expects valid (non-error) inputs — error
    filtering is the caller's responsibility (in the orchestrator the
    filter happens upstream of this call).
    """

    def _select(self, results):
        from packages.llm_analysis.finding_adapter import FindingAdapter
        return FindingAdapter().select_primary(results)

    def test_prefers_exploitable(self):
        r1 = {"is_exploitable": False, "exploitability_score": 0.9, "analysed_by": "m1"}
        r2 = {"is_exploitable": True, "exploitability_score": 0.5, "analysed_by": "m2"}
        assert self._select([r1, r2])["analysed_by"] == "m2"

    def test_prefers_higher_quality(self):
        r1 = {"is_exploitable": True, "_quality": 0.5, "analysed_by": "m1"}
        r2 = {"is_exploitable": True, "_quality": 0.9, "analysed_by": "m2"}
        assert self._select([r1, r2])["analysed_by"] == "m2"

    def test_prefers_higher_score_on_tie(self):
        r1 = {"is_exploitable": True, "_quality": 1.0, "exploitability_score": 0.7, "analysed_by": "m1"}
        r2 = {"is_exploitable": True, "_quality": 1.0, "exploitability_score": 0.9, "analysed_by": "m2"}
        assert self._select([r1, r2])["analysed_by"] == "m2"

    def test_single_result(self):
        r1 = {"is_exploitable": True, "analysed_by": "m1"}
        result = self._select([r1])
        assert result["analysed_by"] == "m1"


class TestExploitTask:
    def test_selects_only_exploitable(self):
        task = ExploitTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"is_exploitable": True},
            "f-002": {"is_exploitable": False},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-001"

    def test_skips_findings_with_existing_exploit(self):
        task = ExploitTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"is_exploitable": True, "exploit_code": "# already generated"},
            "f-002": {"is_exploitable": True},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-002"

    def test_no_schema_freeform(self):
        task = ExploitTask()
        assert task.get_schema(_make_finding("f-001")) is None

    def test_budget_cutoff(self):
        assert ExploitTask.budget_cutoff == 0.85

    def test_finalize_attaches_exploit_code(self):
        task = ExploitTask()
        prior = {"f-001": {"is_exploitable": True}}
        results = [{"finding_id": "f-001", "content": "import requests\n..."}]
        task.finalize(results, prior)
        assert prior["f-001"]["exploit_code"] == "import requests\n..."
        assert prior["f-001"]["has_exploit"] is True

    def test_finalize_skips_errors(self):
        task = ExploitTask()
        prior = {"f-001": {"is_exploitable": True}}
        results = [{"finding_id": "f-001", "error": "timeout"}]
        task.finalize(results, prior)
        assert "exploit_code" not in prior["f-001"]

    def test_finalize_skips_empty_content(self):
        task = ExploitTask()
        prior = {"f-001": {"is_exploitable": True}}
        results = [{"finding_id": "f-001", "content": ""}]
        task.finalize(results, prior)
        assert "exploit_code" not in prior["f-001"]


class TestPatchTask:
    def test_selects_only_exploitable(self):
        task = PatchTask()
        findings = [_make_finding("f-001")]
        prior = {"f-001": {"is_exploitable": False}}
        assert task.select_items(findings, prior) == []

    def test_skips_findings_with_existing_patch(self):
        task = PatchTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"is_exploitable": True, "patch_code": "# already generated"},
            "f-002": {"is_exploitable": True},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-002"

    def test_finalize_attaches_patch_code(self):
        task = PatchTask()
        prior = {"f-001": {"is_exploitable": True}}
        results = [{"finding_id": "f-001", "content": "def safe_query(...):\n..."}]
        task.finalize(results, prior)
        assert prior["f-001"]["patch_code"] == "def safe_query(...):\n..."
        assert prior["f-001"]["has_patch"] is True

    def test_finalize_skips_errors(self):
        task = PatchTask()
        prior = {"f-001": {"is_exploitable": True}}
        results = [{"finding_id": "f-001", "error": "LLM exploded"}]
        task.finalize(results, prior)
        assert "patch_code" not in prior["f-001"]


class TestConsensusTask:
    def test_gets_consensus_models(self):
        task = ConsensusTask()
        m1 = MagicMock()
        m2 = MagicMock()
        resolution = {"consensus_models": [m1, m2]}
        assert task.get_models(resolution) == [m1, m2]

    def test_selects_successfully_analysed(self):
        task = ConsensusTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"is_exploitable": True},
            "f-002": {"error": "failed"},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-001"

    def test_finalize_single_consensus_dispute_takes_conservative_max(self):
        # batch 337 — 1-vote dispute takes the conservative max
        # (exploitable if EITHER voter says so), matching
        # CrossFamilyCheckTask. Pre-fix this test asserted the
        # primary verdict was preserved silently — that behaviour
        # buried real findings the consensus model surfaced.
        task = ConsensusTask()
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gemini",
             "reasoning": "yes"}
        ]
        prior = {"f-001": {"is_exploitable": False, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        assert prior["f-001"]["is_exploitable"] is True  # conservative-max
        assert prior["f-001"]["consensus"] == "disputed"

    def test_finalize_single_consensus_primary_exploitable_preserved(self):
        task = ConsensusTask()
        # Primary says exploitable, consensus says not — primary preserved, disputed
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "gemini",
             "reasoning": "no"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        assert prior["f-001"]["is_exploitable"] is True
        assert prior["f-001"]["consensus"] == "disputed"

    def test_finalize_agreed(self):
        task = ConsensusTask()
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gemini",
             "reasoning": "yes"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        assert prior["f-001"]["consensus"] == "agreed"

    def test_finalize_multi_consensus_majority_wins(self):
        task = ConsensusTask()
        # 2 consensus models + primary: 2 exploitable vs 1 not → majority wins
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gemini",
             "reasoning": "yes"},
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "mistral",
             "reasoning": "no"},
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        # 2 of 3 say exploitable → majority = True
        assert prior["f-001"]["is_exploitable"] is True
        assert prior["f-001"]["consensus"] == "disputed"

    def test_finalize_multi_consensus_majority_not_exploitable(self):
        task = ConsensusTask()
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "gemini",
             "reasoning": "no"},
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "mistral",
             "reasoning": "no"},
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        # 2 of 3 say not exploitable → majority = False
        assert prior["f-001"]["is_exploitable"] is False
        assert prior["f-001"]["consensus"] == "disputed"

    def test_includes_false_positives_for_consensus(self):
        # batch 361 — ConsensusTask now considers FP-flagged
        # findings too so the consensus model can flag
        # primary's hallucinated dismissals (false negatives
        # in the safe direction). Pre-fix the
        # `if not r.get("is_true_positive", True)` skip
        # silently dropped them. Errors and cross-family-agreed
        # are still skipped; only the FP filter is removed.
        task = ConsensusTask()
        findings = [_make_finding("f-001"), _make_finding("f-002"), _make_finding("f-003")]
        prior = {
            "f-001": {"is_exploitable": True, "is_true_positive": True},
            "f-002": {"is_exploitable": False, "is_true_positive": False},
            "f-003": {"error": "failed"},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 2
        assert {s["finding_id"] for s in selected} == {"f-001", "f-002"}


    def test_skips_cross_family_agreed(self):
        task = ConsensusTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"is_exploitable": True, "cross_family_agreed": True},
            "f-002": {"is_exploitable": True},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-002"

    def test_consensus_reasoning_in_output(self):
        task = ConsensusTask()
        consensus_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gemini",
             "reasoning": "consensus reasoning text"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(consensus_results, prior)
        analyses = prior["f-001"]["consensus_analyses"]
        assert len(analyses) == 1
        assert analyses[0]["reasoning"] == "consensus reasoning text"


class TestGroupAnalysisTask:
    def test_selects_groups_of_two_plus(self):
        task = GroupAnalysisTask()
        groups = [
            {"group_id": "G-001", "finding_ids": ["f-001", "f-002"]},
            {"group_id": "G-002", "finding_ids": ["f-003"]},
        ]
        selected = task.select_items(groups, {})
        assert len(selected) == 1
        assert selected[0]["group_id"] == "G-001"

    def test_builds_prompt_with_results(self):
        results = {
            "f-001": {"is_exploitable": True, "exploitability_score": 0.9,
                       "reasoning": "injectable"},
            "f-002": {"is_exploitable": False, "reasoning": "parameterised"},
        }
        task = GroupAnalysisTask(results_by_id=results)
        group = {"group_id": "G-001", "criterion": "rule_id",
                 "criterion_value": "sqli", "finding_ids": ["f-001", "f-002"]}
        # Post anti-prompt-injection migration: prior LLM reasoning lands in the
        # user message (untrusted block); task instructions ("root cause", etc.)
        # land in the system message.
        prompt = task.build_prompt(group)
        system = task.get_system_prompt()
        assert "injectable" in prompt
        assert "parameterised" in prompt
        assert "root cause" in system.lower()

    def test_item_id_is_group_id(self):
        task = GroupAnalysisTask()
        assert task.get_item_id({"group_id": "G-001"}) == "G-001"


class TestDispatchTaskIntegration:
    def test_dispatch_with_mock_fn(self):
        """Full dispatch_task with a mock dispatch_fn."""
        findings = [_make_finding("f-001"), _make_finding("f-002")]

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=True, score=0.9)

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={},  # No models — dispatch_task uses [None]
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=2,
        )

        assert len(results) == 2
        assert all(r.get("is_exploitable") for r in results)
        assert all(r.get("cost_usd") == 0.10 for r in results)
        assert all(r.get("analysed_by") == "test-model" for r in results)

    def test_dispatch_feeds_cost_tracker(self):
        """dispatch_task feeds per-item costs to CostTracker."""
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        ct = CostTracker(max_cost=10.0)

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=True, score=0.9)

        dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=ct,
            max_parallel=2,
        )

        assert ct.total_cost == 0.20  # 2 findings * $0.10 each
        summary = ct.get_summary()
        assert "test-model" in summary["cost_by_model"]

    def test_progress_line_escapes_hostile_display(self, capsys):
        # The progress line's display derives from the scanned
        # (hostile) repo's file names and prints straight to the
        # operator TTY — a raw ESC would allow ANSI/OSC injection
        # (title changes, log-line forgery) mid-run.
        hostile = _make_finding(
            "f-001", file_path="src/\x1b]0;pwned\x07evil.py",
        )

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=True, score=0.9)

        dispatch_task(
            task=AnalysisTask(),
            items=[hostile],
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        out = capsys.readouterr().out
        assert "\x1b" not in out
        assert "evil.py" in out  # content survives, escaped

    def test_progress_line_reports_abstention_not_verdict(self, capsys):
        # A schema-nulled is_exploitable is an abstention. The
        # progress line must say so — "not exploitable" would show
        # the operator a definitive ruling nobody made.
        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=None, score=None)

        dispatch_task(
            task=AnalysisTask(),
            items=[_make_finding("f-001")],
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        out = capsys.readouterr().out
        assert "no verdict" in out
        assert "not exploitable" not in out

    def test_progress_line_explicit_false_still_definitive(self, capsys):
        # Two-direction: an explicit False keeps its ruling.
        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=False, score=0.0)

        dispatch_task(
            task=AnalysisTask(),
            items=[_make_finding("f-001")],
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        out = capsys.readouterr().out
        assert "not exploitable" in out

    def test_failure_line_escapes_llm_derived_error(self, capsys):
        # External-LLM errors can embed response excerpts — the
        # FAILED progress line must escape them (the CC path
        # pre-escapes; this is the chokepoint for everything else).
        findings = [_make_finding("f-001")]

        def failing_fn(prompt, schema, system_prompt, temperature, model):
            raise RuntimeError("response said \x1b[2J\x1b[H wipe")

        dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=failing_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        out = capsys.readouterr().out
        assert "FAILED" in out
        assert "\x1b" not in out

    def test_dispatch_handles_errors(self):
        """dispatch_task handles exceptions gracefully."""
        findings = [_make_finding("f-001")]

        def failing_fn(prompt, schema, system_prompt, temperature, model):
            raise RuntimeError("LLM exploded")

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=failing_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )

        assert len(results) == 1
        assert "error" in results[0]

    def test_dispatch_auth_abort(self):
        """Auth error aborts remaining dispatches."""
        findings = [_make_finding("f-001"), _make_finding("f-002"), _make_finding("f-003")]

        def auth_fail_fn(prompt, schema, system_prompt, temperature, model):
            raise RuntimeError("Error 401 Unauthorized")

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=auth_fail_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )

        # All should have errors (dispatched or aborted)
        assert all("error" in r for r in results)

    def test_dispatch_consecutive_failure_abort(self):
        """3 consecutive failures with no successes aborts remaining."""
        findings = [_make_finding(f"f-{i:03d}") for i in range(6)]

        def failing_fn(prompt, schema, system_prompt, temperature, model):
            raise RuntimeError("Structured generation failed")

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=failing_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,  # Sequential to ensure consecutive
        )

        # Should abort after 3, remaining get aborted error
        assert all("error" in r for r in results)
        assert len(results) == 6  # All accounted for (3 dispatched + 3 aborted)

    def test_dispatch_no_abort_when_some_succeed(self):
        """Failures after successes don't trigger consecutive abort."""
        findings = [_make_finding("f-001"), _make_finding("f-002"),
                    _make_finding("f-003"), _make_finding("f-004")]
        call_count = [0]

        def mixed_fn(prompt, schema, system_prompt, temperature, model):
            call_count[0] += 1
            if call_count[0] == 1:
                return _make_dispatch_result()  # First succeeds
            raise RuntimeError("Failed")

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mixed_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )

        # All 4 should be dispatched (1 success resets consecutive counter)
        assert len(results) == 4
        successes = [r for r in results if "error" not in r]
        assert len(successes) >= 1

    def test_dispatch_budget_skip(self):
        """Budget pre-check skips the phase."""
        findings = [_make_finding("f-001")]
        ct = CostTracker(max_cost=10.0)
        ct.add_cost("test", 9.0)  # 90% spent

        results = dispatch_task(
            task=ExploitTask(),  # budget_cutoff = 0.85
            items=findings,
            dispatch_fn=lambda *a: _make_dispatch_result(),
            role_resolution={},
            prior_results={"f-001": {"is_exploitable": True}},
            cost_tracker=ct,
            max_parallel=1,
        )

        assert results == []  # Skipped due to budget

    def test_prefilter_short_circuits_skip_dispatch_fn(self):
        """When ``prefilter_fn`` returns a result for an item the
        dispatch_fn must NOT be called for it. The result becomes the
        work item's result with cost=0/tokens=0 — the saving."""
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        sc_dict = {
            "is_true_positive": False, "is_exploitable": False,
            "exploitability_score": 0.0,
            "reasoning": "Fast-tier prefilter classified as false positive: x",
        }
        dispatch_calls = []

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            dispatch_calls.append(prompt)
            return _make_dispatch_result(exploitable=True, score=0.9)

        # Short-circuit f-001, fall through f-002.
        def prefilter_fn(it):
            if it["finding_id"] == "f-001":
                return sc_dict
            return None

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=2,
            prefilter_fn=prefilter_fn,
        )

        assert len(results) == 2
        # f-002 dispatched, f-001 did not.
        assert len(dispatch_calls) == 1
        # The short-circuited result reflects the prefilter dict.
        sc_result = next(r for r in results if r["finding_id"] == "f-001")
        assert sc_result["is_true_positive"] is False
        assert sc_result.get("cost_usd", 0.0) == 0.0

    def test_prefilter_returns_none_runs_dispatch_normally(self):
        """A prefilter that always returns ``None`` is a no-op — every
        finding still hits dispatch_fn."""
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        dispatch_calls = []

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            dispatch_calls.append(prompt)
            return _make_dispatch_result(exploitable=True, score=0.9)

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=2,
            prefilter_fn=lambda _it: None,
        )

        assert len(results) == 2
        assert len(dispatch_calls) == 2


class TestCircuitBreakerEnforcement:
    """A dead model's pre-submitted futures must not keep dispatching."""

    def test_dead_model_futures_short_circuit(self):
        from core.security.prompt_telemetry import defense_telemetry
        defense_telemetry.reset()

        model_a = MagicMock(model_name="model-a")
        model_b = MagicMock(model_name="model-b")
        findings = [_make_finding(f"f-{i:03d}") for i in range(12)]
        a_calls = []

        def _drained_a_failures() -> int:
            models = defense_telemetry.summary()[
                "defense_telemetry"]["models"]
            return models.get("model-a", {}).get("schema_failed", 0)

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            if model is model_a:
                n_prior = len(a_calls)
                a_calls.append(1)
                # Deterministic drain sync (replaces a sleep-won race
                # with a fixed tolerance band, which a starved CI host
                # could lose): block until the drain loop has recorded
                # every PRIOR model-a failure into telemetry, so the
                # dead-set is current before the next worker's
                # dead-check can run. Bounded so a regression fails
                # loudly instead of hanging the suite.
                deadline = time.monotonic() + 10.0
                while (_drained_a_failures() < n_prior
                        and time.monotonic() < deadline):
                    time.sleep(0.002)
                raise RuntimeError("model-a keeps exploding")
            return _make_dispatch_result(
                exploitable=False, score=0.1, model="model-b",
            )

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={"analysis_models": [model_a, model_b]},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,  # sequential: model-a items drain first
        )
        # Read BEFORE the reset: every real model-a dispatch failed
        # and must have been recorded exactly once, and the
        # short-circuited futures must have recorded nothing — a
        # mismatch means the drain lost or misattributed a failure
        # event.
        drained_a = _drained_a_failures()
        defense_telemetry.reset()

        # Without enforcement every one of the 12 model-a futures
        # called dispatch_fn (12 wasted API calls). With it, the
        # breaker's contract is best-effort fast-stop
        # (_ModelCircuitOpen: a future whose model "has since been
        # declared dead" is short-circuited at execution time), so
        # the real-dispatch count is scheduling-dependent, not exact.
        # The worker thread pulls the next pre-submitted future the
        # moment the previous one raises, while the DRAIN loop (main
        # thread) is still recording that failure — with the mock's
        # drain sync holding, the reachable outcomes are:
        #   3 — the third failure's dead-add landed before item 4's
        #       dead-check (worker descheduled between futures);
        #   4 — the common interleaving: exactly one straggler whose
        #       dead-check preceded the third failure's drain;
        #   5 — item 5's dead-check slipped into the gap between the
        #       third failure's telemetry record and its dead-add.
        # Item 6 can never dispatch: its dead-check runs only after
        # item 5's mock observed the FOURTH drained failure, which
        # the drain records strictly after the third failure's
        # dead-add. Asserting the common count exactly (== 4) was a
        # load flake; the open-after-3 threshold itself is pinned
        # deterministically by TestBreakerShouldOpen.
        assert 3 <= len(a_calls) <= 5
        assert drained_a == len(a_calls)

        skipped = [r for r in results
                   if r.get("error_type") == "circuit_breaker"]
        assert len(skipped) == 12 - len(a_calls)
        assert all(r["analysed_by"] == "model-a" for r in skipped)
        assert all("circuit-broken" in r["error"] for r in skipped)

        # Every model-a future is accounted for exactly once: the
        # dispatched ones failed for real, the rest were skipped.
        a_failed = [r for r in results
                    if r.get("analysed_by") == "model-a"
                    and r.get("error_type") != "circuit_breaker"
                    and "error" in r]
        assert len(a_failed) == len(a_calls)

        # The healthy model still analysed every item.
        b_ok = [r for r in results
                if r.get("analysed_by") == "model-b" and "error" not in r]
        assert len(b_ok) == 12

    def test_proven_model_survives_transient_failure_burst(self):
        """A model with prior successes must NOT be circuit-broken by 3
        consecutive transient failures — the breaker requires a model
        that has NEVER succeeded (completed == consec). Losing that
        guard truncated single-model batches on any timeout burst."""
        findings = [_make_finding(f"f-{i:03d}") for i in range(8)]
        call_count = [0]

        def burst_fn(prompt, schema, system_prompt, temperature, model):
            call_count[0] += 1
            # 2 successes, then a 3-failure transient burst, then recover.
            if call_count[0] in (3, 4, 5):
                raise RuntimeError("upstream timeout")
            return _make_dispatch_result()

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=burst_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,  # sequential: makes the burst consecutive
        )

        # Every item dispatched — no abort-fill, no circuit_breaker skips.
        assert call_count[0] == 8
        assert len(results) == 8
        assert not [r for r in results
                    if r.get("error", "").startswith("aborted")]
        assert not [r for r in results
                    if r.get("error_type") == "circuit_breaker"]
        successes = [r for r in results if "error" not in r]
        assert len(successes) == 5

    def test_all_dead_abort_reason_not_mislabelled_as_auth(self):
        """Abort-fill records from the all-models-circuit-broken branch
        used to say "aborted (auth failure)". Since the straggler sweep
        resolves every future that actually RAN, abort-fill rows exist
        only for futures cancelled before dispatch — so the straggler
        holds the worker until the dispatching thread is provably
        parked in the executor join, which is strictly AFTER
        cancel_futures cancelled the queued remainder: exactly two
        cancelled futures, every run."""
        from core.security.prompt_telemetry import defense_telemetry
        defense_telemetry.reset()

        model = MagicMock(model_name="only-model")
        findings = [_make_finding(f"f-{i:03d}") for i in range(6)]
        calls = []
        caller_ident = threading.get_ident()

        def _drained() -> int:
            models = defense_telemetry.summary()[
                "defense_telemetry"]["models"]
            return sum(s["schema_failed"] for s in models.values())

        def _caller_parked_in_executor_join() -> bool:
            # ThreadPoolExecutor.__exit__ -> shutdown(wait=True) ->
            # Thread.join: only that path puts a "join" frame on the
            # dispatching thread's stack (the in-loop abort shutdown
            # passes wait=False and never joins), so this cannot
            # trigger mid-cancellation.
            frame = sys._current_frames().get(caller_ident)
            while frame is not None:
                if frame.f_code.co_name == "join":
                    return True
                frame = frame.f_back
            return False

        def failing_fn(prompt, schema, system_prompt, temperature, m):
            calls.append(1)
            n = len(calls)
            # Deterministic drain sync (cf. the dead-futures test).
            deadline = time.monotonic() + 10.0
            while (_drained() < min(n - 1, 3)
                    and time.monotonic() < deadline):
                time.sleep(0.002)
            if n == 4:
                deadline = time.monotonic() + 10.0
                while (not _caller_parked_in_executor_join()
                        and time.monotonic() < deadline):
                    time.sleep(0.002)
            raise RuntimeError("structured generation failed")

        old_stderr = sys.stderr
        sys.stderr = TestAbortStragglerSweep._DwellStderr(
            old_stderr, calls)
        try:
            results = dispatch_task(
                task=AnalysisTask(),
                items=findings,
                dispatch_fn=failing_fn,
                role_resolution={"analysis_models": [model]},
                prior_results={},
                cost_tracker=CostTracker(0),
                max_parallel=1,
            )
        finally:
            sys.stderr = old_stderr
        defense_telemetry.reset()

        assert len(calls) == 4
        assert len(results) == 6
        assert all("error" in r for r in results)
        aborted = [r for r in results if r["error"].startswith("aborted")]
        assert len(aborted) == 2
        for r in aborted:
            assert "circuit-broken" in r["error"]
            assert "auth" not in r["error"]

    def test_auth_abort_reason_preserved(self):
        """The auth-abort path still labels its abort-fill as auth."""
        findings = [_make_finding(f"f-{i:03d}") for i in range(3)]

        def auth_fail_fn(prompt, schema, system_prompt, temperature, m):
            raise RuntimeError("Error 401 Unauthorized")

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=auth_fail_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )

        aborted = [r for r in results if r.get("error", "").startswith("aborted")]
        for r in aborted:
            assert "auth failure" in r["error"]


class TestBreakerShouldOpen:
    """Deterministic pins for the breaker's open/stay-closed decision.

    The integration tests above exercise the breaker through the
    threaded dispatch path, where the number of real dispatches is
    scheduling-dependent — these pin the threshold semantics exactly,
    with no scheduler in the loop.
    """

    def test_never_succeeded_opens_at_three(self):
        assert _breaker_should_open(consec=3, completed=3)

    def test_two_consecutive_failures_stay_closed(self):
        assert not _breaker_should_open(consec=2, completed=2)

    def test_proven_model_rides_out_short_burst(self):
        # Prior successes (completed > consec) suspend the fast path.
        assert not _breaker_should_open(consec=3, completed=10)
        assert not _breaker_should_open(
            consec=_BREAKER_PROVEN_THRESHOLD - 1, completed=50,
        )

    def test_proven_model_opens_at_proven_threshold(self):
        assert _breaker_should_open(
            consec=_BREAKER_PROVEN_THRESHOLD, completed=50,
        )

    def test_proven_threshold_value_pinned(self):
        # Regression pin for the constant itself — see its
        # both-directions rationale before moving it in either
        # direction.
        assert not _breaker_should_open(consec=9, completed=50)
        assert _breaker_should_open(consec=10, completed=50)


class TestRetryTask:
    def test_selects_low_confidence(self):
        task = RetryTask()
        findings = [_make_finding("f-001"), _make_finding("f-002"), _make_finding("f-003")]
        prior = {
            "f-001": {"exploitability_score": 0.5},   # In range
            "f-002": {"exploitability_score": 0.9},   # Too high
            "f-003": {"exploitability_score": 0.1},   # Too low
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-001"

    def test_selects_boundaries(self):
        """Half-open `[LOW, HIGH)` band.

        Pre-fix both the select band and the decisive check used
        the closed form `LOW <= score <= HIGH`, which made
        score == 0.7 BOTH "selected for retry" AND "decisive
        after retry" — a logical contradiction that produced
        ping-pong retries on edge scores. Half-open resolves the
        overlap: LOW (0.3) is selected; HIGH (0.7) is decisive
        (NOT selected for retry).
        """
        task = RetryTask()
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"exploitability_score": 0.3},   # At LOW boundary — selected
            "f-002": {"exploitability_score": 0.7},   # At HIGH boundary — decisive (NOT selected)
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-001"

    def test_skips_missing_score(self):
        task = RetryTask()
        findings = [_make_finding("f-001")]
        prior = {"f-001": {"is_exploitable": True}}  # No score
        assert task.select_items(findings, prior) == []

    def test_finalize_decisive_replaces(self):
        task = RetryTask()
        prior = {"f-001": {"exploitability_score": 0.5, "reasoning": "old"}}
        results = [{"finding_id": "f-001", "exploitability_score": 0.9, "reasoning": "new"}]
        task.finalize(results, prior)
        assert prior["f-001"]["reasoning"] == "new"
        assert prior["f-001"]["retried"] is True
        assert "low_confidence" not in prior["f-001"]

    def test_finalize_still_ambiguous_flags(self):
        task = RetryTask()
        prior = {"f-001": {"exploitability_score": 0.5, "reasoning": "old"}}
        results = [{"finding_id": "f-001", "exploitability_score": 0.45, "reasoning": "still unsure"}]
        task.finalize(results, prior)
        assert prior["f-001"]["reasoning"] == "old"  # Original kept
        assert prior["f-001"]["retried"] is True
        assert prior["f-001"]["low_confidence"] is True

    def test_finalize_skips_errors(self):
        task = RetryTask()
        prior = {"f-001": {"exploitability_score": 0.5}}
        results = [{"finding_id": "f-001", "error": "timeout"}]
        task.finalize(results, prior)
        assert "retried" not in prior["f-001"]

    def test_inherits_analysis_prompt(self):
        task = RetryTask()
        finding = _make_finding("f-001")
        prompt = task.build_prompt(finding)
        assert "sqli" in prompt  # Inherited from AnalysisTask

    def test_dispatch_integration(self):
        """RetryTask through dispatch_task with mock dispatch_fn."""
        findings = [_make_finding("f-001"), _make_finding("f-002")]
        prior = {
            "f-001": {"exploitability_score": 0.5},
            "f-002": {"exploitability_score": 0.9},
        }

        def mock_fn(prompt, schema, system_prompt, temperature, model):
            return _make_dispatch_result(exploitable=True, score=0.95)

        results = dispatch_task(
            task=RetryTask(),
            items=findings,
            dispatch_fn=mock_fn,
            role_resolution={},
            prior_results=prior,
            cost_tracker=CostTracker(0),
            max_parallel=2,
        )

        # Only f-001 should be retried (f-002 score too high)
        assert len(results) == 1
        # f-001 should be replaced with decisive result
        assert prior["f-001"]["retried"] is True
        assert prior["f-001"]["exploitability_score"] == 0.95


class TestFormatElapsed:
    def test_seconds(self):
        assert _format_elapsed(45) == "45s"

    def test_minutes(self):
        assert _format_elapsed(100) == "1m 40s"

    def test_hours(self):
        assert _format_elapsed(3700) == "1h 1m"


class TestClassifyError:
    """Test error classification for structured reporting."""

    def test_content_filter(self):
        assert _classify_error("Response blocked by content filter") == "blocked"

    def test_safety_block(self):
        assert _classify_error("Gemini blocked response (finish_reason=safety)") == "blocked"

    def test_refusal(self):
        assert _classify_error("Model refused request: I cannot help with exploits") == "blocked"

    def test_auth_error(self):
        assert _classify_error("401 Unauthorized: invalid API key") == "auth"

    def test_quota_error(self):
        assert _classify_error("insufficient_quota: billing limit reached") == "auth"

    def test_timeout(self):
        assert _classify_error("Request timed out after 120s") == "timeout"

    def test_generic_error(self):
        assert _classify_error("JSON parse failed: unexpected token") == "error"

    def test_empty_string(self):
        assert _classify_error("") == "error"


class TestJudgeTask:
    def test_gets_judge_models(self):
        task = JudgeTask()
        m1 = MagicMock()
        resolution = {"judge_models": [m1]}
        assert task.get_models(resolution) == [m1]

    def test_selects_same_as_consensus(self):
        task = JudgeTask()
        findings = [_make_finding("f-001"), _make_finding("f-002"), _make_finding("f-003")]
        prior = {
            "f-001": {"is_exploitable": True},
            "f-002": {"error": "failed"},
            "f-003": {"is_exploitable": True, "cross_family_agreed": True},
        }
        selected = task.select_items(findings, prior)
        assert len(selected) == 1
        assert selected[0]["finding_id"] == "f-001"

    def test_finalize_single_judge_preserves_primary(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gpt-5",
             "reasoning": "looks exploitable"}
        ]
        prior = {"f-001": {"is_exploitable": False, "finding_id": "f-001"}}
        task.finalize(judge_results, prior)
        assert prior["f-001"]["is_exploitable"] is False
        assert prior["f-001"]["judge"] == "disputed"

    def test_finalize_single_judge_agreed(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gpt-5",
             "reasoning": "confirmed"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(judge_results, prior)
        assert prior["f-001"]["is_exploitable"] is True
        assert prior["f-001"]["judge"] == "agreed"

    def test_finalize_multi_judge_majority(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "gpt-5",
             "reasoning": "no"},
            {"finding_id": "f-001", "is_exploitable": False, "analysed_by": "mistral",
             "reasoning": "no"},
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(judge_results, prior)
        assert prior["f-001"]["is_exploitable"] is False
        assert prior["f-001"]["judge"] == "disputed"

    def test_judge_analyses_in_output(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gpt-5",
             "reasoning": "judge reasoning text"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(judge_results, prior)
        analyses = prior["f-001"]["judge_analyses"]
        assert len(analyses) == 1
        assert analyses[0]["reasoning"] == "judge reasoning text"
        assert analyses[0]["model"] == "gpt-5"

    def test_budget_cutoff(self):
        assert JudgeTask.budget_cutoff == 0.75

    def test_builds_prompt_includes_primary_reasoning(self):
        results_by_id = {
            "f-001": {
                "is_exploitable": True,
                "ruling": "validated",
                "reasoning": "SQL injection via user input",
            }
        }
        task = JudgeTask(results_by_id=results_by_id)
        finding = _make_finding("f-001")
        prompt = task.build_prompt(finding)
        assert "SQL injection via user input" in prompt
        assert "is_exploitable=True" in prompt

    def test_prompt_shows_earliest_snapshot_as_primary_verdict(self):
        # A cross-family conservative override ran before the judge:
        # the critique premise must be the analyst's OWN conclusion
        # (the earliest snapshot), never the override — otherwise the
        # judge critiques "is_exploitable=True" above reasoning that
        # argues not-exploitable, and its "agreed" stamp mints
        # corroboration for a verdict no analyst produced.
        results_by_id = {
            "f-001": {
                "is_exploitable": True,  # cross-family override
                "pre_crossfamily_is_exploitable": False,
                "cross_family_disputed": True,
                "ruling": "false_positive",
                "reasoning": "sink is unreachable behind constant guard",
            }
        }
        task = JudgeTask(results_by_id=results_by_id)
        prompt = task.build_prompt(_make_finding("f-001"))
        assert "is_exploitable=False" in prompt

    def test_prompt_prefers_crossfamily_over_consensus_snapshot(self):
        # Both stages snapshotted: the cross-family one is earlier in
        # the pipeline and is the analyst's own verdict.
        results_by_id = {
            "f-001": {
                "is_exploitable": True,
                "pre_crossfamily_is_exploitable": False,
                "pre_consensus_is_exploitable": True,
                "ruling": "false_positive",
                "reasoning": "r",
            }
        }
        task = JudgeTask(results_by_id=results_by_id)
        prompt = task.build_prompt(_make_finding("f-001"))
        assert "is_exploitable=False" in prompt


class TestAggregationTask:
    def test_gets_aggregate_models(self):
        task = AggregationTask()
        m1 = MagicMock()
        resolution = {"aggregate_models": [m1]}
        assert task.get_models(resolution) == [m1]

    def test_builds_prompt_from_payload(self):
        task = AggregationTask()
        payload = {
            "models": ["claude-opus-4-6", "gpt-5"],
            "correlation_summary": {"agreed": 1, "disputed": 0},
            "findings": [{
                "finding_id": "f-001",
                "selected_verdict": {"is_exploitable": True},
                "analyses": [
                    {"model": "claude-opus-4-6", "reasoning": "reachable sink"},
                    {"model": "gpt-5", "reasoning": "user input reaches sink"},
                ],
            }],
        }
        prompt = task.build_prompt(payload)
        assert "f-001" in prompt
        assert "claude-opus-4-6" in prompt
        assert task.get_schema(payload)["required"][0] == "summary"

    def test_item_id_is_stable(self):
        task = AggregationTask()
        assert task.get_item_id({}) == "aggregate"

    def test_schema_constrains_verdict_and_confidence(self):
        task = AggregationTask()
        schema = task.get_schema({})
        finding_props = schema["properties"]["highest_confidence_findings"]["items"]["properties"]
        assert finding_props["verdict"]["enum"] == ["exploitable", "not_exploitable", "uncertain"]
        assert finding_props["confidence"]["enum"] == ["high", "medium", "low"]


class TestDropHallucinatedFindingIds:
    def test_drops_unknown_ids(self):
        from packages.llm_analysis.orchestrator import _drop_hallucinated_finding_ids
        aggregation = {
            "highest_confidence_findings": [
                {"finding_id": "real-1", "verdict": "exploitable",
                 "confidence": "high", "reason": "ok"},
                {"finding_id": "ghost", "verdict": "exploitable",
                 "confidence": "high", "reason": "made up"},
            ],
            "disputed_findings": [
                {"finding_id": "real-2", "disagreement": "x", "resolution_needed": "y"},
                {"finding_id": "phantom", "disagreement": "x", "resolution_needed": "y"},
            ],
        }
        results_by_id = {"real-1": {}, "real-2": {}}
        _drop_hallucinated_finding_ids(aggregation, results_by_id)
        assert [f["finding_id"] for f in aggregation["highest_confidence_findings"]] == ["real-1"]
        assert [f["finding_id"] for f in aggregation["disputed_findings"]] == ["real-2"]

    def test_keeps_all_when_all_real(self):
        from packages.llm_analysis.orchestrator import _drop_hallucinated_finding_ids
        aggregation = {
            "highest_confidence_findings": [
                {"finding_id": "a", "verdict": "exploitable",
                 "confidence": "high", "reason": "ok"},
            ],
        }
        _drop_hallucinated_finding_ids(aggregation, {"a": {}})
        assert len(aggregation["highest_confidence_findings"]) == 1

    def test_handles_missing_lists(self):
        from packages.llm_analysis.orchestrator import _drop_hallucinated_finding_ids
        aggregation = {"summary": "ok"}
        _drop_hallucinated_finding_ids(aggregation, {})
        assert aggregation == {"summary": "ok"}

    def test_handles_non_dict_items(self):
        from packages.llm_analysis.orchestrator import _drop_hallucinated_finding_ids
        aggregation = {
            "highest_confidence_findings": [
                "not-a-dict",
                {"finding_id": "real", "verdict": "exploitable",
                 "confidence": "high", "reason": "ok"},
            ],
        }
        _drop_hallucinated_finding_ids(aggregation, {"real": {}})
        assert len(aggregation["highest_confidence_findings"]) == 1
        assert aggregation["highest_confidence_findings"][0]["finding_id"] == "real"


class TestJudgeEdgeCases:
    def test_finalize_no_judge_results_for_finding(self):
        """Findings without judge results should be untouched."""
        task = JudgeTask()
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize([], prior)
        assert "judge" not in prior["f-001"]
        assert prior["f-001"]["is_exploitable"] is True

    def test_finalize_skips_error_results(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "error": "model failed"}
        ]
        prior = {"f-001": {"is_exploitable": True, "finding_id": "f-001"}}
        task.finalize(judge_results, prior)
        assert "judge" not in prior["f-001"]

    def test_finalize_skips_error_prior(self):
        task = JudgeTask()
        judge_results = [
            {"finding_id": "f-001", "is_exploitable": True, "analysed_by": "gpt-5",
             "reasoning": "yes"}
        ]
        prior = {"f-001": {"error": "analysis failed"}}
        task.finalize(judge_results, prior)
        assert "judge" not in prior["f-001"]

    def test_select_skips_false_positives(self):
        task = JudgeTask()
        findings = [_make_finding("f-001")]
        prior = {"f-001": {"is_exploitable": False, "is_true_positive": False}}
        assert task.select_items(findings, prior) == []

    def test_select_includes_true_positive_default(self):
        """is_true_positive defaults to True when missing."""
        task = JudgeTask()
        findings = [_make_finding("f-001")]
        prior = {"f-001": {"is_exploitable": True}}
        assert len(task.select_items(findings, prior)) == 1


class TestProviderOf:
    def test_claude_maps_to_anthropic(self):
        from core.security.llm_family import provider_of
        assert provider_of("claude-opus-4-6") == "anthropic"

    def test_gemini_maps_to_gemini(self):
        from core.security.llm_family import provider_of
        assert provider_of("gemini-2.5-pro") == "gemini"

    def test_gpt_maps_to_openai(self):
        from core.security.llm_family import provider_of
        assert provider_of("gpt-5.4") == "openai"

    def test_unknown_returns_empty(self):
        from core.security.llm_family import provider_of
        assert provider_of("some-random-model") == ""

    def test_ollama_prefix(self):
        from core.security.llm_family import provider_of
        assert provider_of("ollama/llama-3") == "ollama"


class TestConfigRoleValidation:
    def test_judge_without_analysis_raises(self):
        from core.llm.config import _validate_model_roles, ConfigError
        m = MagicMock()
        m.role = "judge"
        m.model_name = "gpt-5"
        with pytest.raises(ConfigError, match="Judge.*without.*analysis"):
            _validate_model_roles([m])

    def test_judge_with_analysis_ok(self):
        from core.llm.config import _validate_model_roles
        analysis = MagicMock()
        analysis.role = "analysis"
        analysis.model_name = "gemini"
        judge = MagicMock()
        judge.role = "judge"
        judge.model_name = "gpt-5"
        _validate_model_roles([analysis, judge])

    def test_aggregate_without_analysis_raises(self):
        from core.llm.config import _validate_model_roles, ConfigError
        m = MagicMock()
        m.role = "aggregate"
        m.model_name = "claude-opus-4-6"
        with pytest.raises(ConfigError, match="Aggregate.*without.*analysis"):
            _validate_model_roles([m])

    def test_multiple_aggregate_models_raises(self):
        from core.llm.config import _validate_model_roles, ConfigError
        analysis = MagicMock()
        analysis.role = "analysis"
        analysis.model_name = "gpt-5"
        a1 = MagicMock()
        a1.role = "aggregate"
        a1.model_name = "claude-opus-4-6"
        a2 = MagicMock()
        a2.role = "aggregate"
        a2.model_name = "gpt-5.4"
        with pytest.raises(ConfigError, match="Multiple models with role 'aggregate'"):
            _validate_model_roles([analysis, a1, a2])

    def test_resolve_roles_includes_judge(self):
        from core.llm.config import resolve_model_roles
        analysis = MagicMock()
        analysis.role = "analysis"
        analysis.model_name = "gemini"
        judge = MagicMock()
        judge.role = "judge"
        judge.model_name = "gpt-5"
        result = resolve_model_roles(analysis, [judge])
        assert result["judge_models"] == [judge]
        assert result["analysis_model"] == analysis

    def test_resolve_roles_includes_aggregate(self):
        from core.llm.config import resolve_model_roles
        analysis = MagicMock()
        analysis.role = "analysis"
        analysis.model_name = "gemini"
        aggregate = MagicMock()
        aggregate.role = "aggregate"
        aggregate.model_name = "claude-opus-4-6"
        result = resolve_model_roles(analysis, [aggregate])
        assert result["aggregate_models"] == [aggregate]

    def test_multiple_analysis_models_allowed(self):
        from core.llm.config import _validate_model_roles
        m1 = MagicMock()
        m1.role = "analysis"
        m1.model_name = "gemini"
        m2 = MagicMock()
        m2.role = "analysis"
        m2.model_name = "gpt-5"
        _validate_model_roles([m1, m2])

    def test_resolve_roles_returns_analysis_models_list(self):
        from core.llm.config import resolve_model_roles
        m1 = MagicMock()
        m1.role = "analysis"
        m1.model_name = "gemini"
        m2 = MagicMock()
        m2.role = "analysis"
        m2.model_name = "gpt-5"
        result = resolve_model_roles(m1, [m2])
        assert len(result["analysis_models"]) == 2
        assert result["analysis_model"] == m1


class _StubConfigWithDefaults:
    """Stand-in for LLMConfig that injects config-derived defaults (a
    cross-provider fallback + a role=consensus model) when constructed
    WITHOUT an explicit fallback_models — i.e. what models.json would load.
    Passing fallback_models=[] (the override path) yields no defaults."""

    def __init__(self, primary_model=None, fallback_models=None, **kw):
        from core.llm.config import ModelConfig
        self.primary_model = primary_model
        if fallback_models is None:
            self.fallback_models = [
                ModelConfig(provider="gemini", model_name="gemini-2.5-flash", role="fallback"),
                ModelConfig(provider="anthropic", model_name="claude-haiku-4-5", role="consensus"),
            ]
        else:
            self.fallback_models = list(fallback_models)
        self.specialized_models = {}


class TestBuildLLMConfigFromFlags:
    def test_explicit_anthropic_model_uses_keyless_dispatcher_session(self, monkeypatch):
        from core.llm import config as llm_config
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags

        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/tmp/raptor-dispatcher-test.sock")
        monkeypatch.delenv("RAPTOR_LLM_TOKEN_FD", raising=False)
        monkeypatch.setattr(llm_config, "_get_configured_models", lambda: [])
        assert build_llm_config_from_flags(
            models=["anthropic/claude-opus-5"], auto_detect=False,
        ) is None

        monkeypatch.setenv("RAPTOR_LLM_TOKEN_FD", "7")
        result = build_llm_config_from_flags(
            models=["anthropic/claude-opus-5"], auto_detect=False,
        )
        assert result is not None
        assert result.primary_model.provider == "anthropic"
        assert result.primary_model.api_key is None

    def test_no_flags_no_autodetect_returns_none(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        assert build_llm_config_from_flags(auto_detect=False) is None

    def test_unknown_model_no_key_returns_none(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(models=["no-such-model"], auto_detect=False)
        assert result is None

    def test_role_flags_without_primary_returns_none(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            consensus="gpt-5", auto_detect=False,
        )
        assert result is None

    @patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"})
    def test_single_model_flag(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gemini-2.5-pro"], auto_detect=False,
        )
        assert result is not None
        assert result.primary_model.model_name == "gemini-2.5-pro"

    @patch.dict("os.environ", {"GEMINI_API_KEY": "test-key", "ANTHROPIC_API_KEY": "test-key-2"})
    def test_model_with_role_flags(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gemini-2.5-pro"],
            consensus="claude-sonnet-4-6",
            auto_detect=False,
        )
        assert result is not None
        consensus_models = [m for m in result.fallback_models if m.role == "consensus"]
        assert len(consensus_models) == 1
        assert consensus_models[0].model_name == "claude-sonnet-4-6"

    @patch.dict("os.environ", {"OPENAI_API_KEY": "test-key", "ANTHROPIC_API_KEY": "test-key-2"})
    def test_model_with_aggregate_flag(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gpt-5", "claude-opus-4-6"],
            aggregate="claude-opus-4-6",
            auto_detect=False,
        )
        assert result is not None
        aggregate_models = [m for m in result.fallback_models if m.role == "aggregate"]
        assert len(aggregate_models) == 1
        assert aggregate_models[0].model_name == "claude-opus-4-6"

    @patch.dict("os.environ", {"GEMINI_API_KEY": "test-key", "OPENAI_API_KEY": "test-key-2"})
    def test_multi_model_flags(self):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gemini-2.5-pro", "gpt-5"],
            auto_detect=False,
        )
        assert result is not None
        assert result.primary_model.model_name == "gemini-2.5-pro"
        analysis_models = [m for m in result.fallback_models if m.role == "analysis"]
        assert len(analysis_models) == 1
        assert analysis_models[0].model_name == "gpt-5"

    @patch.dict("os.environ", {"GEMINI_API_KEY": "k1", "OPENAI_API_KEY": "k2", "ANTHROPIC_API_KEY": "k3"})
    def test_three_models_strips_auto_consensus(self):
        """With 3+ analysis models and NO explicit --consensus flag,
        any auto-loaded consensus model from LLMConfig defaults is
        stripped — the analysis trio already provides independent
        opinions, so the auto-default is pure cost.
        """
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gemini-2.5-pro", "gpt-5", "claude-opus-4-6"],
            auto_detect=False,
        )
        assert result is not None
        consensus_models = [m for m in result.fallback_models if m.role == "consensus"]
        assert len(consensus_models) == 0

    @patch.dict("os.environ", {"GEMINI_API_KEY": "k1", "OPENAI_API_KEY": "k2", "ANTHROPIC_API_KEY": "k3", "MISTRAL_API_KEY": "k4"})
    def test_three_models_with_explicit_consensus_is_honored(self):
        """With 3+ analysis models AND an explicit --consensus, honor
        the operator's choice. The consensus role has different prompt
        semantics than analysis (review-this-verdict vs analyse-this-
        finding) and the explicit flag is the operator's signal that
        they want that specific second-opinion shape — distinct from
        having three first-pass analyses.

        Pre-fix behaviour silently dropped the explicit flag with a
        "skipped" note; this test pins the new behaviour where the
        explicit flag wins.
        """
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(
            models=["gemini-2.5-pro", "gpt-5", "claude-opus-4-6"],
            consensus="mistral-large-latest",
            auto_detect=False,
        )
        assert result is not None
        consensus_models = [m for m in result.fallback_models if m.role == "consensus"]
        assert len(consensus_models) == 1
        assert consensus_models[0].model_name == "mistral-large-latest"

    @patch.dict("os.environ", {"OPENAI_API_KEY": "k"})
    def test_explicit_model_suppresses_config_derived_defaults(self):
        """An explicit --model is a general override: config-derived fallback
        / role models (e.g. a cross-provider fallback or a role=consensus
        entry from models.json) must NOT load when --model is set without the
        matching role flag."""
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        with patch("core.llm.config.LLMConfig", _StubConfigWithDefaults):
            result = build_llm_config_from_flags(models=["gpt-5"], auto_detect=False)
        assert result is not None
        assert result.fallback_models == []  # nothing config-derived leaked
        assert all(m.provider != "gemini" for m in result.fallback_models)
        assert all(m.role != "consensus" for m in result.fallback_models)

    def test_unrecognized_model_name_fails_loudly(self, capsys):
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        result = build_llm_config_from_flags(models=["opus-4-8"], auto_detect=False)
        assert result is None
        assert "unrecognized model" in capsys.readouterr().err

    @patch.dict("os.environ", {"OPENAI_API_KEY": "k", "MISTRAL_API_KEY": "k2"})
    def test_explicit_model_composes_with_role_flag_only(self):
        """--model X --consensus Y → only Y as consensus; the config-derived
        consensus + cross-provider fallback are still suppressed."""
        from packages.llm_analysis.orchestrator import build_llm_config_from_flags
        with patch("core.llm.config.LLMConfig", _StubConfigWithDefaults):
            result = build_llm_config_from_flags(
                models=["gpt-5"], consensus="mistral-large-latest", auto_detect=False,
            )
        assert result is not None
        consensus_models = [m for m in result.fallback_models if m.role == "consensus"]
        assert len(consensus_models) == 1
        assert consensus_models[0].model_name == "mistral-large-latest"
        assert all(m.provider != "gemini" for m in result.fallback_models)


# -----------------------------------------------------------------------
# SCA integration tests
# -----------------------------------------------------------------------

def _make_sca_finding(
    finding_id,
    *,
    reachability="likely_called",
    in_kev=False,
    fixed_version="9.0.3",
):
    """Create a minimal SCA finding for task selection tests."""
    return {
        "finding_id": finding_id,
        "rule_id": "sca:vulnerable_dependency",
        "file_path": "requirements.txt",
        "start_line": 5,
        "end_line": 5,
        "level": "warning",
        "message": "Vulnerable dependency",
        "code": 'pytest>=7.0.0',
        "surrounding_context": "",
        "sca": {
            "ecosystem": "PyPI",
            "name": "pytest",
            "version": "7.0.0",
            "fixed_version": fixed_version,
            "reachability": reachability,
            "in_kev": in_kev,
            "declared_in": "requirements.txt",
            "advisory": {
                "id": "GHSA-6w46-j5rx-g56g",
                "aliases": ["CVE-2025-71176"],
                "summary": "pytest has vulnerable tmpdir handling",
            },
        },
    }


class TestExploitTaskSCA:
    """ExploitTask selection of SCA findings for reachability PoC."""

    def test_selects_sca_with_likely_called(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001", reachability="likely_called")]
        selected = task.select_items(findings, {})
        assert len(selected) == 1

    def test_selects_sca_with_imported(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001", reachability="imported")]
        selected = task.select_items(findings, {})
        assert len(selected) == 1

    def test_selects_sca_kev_with_non_reachable(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001", reachability="not_evaluated", in_kev=True)]
        selected = task.select_items(findings, {})
        assert len(selected) == 1

    def test_skips_sca_kev_with_not_reachable(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001", reachability="not_reachable", in_kev=True)]
        selected = task.select_items(findings, {})
        assert len(selected) == 0

    def test_skips_sca_without_reachability_or_kev(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001", reachability="not_evaluated", in_kev=False)]
        selected = task.select_items(findings, {})
        assert len(selected) == 0

    def test_skips_sca_with_existing_exploit(self):
        task = ExploitTask()
        findings = [_make_sca_finding("sca-001")]
        prior = {"sca-001": {"exploit_code": "# already"}}
        selected = task.select_items(findings, prior)
        assert len(selected) == 0

    def test_mixes_source_and_sca_findings(self):
        task = ExploitTask()
        findings = [
            _make_finding("src-001"),
            _make_sca_finding("sca-001", reachability="likely_called"),
        ]
        prior = {"src-001": {"is_exploitable": True}}
        selected = task.select_items(findings, prior)
        assert len(selected) == 2


class TestPatchTaskSCA:
    """PatchTask selection of SCA findings for manifest patches."""

    def test_selects_sca_with_fix_version(self):
        task = PatchTask()
        findings = [_make_sca_finding("sca-001", fixed_version="9.0.3")]
        selected = task.select_items(findings, {})
        assert len(selected) == 1

    def test_skips_sca_without_fix_version(self):
        task = PatchTask()
        findings = [_make_sca_finding("sca-001", fixed_version="")]
        selected = task.select_items(findings, {})
        assert len(selected) == 0

    def test_skips_sca_with_existing_patch(self):
        task = PatchTask()
        findings = [_make_sca_finding("sca-001")]
        prior = {"sca-001": {"patch_code": "# already"}}
        selected = task.select_items(findings, prior)
        assert len(selected) == 0

    def test_sca_hygiene_not_selected(self):
        task = PatchTask()
        finding = _make_sca_finding("sca-001")
        finding["rule_id"] = "sca:hygiene:lockfile_missing"
        selected = task.select_items([finding], {})
        assert len(selected) == 0


class TestScaExploitPrompt:
    """SCA-specific exploit prompt builder."""

    def test_builds_sca_prompt(self):
        from packages.llm_analysis.prompts.exploit import (
            build_exploit_prompt_bundle_from_finding,
        )
        finding = _make_sca_finding("sca-001")
        bundle = build_exploit_prompt_bundle_from_finding(finding)
        user_msg = next(m.content for m in bundle.messages if m.role == "user")
        assert "CVE-2025-71176" in user_msg
        assert "pytest" in user_msg

    def test_routes_source_findings_normally(self):
        from packages.llm_analysis.prompts.exploit import (
            build_exploit_prompt_bundle_from_finding,
        )
        finding = _make_finding("src-001")
        bundle = build_exploit_prompt_bundle_from_finding(finding)
        user_msg = next(m.content for m in bundle.messages if m.role == "user")
        assert "sqli" in user_msg


class TestScaPatchPrompt:
    """SCA-specific patch prompt builder."""

    def test_builds_sca_patch_prompt(self):
        from packages.llm_analysis.prompts.patch import (
            build_patch_prompt_bundle_from_finding,
        )
        finding = _make_sca_finding("sca-001")
        bundle = build_patch_prompt_bundle_from_finding(finding)
        user_msg = next(m.content for m in bundle.messages if m.role == "user")
        assert "9.0.3" in user_msg
        assert "pytest" in user_msg

    def test_routes_source_findings_normally(self):
        from packages.llm_analysis.prompts.patch import (
            build_patch_prompt_bundle_from_finding,
        )
        finding = _make_finding("src-001")
        bundle = build_patch_prompt_bundle_from_finding(finding)
        user_msg = next(m.content for m in bundle.messages if m.role == "user")
        assert "sqli" in user_msg or "db.py" in user_msg


class TestProvenModelBreakerThreshold:
    """Both directions of _BREAKER_PROVEN_THRESHOLD: a proven model
    riding out a sub-threshold burst keeps dispatching, while a proven
    model failing permanently (mid-run credential expiry, provider
    outage) still opens the breaker instead of burning one timeout per
    remaining work item — pre-fix the never-succeeded requirement
    (completed == consec) meant one early success disabled the breaker
    for the whole run."""

    def test_proven_model_sub_threshold_burst_survives(self):
        findings = [_make_finding(f"f-{i:03d}") for i in range(15)]
        call_count = [0]

        def burst_fn(prompt, schema, system_prompt, temperature, model):
            call_count[0] += 1
            # 1 success, a 9-failure burst (threshold - 1), recover.
            if 2 <= call_count[0] <= 10:
                raise RuntimeError("upstream blip")
            return _make_dispatch_result()

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=burst_fn,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        assert call_count[0] == 15          # every item dispatched
        assert not [r for r in results
                    if r.get("error_type") == "circuit_breaker"
                    or str(r.get("error", "")).startswith("aborted")]

    def test_proven_model_permanent_failure_opens_breaker(self):
        from concurrent.futures import ThreadPoolExecutor
        from core.security.prompt_telemetry import defense_telemetry
        defense_telemetry.reset()

        findings = [_make_finding(f"f-{i:03d}") for i in range(30)]
        calls = []
        queue_cancelled = threading.Event()
        abort_deadline = None

        class CancellationExecutor(ThreadPoolExecutor):
            def shutdown(self, wait=True, *, cancel_futures=False):
                super().shutdown(wait=wait, cancel_futures=cancel_futures)
                if cancel_futures:
                    # Publish only after the real executor has cancelled its
                    # queue, so releasing the straggler cannot start more work.
                    queue_cancelled.set()

        def _drained_failures() -> int:
            models = defense_telemetry.summary()[
                "defense_telemetry"]["models"]
            return sum(s["schema_failed"] for s in models.values())

        def dead_after_one(prompt, schema, system_prompt, temperature,
                           model):
            nonlocal abort_deadline
            n_prior_failures = max(0, len(calls) - 1)
            calls.append(1)
            if len(calls) == 1:
                return _make_dispatch_result()
            if n_prior_failures >= _BREAKER_PROVEN_THRESHOLD:
                # This call may have passed the dead-model check before the
                # drain published the breaker. Hold it until queue cancellation
                # completes; telemetry alone precedes that publication.
                if abort_deadline is None:
                    abort_deadline = time.monotonic() + 5.0
                queue_cancelled.wait(max(0.0, abort_deadline - time.monotonic()))
            else:
                deadline = time.monotonic() + 10.0
                while (_drained_failures() < n_prior_failures
                        and time.monotonic() < deadline):
                    time.sleep(0.002)
            raise RuntimeError("credential expired mid-run")

        with patch("packages.llm_analysis.dispatch.ThreadPoolExecutor", CancellationExecutor):
            results = dispatch_task(
                task=AnalysisTask(),
                items=findings,
                dispatch_fn=dead_after_one,
                role_resolution={},
                prior_results={},
                cost_tracker=CostTracker(0),
                max_parallel=1,
            )
        defense_telemetry.reset()

        # One success, the proven threshold, and at most one in-flight
        # straggler. The remaining items must be cancelled or short-circuited.
        assert queue_cancelled.is_set(), "breaker did not cancel queued work"
        assert 1 + _BREAKER_PROVEN_THRESHOLD <= len(calls) <= 2 + _BREAKER_PROVEN_THRESHOLD
        assert len(results) == 30
        broken = [r for r in results
                  if r.get("error_type") == "circuit_breaker"
                  or str(r.get("error", "")).startswith("aborted")]
        assert len(broken) >= 30 - (2 + _BREAKER_PROVEN_THRESHOLD)

    def test_success_resets_consecutive_failure_counter(self):
        """The success branch's ``pm["consec"] = 0`` is what makes the
        streak CONSECUTIVE rather than cumulative: a model alternating
        failure/success accumulates 15 failures over 30 calls but never
        two in a row, so the breaker must never open. Dropping the
        reset would open the circuit at the proven threshold and
        short-circuit the rest of the run for a mostly-healthy model.
        The success direction is schedule-independent (a breaker that
        never opens has no dead-check to race); the drain-sync below
        exists so the mutated code reliably reaches the threshold
        before the run completes."""
        from core.security.prompt_telemetry import defense_telemetry
        defense_telemetry.reset()

        findings = [_make_finding(f"f-{i:03d}") for i in range(30)]
        calls = []

        def _drained_failures() -> int:
            models = defense_telemetry.summary()[
                "defense_telemetry"]["models"]
            return sum(s["schema_failed"] for s in models.values())

        def alternating(prompt, schema, system_prompt, temperature,
                        model):
            calls.append(1)
            n = len(calls)
            # Even-numbered calls fail; call 1 succeeds first so the
            # model is proven (completed > consec forever after).
            n_prior_failures = (n - 1) // 2
            deadline = time.monotonic() + 10.0
            while (_drained_failures() < n_prior_failures
                    and time.monotonic() < deadline):
                time.sleep(0.002)
            if n % 2 == 0:
                raise RuntimeError("intermittent blip")
            return _make_dispatch_result()

        results = dispatch_task(
            task=AnalysisTask(),
            items=findings,
            dispatch_fn=alternating,
            role_resolution={},
            prior_results={},
            cost_tracker=CostTracker(0),
            max_parallel=1,
        )
        defense_telemetry.reset()

        assert len(calls) == 30             # every item dispatched
        assert not [r for r in results
                    if r.get("error_type") == "circuit_breaker"
                    or str(r.get("error", "")).startswith("aborted")]


class TestAbortStragglerSweep:
    """All-models-dead abort with a real straggler in flight: the
    worker's dead-check beat the dead-add, so a REAL API call was made
    — and the executor context-exit (shutdown(wait=True)) joins the
    worker, so by backfill time that future is done-but-undrained. Its
    outcome must be swept: the failure's telemetry event recorded and
    its row carrying the real error (a success carrying its real
    result), never the backfill's "aborted (...)" mislabel."""

    @staticmethod
    def _drained_failures() -> int:
        from core.security.prompt_telemetry import defense_telemetry
        models = defense_telemetry.summary()[
            "defense_telemetry"]["models"]
        return sum(s["schema_failed"] for s in models.values())

    class _DwellStderr:
        """File-like stderr shim that pins the race deterministically:
        the drain thread's breaker-open print runs AFTER the third
        failure's telemetry record and BEFORE the dead-add, so dwelling
        inside that write until the straggler (call 4) has entered
        dispatch_fn guarantees exactly one real straggler. Bounded so a
        regression fails loudly instead of hanging the suite."""

        def __init__(self, inner, calls):
            self._inner = inner
            self._calls = calls

        def write(self, text):
            if "stopping dispatch" in text:
                deadline = time.monotonic() + 10.0
                while (len(self._calls) < 4
                        and time.monotonic() < deadline):
                    time.sleep(0.002)
            return self._inner.write(text)

        def flush(self):
            return self._inner.flush()

    def _run_abort_scenario(self, straggler_outcome):
        """Drive the only model dead in 3 failures with a 4th call in
        flight; ``straggler_outcome(prompt)`` decides how call 4
        completes. Returns (results, calls, drained_failure_count,
        per-model telemetry summary captured before the reset)."""
        from core.security.prompt_telemetry import defense_telemetry
        defense_telemetry.reset()

        model = MagicMock(model_name="only-model")
        findings = [_make_finding(f"f-{i:03d}") for i in range(4)]
        calls = []

        def mock_fn(prompt, schema, system_prompt, temperature, m):
            calls.append(1)
            n = len(calls)
            # Deterministic drain sync (cf. the dead-futures test):
            # block until every PRIOR failure has been drained.
            deadline = time.monotonic() + 10.0
            while (self._drained_failures() < min(n - 1, 3)
                    and time.monotonic() < deadline):
                time.sleep(0.002)
            if n == 4:
                return straggler_outcome(prompt)
            raise RuntimeError("model keeps exploding")

        old_stderr = sys.stderr
        sys.stderr = self._DwellStderr(old_stderr, calls)
        try:
            results = dispatch_task(
                task=AnalysisTask(),
                items=findings,
                dispatch_fn=mock_fn,
                role_resolution={"analysis_models": [model]},
                prior_results={},
                cost_tracker=CostTracker(0),
                max_parallel=1,
            )
        finally:
            sys.stderr = old_stderr

        drained = self._drained_failures()
        telemetry = defense_telemetry.summary()[
            "defense_telemetry"]["models"].get("only-model", {})
        defense_telemetry.reset()
        # The dwell held the dead-add until call 4 had entered, and
        # with 4 items there is no 5th future to race: exactly one
        # real straggler, every run.
        assert len(calls) == 4
        assert len(results) == 4
        return results, calls, drained, telemetry

    def test_abort_straggler_failure_keeps_telemetry_and_real_row(self):
        def _fail(prompt):
            raise RuntimeError("straggler exploded for real")

        results, calls, drained, _ = self._run_abort_scenario(_fail)

        # Every REAL failure recorded exactly once — including the
        # straggler's, which the drain loop's abort break never saw.
        assert drained == 4
        by_id = {r["finding_id"]: r for r in results}
        straggler = by_id["f-003"]
        assert straggler["error"] == "straggler exploded for real"
        assert straggler["error_type"] == "error"
        assert straggler["analysed_by"] == "only-model"

    def test_abort_straggler_success_keeps_real_result(self):
        results, calls, drained, _ = self._run_abort_scenario(
            lambda prompt: _make_dispatch_result())

        assert drained == 3                 # the three real failures
        by_id = {r["finding_id"]: r for r in results}
        straggler = by_id["f-003"]
        # A completed success is a paid-for result: it must ride the
        # results list, not be rewritten as an abort casualty.
        assert "error" not in straggler
        assert straggler["_quality"] == 1.0

    def test_abort_straggler_success_runs_nonce_leak_check(self):
        """A swept success must pass the same nonce-leak check as a
        drained one: the leak flag feeds the defense summary and the
        cross-family recheck's item selection, both of which still
        consume it after an abort — and the recheck skips rows with an
        ``error`` key, so BASE's "aborted" mislabel accidentally
        quarantined a leaking straggler while an unchecked sweep would
        promote it as a valid, unflagged analysis row."""
        def _echo(prompt):
            # Echoing the prompt reflects the envelope — and its nonce.
            return DispatchResult(
                result={
                    "is_true_positive": True,
                    "is_exploitable": True,
                    "exploitability_score": 0.9,
                    "reasoning": "r",
                    "content": prompt,
                },
                cost=0.10, tokens=500, model="only-model", duration=5.0,
            )

        results, calls, drained, telemetry = self._run_abort_scenario(
            _echo)

        by_id = {r["finding_id"]: r for r in results}
        straggler = by_id["f-003"]
        assert "error" not in straggler
        assert straggler.get("_nonce_leaked") is True
        assert telemetry.get("nonce_leaks", 0) == 1
        assert telemetry.get("schema_accepted", 0) == 1
