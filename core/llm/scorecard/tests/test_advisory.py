"""Model-selection advisory: the resolved panel surfaces scorecard data.

Regression: the scorecard had 14 live producers but no model-selection
consumer at all — the per-model reliability the framework pays to
collect never reached the operator at the moment models were picked.
The advisory is read-only by contract: it never changes routing.
"""

from pathlib import Path

from core.llm.scorecard.advisory import (
    render_model_selection_advisory,
    summarise_selection,
)
from core.llm.scorecard.scorecard import EventType, ModelScorecard


class _MC:
    """Stand-in for core.llm.config.ModelConfig (duck-typed fields)."""

    def __init__(self, model_name: str, role: str | None = None) -> None:
        self.model_name = model_name
        self.role = role


class _Cfg:
    """Stand-in for LLMConfig with just the advisory-read fields."""

    def __init__(self, path: Path, primary: _MC,
                 fallbacks: list[_MC] | None = None,
                 enabled: bool = True) -> None:
        self.scorecard_path = path
        self.scorecard_enabled = enabled
        self.primary_model = primary
        self.fallback_models = fallbacks or []


def _seed_scorecard(path: Path) -> ModelScorecard:
    sc = ModelScorecard(path, shadow_rate=0.0)
    events = []
    # Correctness-graded history for model-a: 4 correct, 2 incorrect
    # on one audit cell (n=6 ≥ the weakest-class floor).
    for outcome in ["correct"] * 4 + ["incorrect"] * 2:
        events.append({
            "decision_class": "audit:CWE-787",
            "model": "model-a",
            "event_type": EventType.TOOL_EVIDENCE,
            "outcome": outcome,
        })
    # Non-graded event type (schema discipline) must NOT count.
    events.append({
        "decision_class": "_structured",
        "model": "model-a",
        "event_type": EventType.SCHEMA_VALID,
        "outcome": "incorrect",
    })
    sc.record_events(events)
    sc.register_uses([{
        "model": "model-a",
        "decision_class": "_usage",
        "calls": 4,
        "cost_usd": 0.12,
        "latency_ms_sum": 8000,
    }])
    return sc


def test_advisory_surfaces_reliability_and_usage(tmp_path: Path) -> None:
    path = tmp_path / "llm_scorecard.json"
    _seed_scorecard(path)
    cfg = _Cfg(path, _MC("model-a", "analysis"),
               [_MC("model-b", "judge")])

    lines = render_model_selection_advisory(cfg)

    joined = "\n".join(lines)
    assert lines[0].startswith("Scorecard advisory (read-only")
    assert "analysis model-a: 6 graded event(s), 2 incorrect" in joined
    assert "weakest class audit:CWE-787" in joined
    assert "$0.0300/call avg" in joined
    assert "2.0s avg latency" in joined
    # A selected model with no history is named, not dropped.
    assert "judge model-b: no graded history yet" in joined
    # Drill-down pointer uses the libexec route.
    assert "libexec/raptor-llm-scorecard" in joined


def test_advisory_silent_without_sidecar(tmp_path: Path) -> None:
    cfg = _Cfg(tmp_path / "missing.json", _MC("model-a", "analysis"))
    assert render_model_selection_advisory(cfg) == []


def test_advisory_silent_when_disabled(tmp_path: Path) -> None:
    path = tmp_path / "llm_scorecard.json"
    _seed_scorecard(path)
    cfg = _Cfg(path, _MC("model-a", "analysis"), enabled=False)
    assert render_model_selection_advisory(cfg) == []


def test_advisory_silent_when_no_selected_model_has_history(
        tmp_path: Path) -> None:
    path = tmp_path / "llm_scorecard.json"
    _seed_scorecard(path)
    cfg = _Cfg(path, _MC("model-unknown", "analysis"))
    assert render_model_selection_advisory(cfg) == []


def test_summarise_excludes_ungraded_events(tmp_path: Path) -> None:
    path = tmp_path / "llm_scorecard.json"
    sc = _seed_scorecard(path)
    rows = summarise_selection(sc.get_stats(), [("analysis", "model-a")])

    assert len(rows) == 1
    row = rows[0]
    # schema_valid is schema discipline, not verdict correctness.
    assert row["graded_events"] == 6
    assert row["incorrect"] == 2
    assert row["weakest"]["decision_class"] == "audit:CWE-787"
    assert row["weakest"]["n"] == 6
    # Wilson 95% UB on 2/6 incorrect is well above the point estimate.
    assert row["weakest"]["max_miss_pct"] > 33.0
    assert row["cost_per_call"] == 0.03
    assert row["avg_latency_ms"] == 2000.0


def test_summarise_skips_small_cells_for_weakest(tmp_path: Path) -> None:
    """A 1-event cell never becomes the weakest-class callout (its
    Wilson bound is prior noise), but still counts toward totals."""
    path = tmp_path / "llm_scorecard.json"
    sc = ModelScorecard(path, shadow_rate=0.0)
    sc.record_event("audit:CWE-79", "model-a",
                    EventType.TOOL_EVIDENCE, "incorrect")
    rows = summarise_selection(sc.get_stats(), [("analysis", "model-a")])
    assert rows[0]["graded_events"] == 1
    assert rows[0]["weakest"] is None
