"""Read-only model-selection advisory over recorded scorecard data.

The framework records per-(model, decision_class) reliability on every
run (14 producers across /agentic, /audit, /validate, web, cve lanes),
but model selection is CLI/models.json-driven. This module surfaces
what the scorecard already knows about the models a run just selected
— at the moment the panel is resolved, before any spend.

Advisory by contract: nothing here changes which model is picked.
Routing stays exactly as configured; the advisory names the weakest
recorded decision class per selected model (Wilson 95% upper bound on
the incorrect-rate, correctness-graded events only) plus the
cost/latency usage cells, and points at ``raptor-llm-scorecard`` for
the drill-down. Rows whose integrity verdict is untrusted (unverifiable
sidecar) never inform the advisory — same doctrine as the
calibrated-merge reliability weight.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .scorecard import DecisionClassStats

#: A weakest-class callout needs at least this many graded events on
#: the cell before its Wilson bound is worth naming — below this the
#: upper bound is prior-dominated noise (mirrors the calibrated-merge
#: MIN_RELIABILITY_EVENTS floor).
MIN_CELL_EVENTS = 5

#: Usage pseudo-decision-class holding per-model call/cost/latency
#: lifecycle metrics (register_uses).
_USAGE_CLASS = "_usage"


def _graded_event_types() -> frozenset[str]:
    """Correctness-graded event types — single source of truth is the
    calibrated-merge allowlist (verdict correctness, not schema
    discipline or cross-run consistency)."""
    from core.audit.calibrated_merge import RELIABILITY_EVENT_TYPES
    return RELIABILITY_EVENT_TYPES


def _selected_models(llm_config: Any) -> list[tuple[str, str]]:
    """(role, model_name) pairs for the resolved panel, primary first."""
    out: list[tuple[str, str]] = []
    primary = getattr(llm_config, "primary_model", None)
    if primary is not None and getattr(primary, "model_name", None):
        out.append((getattr(primary, "role", "") or "analysis",
                    primary.model_name))
    for mc in getattr(llm_config, "fallback_models", None) or []:
        if mc is None or not getattr(mc, "model_name", ""):
            continue
        out.append((getattr(mc, "role", "") or "fallback", mc.model_name))
    return out


def summarise_selection(
    stats: list["DecisionClassStats"],
    models: list[tuple[str, str]],
) -> list[dict[str, Any]]:
    """One advisory row per selected (role, model).

    Row keys: ``role``, ``model``, ``graded_events``, ``incorrect``,
    ``weakest`` (``None`` or ``{"decision_class", "max_miss_pct",
    "n"}``), ``cost_per_call`` / ``avg_latency_ms`` (``None`` when no
    usage cell). Untrusted rows are excluded from every tally.
    """
    from .scorecard import _wilson_upper_bound

    graded = _graded_event_types()
    by_model: dict[str, list[DecisionClassStats]] = {}
    usage: dict[str, DecisionClassStats] = {}
    for s in stats:
        if not s.trusted:
            continue
        if s.decision_class == _USAGE_CLASS:
            usage[s.model] = s
        else:
            by_model.setdefault(s.model, []).append(s)

    rows: list[dict[str, Any]] = []
    for role, model in models:
        n_total = 0
        n_incorrect = 0
        weakest: dict[str, Any] | None = None
        for cell in by_model.get(model, []):
            for event_type, counts in cell.events.items():
                if event_type not in graded:
                    continue
                n = counts.correct + counts.incorrect
                if not n:
                    continue
                n_total += n
                n_incorrect += counts.incorrect
                if n < MIN_CELL_EVENTS:
                    continue
                ub_pct = _wilson_upper_bound(
                    counts.correct, counts.incorrect) * 100.0
                if weakest is None or ub_pct > weakest["max_miss_pct"]:
                    weakest = {
                        "decision_class": cell.decision_class,
                        "max_miss_pct": ub_pct,
                        "n": n,
                    }
        u = usage.get(model)
        cost_per_call = (u.cost_usd / u.calls) if u and u.calls else None
        avg_latency_ms = (u.latency_ms_sum / u.calls) if u and u.calls else None
        rows.append({
            "role": role,
            "model": model,
            "graded_events": n_total,
            "incorrect": n_incorrect,
            "weakest": weakest,
            "cost_per_call": cost_per_call,
            "avg_latency_ms": avg_latency_ms,
        })
    return rows


def render_model_selection_advisory(llm_config: Any) -> list[str]:
    """Advisory lines for a resolved model panel; ``[]`` when silent.

    Silent (empty) cases: no config, scorecard disabled, sidecar
    absent, or no selected model has any recorded history — a fresh
    install never sees advisory noise.
    """
    if llm_config is None or not getattr(llm_config, "scorecard_enabled", False):
        return []
    path = getattr(llm_config, "scorecard_path", None)
    if not path or not Path(path).exists():
        return []
    models = _selected_models(llm_config)
    if not models:
        return []

    from .scorecard import ModelScorecard
    stats = ModelScorecard(path).get_stats()
    rows = summarise_selection(stats, models)
    if not any(r["graded_events"] or r["cost_per_call"] is not None
               for r in rows):
        return []

    from core.security.log_sanitisation import sanitise_for_terminal

    lines = ["Scorecard advisory (read-only — routing unchanged):"]
    for r in rows:
        parts: list[str] = []
        if r["graded_events"]:
            parts.append(f"{r['graded_events']} graded event(s), "
                         f"{r['incorrect']} incorrect")
            weakest = r["weakest"]
            if weakest:
                # Decision-class names come from the recorded sidecar
                # (a file on disk, not a code constant at this point)
                # — terminal-sanitise before relaying to the operator.
                parts.append(
                    "weakest class "
                    f"{sanitise_for_terminal(weakest['decision_class'], max_len=120)} "
                    f"max-miss {weakest['max_miss_pct']:.0f}% "
                    f"(n={weakest['n']})")
        else:
            parts.append("no graded history yet")
        if r["cost_per_call"] is not None:
            parts.append(f"${r['cost_per_call']:.4f}/call avg")
        if r["avg_latency_ms"] is not None:
            parts.append(f"{r['avg_latency_ms'] / 1000.0:.1f}s avg latency")
        # Role/model names originate in models.json / CLI flags —
        # operator-influenced strings, sanitised at this terminal edge.
        lines.append(
            f"  {sanitise_for_terminal(r['role'], max_len=64)} "
            f"{sanitise_for_terminal(r['model'], max_len=200)}: "
            + "; ".join(parts))
    lines.append("  Detail: libexec/raptor-llm-scorecard recommend "
                 "<decision-class>")
    return lines
