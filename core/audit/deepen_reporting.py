"""Data-only deepen annotations, excluded from canonical review material.

These values describe scheduling, never evidence or publication authority.
"""
_ALLOWED = {
    "deepen_stranded": frozenset(("below_sloc_floor", "duplicate_hypothesis", "unknown_reason")),
    "deepen_unadjudicated": frozenset(("dispatch_error", "budget_exhausted",
        "max_cost_usd", "llm_budget_exceeded", "max_seconds", "sigterm", "source_changed",
        "shutdown", "environment", "several_models_or_passes", "unknown_reason")),
}


def reporting_annotations(outcome: object) -> dict[str, str]:
    raw = getattr(outcome, "_deepen_reporting", ())
    if type(raw) is not tuple or len(raw) > 2:
        return {}
    result: dict[str, str] = {}
    for item in raw:
        if type(item) is not tuple or len(item) != 2:
            return {}
        key, reason = item
        if (type(key) is not str or type(reason) is not str
                or key not in _ALLOWED or reason not in _ALLOWED[key]
                or key in result):
            return {}
        result[key] = reason
    return result


def mark_reporting_annotation(outcome: object, key: str, reason: str) -> None:
    if type(key) is not str or key not in _ALLOWED:
        return
    if type(reason) is not str or reason not in _ALLOWED[key]:
        reason = "unknown_reason"
    values = reporting_annotations(outcome)
    values[key] = reason
    setattr(outcome, "_deepen_reporting", tuple(sorted(values.items())))
