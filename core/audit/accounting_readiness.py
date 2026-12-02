"""Necessary store readiness before a planned native-followup study.

This mirrors only the original store/no-gap/output prerequisite. Passing is
not admission authority or a guarantee that the native consumer can complete.
Standalone descriptive/report-only uses do not request this contract.
"""
from pathlib import Path


def continuation_accounting_refusal(config) -> str | None:
    """Report the first original store prerequisite, never ledger contents."""
    prefix = "callee_native_accounting_unavailable:"
    client = getattr(config, "llm_budget_client", None)
    store = getattr(client, "_attempt_reservation_store", None)
    if store is None:
        return prefix + "store_missing"
    out_dir = getattr(config, "out_dir", None)
    if out_dir is None:
        return prefix + "output_missing"
    try:
        if store.gap:
            return prefix + "store_gap"
        if store.out_dir != Path(out_dir).resolve():
            return prefix + "output_mismatch"
    except (AttributeError, OSError, TypeError, ValueError):
        return prefix + "inspection_failed"
    return None
