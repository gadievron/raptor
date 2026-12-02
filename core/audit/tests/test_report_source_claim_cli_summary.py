"""Actual CLI summary displays recorded DATA without changing verdicts."""
from copy import deepcopy

from core.audit.report import _format_summary
from .test_report_source_claim_decisions import packet


def test_actual_cli_summary_displays_recorded_claims_without_mutating_status():
    report = {"stats": {"reviewed": 1, "clean": 1}, "findings_count": 0,
              "gaps_remaining": 0, "source_claim_decisions": packet()}
    original = deepcopy(report)
    text = _format_summary(report)
    assert "1 supported, 1 unresolved" in text
    assert "not new findings" in text and "freshness has not been checked again" in text
    assert "Clean: 1" in text and "Tool-confirmed findings: 0" in text
    assert report == original


def test_actual_cli_summary_displays_unavailable_without_support_claim():
    report = {"stats": {}, "source_claim_decisions": {
        "state": "unavailable", "rows": [], "status_authority": False}}
    original = deepcopy(report)
    text = _format_summary(report)
    assert "Per-claim checks unavailable" in text
    assert "1 supported" not in text
    assert "no supported check or complete coverage is implied" in text
    assert report == original
