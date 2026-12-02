"""Recorded checks reach the actual default writer without changing findings."""
import copy
import json

import pytest

from core.audit.report import write_markdown_report
from core.audit.report_document import build_audit_document, source_claim_presentation


def packet():
    return {"version": 1, "policy_version": "source-claim-export-v1",
            "material_policy_version": "source-claim-material-v1",
            "role": "per-claim-original-publication-decisions", "status_authority": False,
            "observed_at_export": True,
            "currentness": "recorded-at-export-not-revalidated-on-report-load",
            "rows": [{"occurrence": ["unit.c", "entry", 7], "state": "recorded",
                      "claims": [{"claim_id": "checked", "revision_id": "r1", "state": "supported"},
                                 {"claim_id": "open", "revision_id": "r2", "state": "unresolved"}]}]}


def test_default_writer_displays_saved_checks_and_summary_without_changing_report(tmp_path):
    report = {"findings": [], "stats": {"reviewed": 1, "clean": 1}, "gaps_remaining": 0,
              "source_claim_decisions": packet()}
    original = copy.deepcopy(report)
    path = write_markdown_report(report, tmp_path)
    text = path.read_text()
    assert "1 supported, 1 unresolved" in text
    assert "checked" in text and "r1" in text and "unit.c" in text and "entry" in text
    assert "not new findings" in text and "freshness has not been checked again" in text
    assert "No findings." in text
    context, document = build_audit_document(report, tmp_path)
    assert any("1 supported, 1 unresolved" in note for note in context.diagnostics)
    assert any("1 supported, 1 unresolved" in note for note in document.extensions["raptor.summary"]["diagnostics"])
    summary = json.loads((tmp_path / "audit-summary.json").read_text())
    assert "1 supported, 1 unresolved" in json.dumps(summary)
    assert report == original


@pytest.mark.parametrize("damage", ["unavailable", "authority", "policy", "freshness", "rows", "claims", "malformed"])
def test_unavailable_or_unsupported_saved_checks_never_advertise_support(tmp_path, damage):
    value = packet()
    if damage == "unavailable": value = {"state": "unavailable", "rows": [], "status_authority": False}
    elif damage == "authority": value["status_authority"] = True
    elif damage == "policy": value["policy_version"] = "future"
    elif damage == "freshness": value.pop("currentness")
    elif damage == "rows": value["rows"] *= 65
    elif damage == "claims": value["rows"][0]["claims"] *= 33
    else: value["rows"][0]["claims"][0]["state"] = "confirmed"
    report = {"findings": [], "stats": {}, "source_claim_decisions": value}
    text = write_markdown_report(report, tmp_path).read_text()
    assert "Per-claim checks unavailable" in text
    assert "1 supported" not in text
    assert "No findings." in text


def test_absence_keeps_existing_presentation_and_empty_recording_is_explicit(tmp_path):
    assert source_claim_presentation(None) == ([], [])
    value = packet()
    value["rows"] = []
    blocks, notes = source_claim_presentation(value)
    assert blocks and "0 supported, 0 unresolved" in notes[0]
    assert "whole-function safety" in notes[0]


def test_display_limit_retains_truthful_total_and_unresolved_occurrence():
    value = packet()
    value["rows"] = [copy.deepcopy(value["rows"][0]) for _ in range(64)]
    value["rows"][0]["claims"] *= 2
    value["rows"][0]["state"] = "unresolved"
    blocks, notes = source_claim_presentation(value)
    assert "63 supported, 67 unresolved" in notes[0]
    table = next(block for block in blocks[0].children if block.kind == "table")
    assert len(table.rows) == 128
    assert table.rows[0][-1] == "unresolved"
    assert "Showing 128 of 130" in blocks[0].children[-1].text


@pytest.mark.parametrize("saved", [packet(), {"state": "unavailable", "rows": []}])
def test_saved_check_notes_do_not_create_run_completeness_or_partial_state(tmp_path, saved):
    report = {"findings": [], "stats": {"reviewed": 1, "clean": 1},
              "completeness": {"partial": False}}
    baseline_context, baseline = build_audit_document(report, tmp_path)
    context, document = build_audit_document({**report, "source_claim_decisions": saved}, tmp_path)
    assert not any(block.title == "Run completeness" for block in baseline.blocks)
    assert not any(block.title == "Run completeness" for block in document.blocks)
    assert context.state == baseline_context.state
    assert context.state != "partial"
    assert context.diagnostics and not baseline_context.diagnostics
    assert "Run completeness" not in write_markdown_report(
        {**report, "source_claim_decisions": saved}, tmp_path).read_text()



def test_default_report_displays_actual_saved_reasons_and_missing_obligations(tmp_path):
    value = packet()
    value["rows"][0]["reason"] = "source model completed"
    value["rows"][0]["claims"][0].update(reason="registered obligation supported", missing_obligations=[])
    value["rows"][0]["claims"][1].update(reason="required bound absent", missing_obligations=["entry-arithmetic-out-of-range"])
    report = {"findings": [], "stats": {"reviewed": 1, "clean": 1}, "source_claim_decisions": value}
    before = copy.deepcopy(report)
    text = write_markdown_report(report, tmp_path).read_text()
    assert "source model completed" in text
    assert "registered obligation supported" in text and "required bound absent" in text
    assert "entry-arithmetic-out-of-range" in text and "None recorded" in text
    assert "saved explanations, not new checks" in text
    assert "1 supported, 1 unresolved" in text and "No findings." in text
    assert report == before


@pytest.mark.parametrize("reason,missing,expected", [
    (None, None, "Not recorded"), (False, [False], "Unavailable"),
    ({"untrusted": "reason"}, "not a list", "Unavailable"),
    ("x" * 65537, ["a"] * 65, "Unavailable"),
])
def test_missing_or_malformed_details_do_not_invent_explanations_or_change_states(reason, missing, expected):
    value = packet()
    value["rows"][0]["reason"] = reason
    value["rows"][0]["claims"][0].update(reason=reason, missing_obligations=missing)
    before = copy.deepcopy(value)
    blocks, notes = source_claim_presentation(value)
    table = next(block for block in blocks[0].children if block.kind == "table")
    assert table.rows[0][5:8] == [expected, expected, expected]
    assert table.rows[0][-1] == "supported"
    assert "1 supported, 1 unresolved" in notes[0]
    assert value == before


def test_reason_and_obligation_display_bounds_preserve_full_recorded_input():
    value = packet()
    value["rows"][0]["reason"] = "r" * 300
    value["rows"][0]["claims"][0].update(reason="c" * 300, missing_obligations=[str(i) + "m" * 200 for i in range(9)])
    before = copy.deepcopy(value)
    blocks, _notes = source_claim_presentation(value)
    table = next(block for block in blocks[0].children if block.kind == "table")
    row = table.rows[0]
    assert row[5] == "r" * 256 + "…" and row[6] == "c" * 256 + "…"
    assert "1 more retained in audit-report.json" in row[7]
    assert "8" + "m" * 128 not in row[7]
    assert len(row[7]) < 1200 and row[-1] == "supported"
    assert value == before


def test_actual_default_writer_escapes_recorded_reason_and_obligation_cells(tmp_path):
    value = packet()
    injected = "reason|forged\n## injected-heading\x1b[31m"
    value["rows"][0]["reason"] = injected
    value["rows"][0]["claims"][0].update(reason=injected, missing_obligations=[injected])
    report = {"findings": [], "stats": {}, "source_claim_decisions": value}
    text = write_markdown_report(report, tmp_path).read_text()
    assert "\n## injected-heading" not in text and "\x1b" not in text
    assert "reason|forged" not in text
    assert "1 supported, 1 unresolved" in text
