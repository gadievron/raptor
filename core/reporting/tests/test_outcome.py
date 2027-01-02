"""Findings without an answer stay visible, with the reason and the next step."""
import json

import pytest

from core.reporting.findings import build_findings_rows, build_findings_summary, findings_summary_line
from core.reporting.outcome import (
    Gap, RunOutcome, analysis_gaps, count_states, finding_state, left_out, mark_left_out, merge_findings,
)
from core.reporting.scan_coverage import scan_execution_status, scan_gaps
from core.run.finding_status import SKIPPED_OVER_BUDGET

SCANNED = [
    {"id": "A", "file": "a.c", "line": 1, "rule_id": "r1", "severity": "note", "tool": "semgrep"},
    {"id": "B", "file": "b.c", "line": 2, "rule_id": "r2", "severity": "error", "tool": "semgrep",
     "status": "confirmed", "ruling": {"status": "confirmed"}},
]


def test_every_scanned_finding_is_kept_without_a_borrowed_verdict():
    rows = merge_findings(SCANNED, [{"finding_id": "A", "exploitable": False, "analysis": None}])
    assert [row["finding_id"] for row in rows] == ["B", "A"]  # worst scanner level first
    assert {finding_state(row) for row in rows} == {"not_analysed"}
    assert all("exploitable" not in row and "ruling" not in row for row in rows)
    assert [row[4] for row in build_findings_rows(rows)] == ["Not analysed"] * 2
    assert findings_summary_line(build_findings_summary(rows)) .startswith("**2 Not analysed**")


@pytest.mark.parametrize(("answer", "state"), [
    ({"is_true_positive": True, "is_exploitable": False}, "analysed"),
    ({"is_true_positive": False}, "analysed"),
    ({"analysis": {"is_true_positive": True}}, "analysed"),
    ({"status": "analysed", "is_true_positive": None}, "not_analysed"),
    ({"error": "no connection"}, "failed"),
    ({"status": "skipped", "skip_reason": "x", "is_true_positive": False}, "settled"),
    ({"status": "skipped_dead_code"}, "settled"),
    ({"status": "skipped_over_budget"}, "not_analysed"),
    ({}, "not_analysed"),
])
def test_states(answer, state):
    rows = merge_findings(SCANNED[:1], [{"finding_id": "A", **answer}])
    assert (len(rows), finding_state(rows[0])) == (1, state)
    assert count_states(rows)[state] == 1


def test_reasons_for_a_mixed_run():
    rows = [{"is_true_positive": True}, {"status": "skipped_over_budget"},
            {"error": "Budget exceeded"}, {"error": "connection refused"}, {"status": "analysed"}]
    text = " ".join(f"{gap.what} {gap.next_step}" for gap in analysis_gaps(rows, limit=2))
    for part in ("--max-findings 2", "--max-findings 0", "spending limit", "connection refused", "no usable answer"):
        assert part in text
    assert text.count("1 of 5 findings was not analysed") == 4
    assert analysis_gaps(rows[:1]) == []
    [hostile] = analysis_gaps([{"error": "\x1b]0;x\x07 failed"}])
    assert "\x1b" not in hostile.what


def test_what_the_user_leaves_out_is_a_note_unless_nothing_remains():
    rows = [{"file_path": "vendor/a.py"}, {"file_path": "vendor/\x1b[2Jb.py"}, {"file_path": "test/a.py"},
            {"file_path": "app.py", "is_true_positive": True}, {"file_path": "vendor/c.py", "error": "x"}]
    mark_left_out(rows, ["vendor/*", "test/*", "app*"])
    assert [finding_state(row) for row in rows] == ["left_out"] * 3 + ["analysed", "failed"]
    assert findings_summary_line(build_findings_summary(rows)).startswith("**1 Confirmed, 1 Error, 3 Not analysed**")
    gaps, [note] = left_out(rows)
    assert gaps == [] and "3 findings were not analysed" in note and "vendor/* (2), test/* (1)" in note
    [gap], notes = left_out(rows[:3])
    assert notes == [] and "There were 3 findings" in gap.what and "vendor/* (2), test/* (1)" in gap.what
    assert left_out(rows[3:]) == ([], [])


def test_a_missing_second_opinion_is_a_note_beside_what_was_left_out():
    rows = [{"file_path": "vendor/a.py"}, {"is_true_positive": True, "second_opinion_missing": True}]
    mark_left_out(rows, ["vendor/*"])
    gaps, notes = left_out(rows)
    assert gaps == [] and [note.split(",")[0] for note in notes] == [
        "1 finding was not analysed", "1 doubtful answer of the model was not checked by a model of another maker"]


@pytest.mark.parametrize("refusal", [None, Gap("no usable model is set up.")])
def test_dependency_findings_without_analysis_are_counted_and_listed(refusal):
    dependency = {"rule_id": "sca:vulnerable_dependency", "status": SKIPPED_OVER_BUDGET}
    rows = [{"rule_id": "r", "status": SKIPPED_OVER_BUDGET}, dependency, dict(dependency)]

    def said(rows, report="sca/report.md"):
        gaps = analysis_gaps(rows, refusal=refusal, dependency_report=report)
        return " ".join(f"{gap.what} {gap.next_step}" for gap in gaps)

    assert "3 of 3 findings were not analysed" in said(rows)
    assert "include 2 about dependencies; sca/report.md lists them all." in said(rows)
    assert "dependencies" not in said(rows[:1])
    assert "dependencies" not in said(rows, None)


def test_findings_prepared_for_the_session_are_no_failure():
    gaps = analysis_gaps([{}], refusal=Gap("prepared for this session.", "Ask.", expected=True))
    assert RunOutcome({}, gaps).state == "prepared"
    assert RunOutcome({}, []).state == "ok"
    assert RunOutcome({}, [*gaps, Gap("x")]).state == "partial"


@pytest.mark.parametrize("metrics", [
    {"dropped_registry_packs": ["p"]}, {"semgrep_failed_packs": ["p"]}, {"semgrep_partial_files": 1},
    {"semgrep_dropped_files": 1, "semgrep_partial_files": 1}, {"codeql_no_output": True},
    {"sarif_merge_failed": True}, {"analysis_gaps": {"x": 2}}, {"tool_execution_failures": {"cocci": 1}},
    {"tool_coverage_limitations": {"cocci": 1}}, {"semgrep_skipped_rules": 1}, {"sarif_input_errors": 1},
    {"semgrep_metadata_errors": 1},
])
def test_a_partial_scan_always_has_a_reason(metrics):
    assert scan_execution_status(metrics) == "partial"
    assert len(scan_gaps(metrics)) == 1, json.dumps(scan_gaps(metrics))


def test_a_full_scan_has_no_gap():
    assert scan_execution_status({}) == "ok"
    assert scan_gaps({}) == []


def test_the_run_record_of_a_partial_scan_names_the_reason(tmp_path):
    from raptor import _scan_run_status

    assert "scan_metrics.json" in _scan_run_status(tmp_path)["missing_coverage"]
    (tmp_path / "scan_metrics.json").write_text(json.dumps({"dropped_registry_packs": ["p/x"]}))
    record = _scan_run_status(tmp_path)
    assert record["execution_status"] == "partial"
    assert "p/x" in record["missing_coverage"]
    (tmp_path / "scan_metrics.json").write_text("{}")
    assert _scan_run_status(tmp_path) is None


def test_the_wrapper_keeps_the_reason_a_command_recorded(tmp_path, capsys):
    from core.run.metadata import fail_run, load_run_metadata, start_run
    from raptor import _record_failure

    for given, kept in (("The Semgrep scan broke off.", "The Semgrep scan broke off."), (None, "exit code 3")):
        out = tmp_path / f"run{bool(given)}"
        out.mkdir()
        start_run(out, "agentic")
        if given:
            fail_run(out, given)
        _record_failure("agentic", out, 3)
        assert load_run_metadata(out)["extra"]["error"] == kept
    assert "The run failed: The Semgrep scan broke off." in capsys.readouterr().err


def test_the_column_stays_with_the_finding():
    from core.sarif.order import in_place_order
    row = {"file": "a.c", "line": 1, "rule_id": "r1"}
    scanned = [{**row, "id": "late", "message": "a", "start_column": 20, "end_column": 25},
               {**row, "id": "early", "message": "b", "startColumn": 5}]
    rows = merge_findings(scanned)
    assert [finding["finding_id"] for finding in in_place_order(rows)] == ["early", "late"]
    assert [finding.get("end_column") for finding in rows] == [25, None]


def test_a_reached_limit_of_the_model_calls_is_no_connection_problem():
    [gap] = analysis_gaps([{"error": "resource governor: call limit reached (3 >= 3 max_calls_per_scan)."}])
    assert "a limit for the model calls" in gap.what
    assert "--max-calls" in gap.next_step and "can be reached" not in gap.next_step
