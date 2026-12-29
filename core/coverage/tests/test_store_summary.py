"""Tests for the store-backed coverage view (category/depth + gaps)."""

from __future__ import annotations
import logging

import pytest

from core.coverage.store import CoverageStore
from core.coverage.store_summary import format_store_view, store_view

_CHECKLIST = {
    "files": [
        {"path": "a.c", "lines": 100, "items": [
            {"name": "f1", "line_start": 0, "line_end": 20},
            {"name": "f2", "line_start": 30, "line_end": 60},
        ]},
        {"path": "b.c", "lines": 50, "functions": [
            {"name": "g1", "line_start": 0, "line_end": 10},
        ]},
    ],
}


@pytest.fixture(autouse=True)
def _raptor_logger_propagates():
    """Let caplog see records from the 'raptor' logger.

    RaptorLogger sets propagate=False on logging.getLogger('raptor'),
    so records never reach root where pytest's caplog handler lives.
    """
    raptor = logging.getLogger("raptor")
    orig = raptor.propagate
    try:
        raptor.propagate = True
        yield
    finally:
        raptor.propagate = orig


def _store(tmp_path):
    return CoverageStore(tmp_path / "coverage.json", target="zip:abc")


def test_store_view_category_breakdown_and_gaps(tmp_path):
    s = _store(tmp_path)
    s.mark("a.c", 0, 20, "semgrep")          # f1: static
    s.mark("a.c", 30, 60, "claude:audit")    # f2: llm
    # b.c/g1: nothing.
    v = store_view(s, _CHECKLIST)

    assert v["total_functions"] == 3
    assert v["functions_covered"] == 2       # f1, f2
    assert v["functions_by_category"] == {"static": 1, "llm": 1, "runtime": 0}
    assert v["gap_no_tool"] == 1             # g1
    assert v["gap_no_llm"] == 2              # f1 (static only) + g1
    gap_keys = {(g["file"], g["function"]) for g in v["llm_gap_functions"]}
    assert gap_keys == {("a.c", "f1"), ("b.c", "g1")}


def test_store_view_counts_a_function_once_per_category(tmp_path):
    s = _store(tmp_path)
    # f2 covered by two llm tools -> still counts once for llm.
    s.mark("a.c", 30, 60, "claude:audit")
    s.mark("a.c", 30, 60, "validate:stage-a")
    v = store_view(s, _CHECKLIST)
    assert v["functions_by_category"]["llm"] == 1


def test_store_view_verdict_buckets_and_review_gap(tmp_path):
    s = _store(tmp_path)
    s.mark("a.c", 0, 20, "semgrep")                       # f1 clean
    s.mark("a.c", 30, 60, "semgrep")
    s.link_finding("a.c", "F1", line=42, retained=False)  # f2 found_then_lost
    # b.c/g1 unexamined
    v = store_view(s, _CHECKLIST)
    assert v["verdicts"] == {
        "clean": 1, "open": 0, "found_then_lost": 1, "unexamined": 1,
    }
    review = {(g["function"], g["verdict"]) for g in v["review_gap"]}
    assert review == {("f2", "found_then_lost"), ("g1", "unexamined")}


def test_store_view_counts_interstitial_by_kind_and_surfaces_gap(tmp_path):
    # Interstitial items must be counted as their own kind (not "functions")
    # and must show up in the review gap when unexamined — that's the point.
    s = _store(tmp_path)
    checklist = {"files": [
        {"path": "a.c", "lines": 100, "items": [
            {"name": "f1", "kind": "function", "line_start": 1, "line_end": 20},
            {"name": "interstitial:30-35", "kind": "interstitial",
             "line_start": 30, "line_end": 35},
        ]},
    ]}
    s.mark("a.c", 1, 20, "semgrep")          # f1 examined; interstitial not
    v = store_view(s, checklist)
    # counted for completeness...
    assert v["items_by_kind"] == {"function": 1, "interstitial": 1}
    assert v["total_functions"] == 2         # all items
    assert v["verdicts"]["unexamined"] == 1  # the interstitial is unexamined
    # ...but kept OUT of the actionable gap listings (it's non-function glue)
    review_names = {g["function"] for g in v["review_gap"]}
    assert "interstitial:30-35" not in review_names
    llm_names = {g["function"] for g in v["llm_gap_functions"]}
    assert "interstitial:30-35" not in llm_names

    out = format_store_view(v)
    assert "Items: 2 total" in out
    assert "function 1" in out and "interstitial 1" in out


def test_store_view_excludes_workflow_steps_from_llm_gap(tmp_path):
    # CI workflow jobs/steps (yaml inventory, `job:` names, kind
    # "function") are not LLM-reviewable units — they must stay OUT of
    # the LLM-review gap count/listing while remaining in the total
    # inventory counts, and the exclusion must be reported.
    s = _store(tmp_path)
    checklist = {"files": [
        {"path": "a.c", "language": "c", "lines": 100, "items": [
            {"name": "f1", "kind": "function", "line_start": 1,
             "line_end": 20},
        ]},
        {"path": ".github/workflows/ci.yml", "language": "yaml",
         "lines": 40, "items": [
             {"name": "job:ci", "kind": "function", "line_start": 2,
              "line_end": 30},
             {"name": "job:ci.step-1", "kind": "function",
              "line_start": 10, "line_end": 14},
             {"name": "job:ci.step-2", "kind": "function",
              "line_start": 15, "line_end": 20},
         ]},
    ]}
    v = store_view(s, checklist)

    # Inventory completeness unchanged: every item still counted.
    assert v["total_functions"] == 4
    assert v["items_by_kind"] == {"function": 4}
    # Gap scoped to real reviewable units: only f1.
    assert v["gap_no_llm"] == 1
    gap_names = {g["function"] for g in v["llm_gap_functions"]}
    assert gap_names == {"f1"}
    assert v["llm_reviewable"] == 1
    assert v["llm_gap_workflow_excluded"] == 3

    out = format_store_view(v)
    assert "no LLM review:  1  (3 workflow-step items excluded)" in out
    assert "job:ci.step-1" not in out


def test_store_view_workflow_exclusion_without_language_field(tmp_path):
    # Legacy checklists predate the per-file language field — the
    # .github/workflows/ path is the fallback signal.
    s = _store(tmp_path)
    checklist = {"files": [
        {"path": ".github/workflows/release.yml", "lines": 20, "items": [
            {"name": "job:release.step-1", "kind": "function",
             "line_start": 5, "line_end": 9},
        ]},
    ]}
    v = store_view(s, checklist)
    assert v["gap_no_llm"] == 0
    assert v["llm_gap_workflow_excluded"] == 1
    out = format_store_view(v)
    assert "(1 workflow-step item excluded)" in out


def test_store_view_no_exclusion_note_without_workflow_items(tmp_path):
    s = _store(tmp_path)
    v = store_view(s, _CHECKLIST)
    assert v["llm_gap_workflow_excluded"] == 0
    assert "workflow-step" not in format_store_view(v)


def test_render_run_coverage_store_view(tmp_path):
    import json

    from core.coverage.store_summary import render_run_coverage

    run = tmp_path / "agentic-1"
    (run / "scan").mkdir(parents=True)
    (run / "checklist.json").write_text(json.dumps({"files": [
        {"path": "a.c", "lines": 50, "items": [
            {"name": "f1", "line_start": 1, "line_end": 20}]}]}))
    (run / "scan" / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
    out = render_run_coverage(run)
    assert "Coverage (persistent store)" in out
    assert "static" in out


def test_render_run_coverage_file_level_when_no_checklist(tmp_path):
    import json

    from core.coverage.store_summary import render_run_coverage

    run = tmp_path / "scan-1"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": ["/abs/a.py"],
         "version": "1.79.0", "timestamp": "t"}))
    out = render_run_coverage(run)
    assert "file-level — no function inventory" in out


def test_render_run_coverage_none_when_empty(tmp_path):
    from core.coverage.store_summary import render_run_coverage

    run = tmp_path / "empty"
    run.mkdir()
    assert render_run_coverage(run) is None


def test_file_level_view_without_inventory(tmp_path):
    import json

    from core.coverage.store_summary import file_level_view, format_file_level_view

    run = tmp_path / "scan-1"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(json.dumps({
        "tool": "semgrep", "files_examined": ["/abs/a.py", "/abs/b.py"],
        "version": "1.79.0", "rules_applied": ["all"],
        "timestamp": "2026-05-26T10:00:00Z"}))
    (run / ".raptor-run.json").write_text(json.dumps({
        "command": "scan", "status": "completed",
        "timestamp": "2026-05-26T09:59:00Z",
        "manifest": {"target": {"source": "directory"}}}))

    v = file_level_view([run])
    assert v["tools"]["semgrep"]["files"] == ["/abs/a.py", "/abs/b.py"]
    assert v["tools"]["semgrep"]["versions"] == ["1.79.0"]
    assert v["runs"][0]["command"] == "scan" and v["runs"][0]["status"] == "completed"

    out = format_file_level_view(v)
    assert "file-level — no function inventory" in out
    assert "semgrep 1.79.0: 2 file(s) examined" in out
    assert "scan / completed" in out


def test_open_finding_without_coverage_counts_as_examined(tmp_path):
    # A finding with no coverage record (the agentic case before coverage
    # records are wired): the function reads 'open' and must count as examined,
    # NOT under "no tool at all" — the two sections must agree.
    s = _store(tmp_path)
    s.link_finding("a.c", "F1", line=42, retained=True)   # f2 (30-60), no mark()
    v = store_view(s, _CHECKLIST)
    assert v["verdicts"]["open"] == 1
    assert v["functions_covered"] == 1                    # the open-finding fn
    assert v["gap_no_tool"] == 2                          # f1 + g1 (truly unexamined)
    assert v["functions_by_category"] == {"static": 0, "llm": 0, "runtime": 0}


def test_store_view_surfaces_provenance(tmp_path):
    s = _store(tmp_path)
    s.mark("a.c", 0, 20, "semgrep")
    s.stamp_coverage("a.c", "semgrep", version="1.67.0",
                     timestamp="2026-05-26T10:00:00Z")
    s.mark("a.c", 30, 60, "llm")
    s.stamp_coverage("a.c", "llm", models=["gemini-2.5-pro-002"],
                     timestamp="2026-05-26T11:00:00Z")
    v = store_view(s, _CHECKLIST)
    assert v["provenance"]["tools"]["semgrep"] == ["1.67.0"]
    assert v["provenance"]["models"] == ["gemini-2.5-pro-002"]
    assert v["provenance"]["newest"] == "2026-05-26T11:00:00Z"

    out = format_store_view(v)
    assert "Provenance:" not in out


def test_format_store_view_renders(tmp_path):
    s = _store(tmp_path)
    s.mark("a.c", 0, 20, "semgrep")
    s.mark("a.c", 30, 60, "semgrep")
    s.link_finding("a.c", "F1", line=42, retained=False)  # found_then_lost
    out = format_store_view(store_view(s, _CHECKLIST))
    assert "Coverage (persistent store)" in out
    assert "zip:abc" in out
    assert "no LLM review:" in out
    assert "found-then-lost:" in out
    assert "Found-then-lost — detail discarded, re-examine" in out
    assert "a.c:f2" in out
    # No red/green indicators (output-style rule).
    assert "🔴" not in out and "🟢" not in out


_MIXED_KINDS = {"files": [{"path": "a.c", "lines": 50, "items": [
    {"name": "fn", "kind": "function", "line_start": 1, "line_end": 10},
    {"name": "tl", "kind": "top_level", "line_start": 12, "line_end": 12},
    {"name": "G", "kind": "global", "line_start": 20, "line_end": 20},
    {"name": "M", "kind": "macro", "line_start": 25, "line_end": 25},
    {"name": "T", "kind": "class", "line_start": 30, "line_end": 35},
]}]}


def test_llm_gap_lists_only_reviewable_kinds(tmp_path):
    # Coverage must show the same default reviewable units audit schedules.
    s = _store(tmp_path)
    s.import_inventory_meta(_MIXED_KINDS)
    view = store_view(s, _MIXED_KINDS)
    assert {g["function"] for g in view["llm_gap_functions"]} == {"fn", "tl", "G", "M"}
    assert view["llm_reviewable"] == 4
    assert view["gap_no_llm"] == 4
    # Completeness counts still include every kind.
    assert view["total_functions"] == 5


def test_llm_gap_excludes_reviewed_function(tmp_path):
    s = _store(tmp_path)
    s.import_inventory_meta(_MIXED_KINDS)
    s.mark("a.c", 1, 10, "claude:audit")       # llm reviews fn (analysed depth)
    view = store_view(s, _MIXED_KINDS)
    assert {g["function"] for g in view["llm_gap_functions"]} == {"tl", "G", "M"}
    assert view["llm_reviewable"] == 4
    assert view["functions_reviewed"] == 1


def test_whole_file_read_is_not_reviewed(tmp_path):
    # A whole-file `read` mark (llm category, scanned depth) is NOT a review —
    # the functions stay in the LLM-review gap. This is the read-vs-reviewed
    # distinction /audit depends on.
    s = _store(tmp_path)
    s.import_inventory_meta(_MIXED_KINDS)
    s.mark("a.c", 1, 50, "read")               # the LLM only READ the file
    view = store_view(s, _MIXED_KINDS)
    assert view["functions_reviewed"] == 0
    assert {g["function"] for g in view["llm_gap_functions"]} == {"fn", "tl", "G", "M"}
    # ...but it does count as llm *extent* (the LLM did touch it).
    assert view["functions_by_category"]["llm"] >= 1


def test_store_threshold_helpers(tmp_path):
    from core.coverage.store_summary import (
        format_store_threshold_result,
        store_coverage_threshold_met,
        store_llm_coverage_percent,
    )
    s = _store(tmp_path)
    s.import_inventory_meta(_MIXED_KINDS)
    s.mark("a.c", 1, 10, "claude:audit")       # 1 of 4 reviewable → 25%
    view = store_view(s, _MIXED_KINDS)
    assert store_llm_coverage_percent(view) == 25.0
    assert store_coverage_threshold_met(view, 25.0)
    assert not store_coverage_threshold_met(view, 75.0)
    result = format_store_threshold_result(view, 75.0)
    assert "25.0% LLM item coverage" in result
    # Title Case per the output-style rule (never ALL_CAPS).
    assert "Fail" in result
    assert "FAIL" not in result


def test_store_threshold_named_global_is_unreviewed(tmp_path):
    from core.coverage.store_summary import store_llm_coverage_percent
    s = _store(tmp_path)
    only_global = {"files": [{"path": "a.c", "lines": 5, "items": [
        {"name": "G", "kind": "global", "line_start": 1, "line_end": 1}]}]}
    s.import_inventory_meta(only_global)
    assert store_llm_coverage_percent(store_view(s, only_global)) == 0.0


def test_render_coverage_combines_state_and_execution(tmp_path):
    import json
    from core.coverage.store_summary import render_coverage
    run = tmp_path / "run"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(json.dumps({
        "tool": "semgrep", "files_examined": ["a.c"],
        "rules_applied": ["crypto"], "version": "1.5", "timestamp": "t"}))
    report = render_coverage([run], _CHECKLIST, run / "coverage.json")
    assert "Coverage (persistent store)" in report     # store-state section
    assert "Tool execution" in report                  # execution-detail section
    assert "semgrep" in report


def test_render_coverage_file_level_without_checklist(tmp_path):
    import json
    from core.coverage.store_summary import render_coverage
    run = tmp_path / "run"
    run.mkdir()
    (run / ".raptor-run.json").write_text("{}")
    (run / "coverage-semgrep.json").write_text(json.dumps({
        "tool": "semgrep", "files_examined": ["x.c"], "timestamp": "t"}))
    report = render_coverage([run], None, run / "coverage.json")
    assert report is not None and "file-level" in report


def test_coverage_view_none_without_checklist(tmp_path):
    from core.coverage.store_summary import coverage_view
    assert coverage_view([tmp_path], None, tmp_path / "coverage.json") is None


def test_file_breakdown_counts_and_worst_first(tmp_path):
    from core.coverage.store_summary import _file_breakdown
    s = _store(tmp_path)
    s.import_inventory_meta(_CHECKLIST)
    s.mark("a.c", 0, 20, "claude:audit")       # f1 llm-reviewed
    s.link_finding("a.c", "F1", line=40)       # finding in f2
    rows = _file_breakdown(s, _CHECKLIST)
    by_path = {r["path"]: r for r in rows}
    assert by_path["a.c"]["items"] == 2
    assert by_path["a.c"]["reviewable"] == 2
    assert by_path["a.c"]["llm"] == 1
    assert by_path["a.c"]["findings"] == 1
    # b.c has no llm coverage (ratio 0) → sorts before a.c (ratio 0.5).
    assert rows[0]["path"] == "b.c"


def test_format_file_breakdown_table(tmp_path):
    from core.coverage.store_summary import _file_breakdown, _format_file_breakdown
    s = _store(tmp_path)
    s.import_inventory_meta(_CHECKLIST)
    table = _format_file_breakdown(_file_breakdown(s, _CHECKLIST))
    assert "Per-file" in table
    assert "a.c" in table and "b.c" in table
    assert _format_file_breakdown([]) == ""


def test_render_coverage_detailed_includes_per_file_table(tmp_path):
    import json
    from core.coverage.store_summary import render_coverage
    run = tmp_path / "run"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
    report = render_coverage([run], _CHECKLIST, run / "coverage.json", detailed=True)
    assert "Per-file" in report
    # Non-detailed omits the table.
    plain = render_coverage([run], _CHECKLIST, run / "coverage.json")
    assert "Per-file" not in plain


class TestReadTrackingHealth:
    """The read-tracking leg fails silently at several points; the
    summary must say whether it ever engaged."""

    def test_no_reads_anywhere_gets_a_hint(self, tmp_path):
        from core.coverage.store_summary import (
            _format_read_tracking,
            _read_tracking_status,
        )
        run = tmp_path / "run-1"
        run.mkdir()
        line = _format_read_tracking(_read_tracking_status([run]))
        assert "no LLM reads recorded" in line

    def test_pending_manifest_reported(self, tmp_path):
        from core.coverage.store_summary import (
            _format_read_tracking,
            _read_tracking_status,
        )
        run = tmp_path / "run-1"
        run.mkdir()
        (run / ".reads-manifest").write_text("/t/a.c\n")
        line = _format_read_tracking(_read_tracking_status([run]))
        assert "not yet converted" in line

    def test_active_when_record_exists(self, tmp_path):
        from core.coverage.store_summary import (
            _format_read_tracking,
            _read_tracking_status,
        )
        run = tmp_path / "run-1"
        run.mkdir()
        (run / "coverage-read.json").write_text("{}")
        line = _format_read_tracking(_read_tracking_status([run]))
        assert line.startswith("  Read tracking: active")

    def test_no_runs_says_nothing(self):
        from core.coverage.store_summary import (
            _format_read_tracking,
            _read_tracking_status,
        )
        assert _format_read_tracking(_read_tracking_status([])) is None


def test_progress_trend_skips_non_object_json_lines(tmp_path):
    """A valid-JSON ``null`` (or scalar) line must be skipped like a
    malformed one instead of AttributeError-ing the coverage render."""
    from core.coverage.store_summary import _format_progress_trend

    store_path = tmp_path / "coverage.json"
    progress = tmp_path / "coverage-progress.jsonl"
    progress.write_text(
        'null\n'
        '42\n'
        '{"llm_reviewed": 3, "llm_reviewable": 10, "run": "scan_1"}\n')
    line = _format_progress_trend(store_path)
    assert line is not None
    assert "3/10" in line


def test_read_tracking_status_accepts_generator_input(tmp_path):
    """run_dirs may arrive as a generator — the runs count must not
    read from an already-consumed iterator (silently reporting 0)."""
    from core.coverage.store_summary import _read_tracking_status

    d1 = tmp_path / "r1"
    d2 = tmp_path / "r2"
    d1.mkdir()
    d2.mkdir()
    status = _read_tracking_status(d for d in (d1, d2))
    assert status["runs"] == 2


# --- hostile run-dir JSON on the render lanes -------------------------------


def test_progress_trend_survives_hostile_rows(tmp_path):
    import json as _json

    from core.coverage.store_summary import _format_progress_trend

    store_path = tmp_path / "coverage.json"
    trail = tmp_path / "coverage-progress.jsonl"
    bomb = "[" * 100_000 + "]" * 100_000
    trail.write_text(
        _json.dumps({"llm_reviewed": "9", "llm_reviewable": None,
                     "run": ["r"]}) + "\n"
        + bomb + "\n"
        + "not json\n"
        + _json.dumps({"llm_reviewed": 5, "llm_reviewable": 10,
                       "run": "r2"}) + "\n"
    )
    line = _format_progress_trend(store_path)
    assert line is not None
    assert "5/10" in line
    assert "+5" in line          # forged prev count reads as 0


def test_file_level_view_survives_hostile_records(tmp_path):
    import json as _json

    from core.coverage.store_summary import (
        file_level_view,
        format_file_level_view,
    )

    run = tmp_path / "run1"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(_json.dumps({
        "tool": "semgrep",
        "files_examined": ["a.c", 7, ["x"], None],
        "rules_applied": ["p/security", {"k": 1}],
        "version": ["1", "2"],
        "timestamp": 12345,
    }))
    v = file_level_view([run])
    out = format_file_level_view(v)
    assert v["tools"]["semgrep"]["files"] == ["a.c"]
    assert v["tools"]["semgrep"]["versions"] == []
    assert "semgrep" in out


def test_execution_detail_survives_hostile_records(tmp_path):
    import json as _json

    from core.coverage.summary import execution_detail, format_execution_detail

    run = tmp_path / "run1"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(_json.dumps({
        "tool": "semgrep",
        "files_examined": ["a.c", 7],
        "rules_applied": [None, "p/x", 3],
        "packs": [{"k": 1}, "pack-a"],
        "files_failed": "oops",
        "version": 9,
    }))
    hostile_checklist = {"files": [
        {"path": "a.c", "lines": 10, "items": []},
        {"path": 5},
        "junk",
    ]}
    detail = execution_detail([run], hostile_checklist)
    sem = detail["tools"]["semgrep"]
    assert sem["files_examined"] == 1
    assert sem["rules_applied"] == ["p/x"]
    assert sem["packs"] == ["pack-a"]
    assert sem["files_failed"] == []
    assert format_execution_detail(detail)


def test_render_coverage_survives_hostile_run_dir(tmp_path):
    import json as _json

    from core.coverage.store_summary import render_coverage

    run = tmp_path / "run1"
    run.mkdir()
    (run / "coverage-semgrep.json").write_text(_json.dumps({
        "tool": "semgrep", "files_examined": ["a.c", None, 7],
        "rules_applied": {"not": "a list"},
    }))
    (run / "findings.json").write_text(_json.dumps({
        "findings": [{"file": "a.c", "line": "42", "id": "forged"},
                     {"file": ["x"], "line": 1, "id": "junkfile"}],
    }))
    checklist = {"files": [
        {"path": "a.c", "lines": 100, "items": [
            {"name": "f", "line_start": "1", "line_end": 50},
            {"name": "g", "line_start": 60, "line_end": 90},
        ]},
    ]}
    report = render_coverage([run], checklist, run / "coverage.json")
    assert report is not None and "Coverage" in report


def test_zero_reviewable_units_notice_and_gate_warning(tmp_path, caplog):
    # A degenerate inventory (0 reviewable units) vacuously satisfies
    # any --fail-under threshold; both the rendered view and the gate
    # must say so instead of passing silently.
    import logging

    from core.coverage.store import CoverageStore
    from core.coverage.store_summary import (
        format_store_view,
        store_coverage_threshold_met,
        store_llm_coverage_percent,
        store_view,
    )
    checklist = {"files": [{"path": "a.c", "lines": 10, "items": []}]}
    s = CoverageStore(tmp_path / "coverage.json")
    v = store_view(s, checklist)
    assert store_llm_coverage_percent(v) == 100.0
    assert "0 reviewable units" in format_store_view(v)
    with caplog.at_level(logging.WARNING, logger="raptor"):
        assert store_coverage_threshold_met(v, 95.0)
    assert any("vacuously" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize('empty', [False, True], ids=['current-records', 'explicit-empty'])
def test_current_scan_view_ignores_prior_inventory_and_records(tmp_path, monkeypatch, empty):
    from core.coverage import store_summary
    import core.inventory
    import core.coverage.record

    (tmp_path / 'checklist.json').write_text('prior checklist')
    (tmp_path / 'coverage-codeql.json').write_text('prior record')
    def forbidden(*args, **kwargs):
        pytest.fail('current scan rendering must not read historical coverage or inventory')
    monkeypatch.setattr(core.inventory, 'read_checklist', forbidden)
    monkeypatch.setattr(core.coverage.record, 'load_records', forbidden)
    monkeypatch.setattr(store_summary, '_build_store', forbidden)
    records = [] if empty else [{
        'tool': 'codeql', 'files_examined': ['a.c', str(tmp_path / 'a.c'), '../outside.c', ''],
        'versions': ['2.17.0', '2.16.0', '2.17.0', None, []],
        'rules_applied': ['cpp/example'],
    }]
    consumed = []
    def stream():
        for record in records:
            consumed.append(record)
            yield record
    text = store_summary.render_run_coverage(tmp_path, current_records=stream(), repo_root=tmp_path)
    assert 'Coverage (current scan — file-level)' in text
    assert consumed == records
    if empty:
        assert '(no coverage records found)' in text
    else:
        assert 'codeql 2.16.0, 2.17.0: 1 file(s) examined' in text
        assert '    a.c' in text and 'outside.c' not in text
    assert (tmp_path / 'checklist.json').read_text() == 'prior checklist'
    assert (tmp_path / 'coverage-codeql.json').read_text() == 'prior record'


def test_historical_file_view_preserves_plural_versions_and_skips_bad_tool_names(tmp_path, monkeypatch):
    from core.coverage.store_summary import file_level_view
    import core.coverage.record
    monkeypatch.setattr(core.coverage.record, 'load_records', lambda path: [
        {'tool': [], 'files_examined': ['bad.c']},
        {'tool': 42, 'files_examined': ['bad.c']},
        {'tool': 'codeql', 'files_examined': ['a.c', ''], 'version': '2.16.0',
         'versions': ['2.17.0', '2.16.0', ''], 'rules_applied': ['', 'cpp/example']},
    ])
    view = file_level_view([tmp_path])
    assert list(view['tools']) == ['codeql']
    assert view['tools']['codeql']['files'] == ['a.c']
    assert view['tools']['codeql']['versions'] == ['2.16.0', '2.17.0']
    assert view['tools']['codeql']['rules'] == ['cpp/example']


def test_file_and_rule_previews_are_bounded_without_dropping_view_data():
    from core.coverage.store_summary import format_file_level_view
    files = [f'file_{i:02}.c' for i in range(25)]
    rules = [f'cpp/rule_{i:02}' for i in range(25)]
    view = {'runs': [], 'tools': {'codeql': {'versions': [], 'files': files, 'rules': rules}}}
    text = format_file_level_view(view)
    assert '25 file(s) examined' in text
    assert 'file_19.c' in text and 'file_20.c' not in text
    assert 'cpp/rule_19' in text and 'cpp/rule_20' not in text
    assert '(+5 more)' in text
    assert view['tools']['codeql']['rules'] == rules
    assert view['tools']['codeql']['files'] == files
