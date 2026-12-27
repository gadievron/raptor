"""Smoke tests for libexec/raptor-coverage-summary --store wiring.

Drives the CLI as a subprocess; the store view logic itself is unit-tested
in test_store_summary.py. Here we only confirm the wiring + trust marker.
"""

from __future__ import annotations

import json

import pytest

from core.coverage.tests.summary_cli_support import CLI, run_cli

# Review-grade marks are operator-tier: tests exercising them drive the
# CLI through the pty operator harness (see summary_cli_support); the
# plain harness is a non-interactive (agent) context whose plain --mark
# demotes to map-grade.


@pytest.fixture
def _owned_operator_summary_metadata(operator: bool, request: pytest.FixtureRequest) -> None:
    if operator:
        request.getfixturevalue("_owned_coverage_key_metadata")


def _run(*args, marker=True, operator=False):
    return run_cli(*args, operator=operator, trusted=marker)


def _pairs(rec):
    """(file, function) pairs of a record's functions_analysed rows —
    rows also carry a creation-time integrity stamp, which the
    provenance tests pin separately."""
    return [(fa["file"], fa["function"])
            for fa in rec["functions_analysed"]]


def _run_dir(tmp_path):
    d = tmp_path / "scan-1"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    (d / "checklist.json").write_text(json.dumps({"files": [
        {"path": "a.c", "lines": 100, "items": [
            {"name": "f1", "line_start": 0, "line_end": 20},
            {"name": "f2", "line_start": 30, "line_end": 60},
        ]}]}))
    (d / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
    return d


def test_store_view_renders(tmp_path):
    r = _run(str(_run_dir(tmp_path)), "--store")
    assert r.returncode == 0, r.stderr
    assert "Coverage (persistent store)" in r.stdout
    # Both functions are semgrep(static)-covered, neither LLM -> LLM gap of 2.
    assert "no LLM review:  2" in r.stdout
    assert "a.c:f1" in r.stdout


def test_store_refuses_without_trust_marker(tmp_path):
    r = _run(str(_run_dir(tmp_path)), "--store", marker=False)
    assert r.returncode == 2
    assert "internal dispatch" in r.stderr


def test_import_gcov_persists_and_shows_runtime(tmp_path):
    # Fixture-based (no gcc needed): a .gcov whose executed lines fall in f1's
    # range. --import should parse, mark the durable store, and persist.
    run = _run_dir(tmp_path)
    gdir = tmp_path / "gcov"
    gdir.mkdir()
    (gdir / "a.c.gcov").write_text(
        "        -:    0:Source:a.c\n"
        "        9:    5:int f1(void){\n"
        "    #####:   25:  dead();\n")
    imp = _run(str(run), "--import", str(gdir))
    assert imp.returncode == 0, imp.stderr
    assert "Imported" in imp.stdout
    assert (run / "coverage.json").exists()            # persisted
    # The default report now shows runtime coverage non-zero.
    rep = _run(str(run))
    assert rep.returncode == 0, rep.stderr
    assert "runtime" in rep.stdout
    assert "runtime      0 (0.0%)" not in rep.stdout


def test_help_flag_prints_usage(tmp_path):
    # Pre-fix --help was silently ignored and the summary ran instead.
    res = _run("--help")
    assert res.returncode == 0
    assert "Usage:" in res.stdout
    assert "--mark" in res.stdout


def test_run_listing_shows_target_path(tmp_path):
    # The acquisition stamp's "source" is the acquisition KIND
    # ("directory"), not a target; the listing must show the real path.
    d = tmp_path / "scan-1"
    d.mkdir()
    (d / ".raptor-run.json").write_text(json.dumps({
        "command": "scan", "status": "completed",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "target_path": "/repos/myproj",
        "manifest": {"target": {"source": "directory"}},
    }))
    (d / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
    res = _run(str(d))
    assert "target: /repos/myproj" in res.stdout
    assert "target: directory" not in res.stdout


def _project_fixture(tmp_path):
    """Project dir + run dir + target source so mark journaling engages."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.c").write_text(
        "int f1(void) {\n  return 1;\n}\n" + "\n" * 10)
    proj = tmp_path / "proj"
    run = proj / "audit-1"
    run.mkdir(parents=True)
    (run / ".raptor-run.json").write_text("{}")
    (proj / "checklist.json").write_text(json.dumps({
        "target_path": str(target),
        "files": [{"path": "a.c", "lines": 13, "items": [
            {"name": "f1", "line_start": 1, "line_end": 3},
        ]}],
    }))
    return proj, run


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_journals_to_project_index(tmp_path):
    proj, run = _project_fixture(tmp_path)
    res = _run(str(run), "--mark", "a.c:f1", operator=True)
    assert "journaled to project index" in res.stdout, res.stderr
    index = json.loads((proj / "review-journal-index.json").read_text())
    rows = list(index["entries"].values())
    assert len(rows) == 1
    row = rows[0]
    assert (row["file"], row["function"]) == ("a.c", "f1")
    assert row["producer"] == "mark"
    # The operator harness presents a corroborated interactive
    # context, so the invocation-context stamp records operator tier.
    assert row["model"] == "operator"
    assert row["verdict"] == "clean"
    assert row["source_hash"]        # target resolvable → hash-aware


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_unmark_neutralises_journaled_mark(tmp_path):
    proj, run = _project_fixture(tmp_path)
    _run(str(run), "--mark", "a.c:f1", operator=True)
    _run(str(run), "--unmark", "a.c:f1", operator=True)
    index = json.loads((proj / "review-journal-index.json").read_text())
    rows = list(index["entries"].values())
    assert len(rows) == 1              # same key — latest-wins replaced it
    assert rows[0]["verdict"] == "error"


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_skips_unmatched_and_reports_count(tmp_path):
    # A mark naming a (file, item) pair absent from the inventory must not
    # record phantom review credit — and must be reported, not silently
    # counted as marked.
    run = _run_dir(tmp_path)
    res = _run(str(run), "--mark", "a.c:f1", "a.c:ghost", operator=True)
    assert res.returncode == 0, res.stderr
    assert "Marked 1 item as reviewed (1 unmatched)" in res.stdout
    assert "a.c:ghost" in res.stderr
    rec = json.loads((run / "coverage-llm.json").read_text())
    assert _pairs(rec) == [("a.c", "f1")]
    # Operator marks are stamped at creation, tool-bound: the row must
    # verify under the record's own tool label (review-suppression
    # authority in the gap fold's covered set).
    from core.coverage import journal_mac
    assert journal_mac.coverage_row_provenance(
        rec["functions_analysed"][0], "llm") == journal_mac.ROW_VERIFIED


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_file_skips_unmatched_and_reports_count(tmp_path):
    run = _run_dir(tmp_path)
    marks = tmp_path / "marks.json"
    marks.write_text(json.dumps([
        {"file": "a.c", "item": "f1"},
        {"file": "a.c", "item": "f2"},
        {"file": "a.c", "item": "no_such_item"},
        {"file": "missing.c", "item": "f1"},
    ]))
    res = _run(str(run), "--mark-file", str(marks), operator=True)
    assert res.returncode == 0, res.stderr
    assert "Marked 2 items as reviewed (2 unmatched)" in res.stdout
    assert "a.c:no_such_item" in res.stderr
    assert "missing.c:f1" in res.stderr
    rec = json.loads((run / "coverage-llm.json").read_text())
    assert {(fa["file"], fa["function"]) for fa in rec["functions_analysed"]} \
        == {("a.c", "f1"), ("a.c", "f2")}


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_accepts_tool_spelled_paths(tmp_path):
    # The store importer resolves functions_analysed paths via
    # _to_inventory_path (exact / ./ strip / basename / suffix match) —
    # absolute and ./-prefixed spellings must earn credit here too, and
    # must be stored under the inventory key so the fold joins.
    run = _run_dir(tmp_path)
    res = _run(str(run), "--mark", "/some/build/root/a.c:f1", "./a.c:f2",
               operator=True)
    assert res.returncode == 0, res.stderr
    assert "Marked 2 items as reviewed in" in res.stdout
    assert "unmatched" not in res.stdout
    rec = json.loads((run / "coverage-llm.json").read_text())
    assert {(fa["file"], fa["function"]) for fa in rec["functions_analysed"]} \
        == {("a.c", "f1"), ("a.c", "f2")}


def test_mark_with_known_empty_inventory_refuses_unknown_items(tmp_path):
    # A measured empty item set is still an inventory. A guessed name
    # must not be reported as reviewed or acquire a durable journal mark.
    d = tmp_path / "scan-1"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    (d / "checklist.json").write_text(json.dumps(
        {"files": [{"path": "a.c", "lines": 100, "items": []}]}))
    res = _run(str(d), "--mark", "a.c:f1", operator=True)
    assert res.returncode == 0, res.stderr
    assert "Marked 0 items as reviewed (1 unmatched)" in res.stdout
    assert "no checklist item matches a.c:f1" in res.stderr
    rec = json.loads((d / "coverage-llm.json").read_text())
    assert _pairs(rec) == []
    from core.coverage.journal import load_entries
    assert not load_entries(d)
    assert "journaled" not in res.stdout
    assert not (tmp_path / "review-journal-index.json").exists()


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_items_key_supersedes_legacy_functions(tmp_path):
    # The store fold ignores legacy `functions` whenever the `items` key
    # is present (even empty) — the gate must refuse exactly what the
    # fold would never credit.
    d = tmp_path / "scan-1"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    (d / "checklist.json").write_text(json.dumps({"files": [
        {"path": "a.c", "lines": 100, "items": [],
         "functions": [{"name": "legacy_f", "line_start": 1, "line_end": 5}]},
        {"path": "b.c", "lines": 100, "items": [
            {"name": "g1", "line_start": 1, "line_end": 5}]},
    ]}))
    res = _run(str(d), "--mark", "b.c:g1", "a.c:legacy_f", operator=True)
    assert res.returncode == 0, res.stderr
    assert "Marked 1 item as reviewed (1 unmatched)" in res.stdout
    assert "a.c:legacy_f" in res.stderr
    rec = json.loads((d / "coverage-llm.json").read_text())
    assert _pairs(rec) == [("b.c", "g1")]


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_mark_without_project_context_stays_record_only(tmp_path):
    d = tmp_path / "standalone-run"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    res = _run(str(d), "--mark", "a.c:f1", operator=True)
    assert "journaled" not in res.stdout
    assert not (tmp_path / "review-journal-index.json").exists()
    rec = json.loads((d / "coverage-llm.json").read_text())
    assert _pairs(rec) == [("a.c", "f1")]


def _standalone_fixture(tmp_path):
    project, run = _project_fixture(tmp_path)
    inventory = project / "checklist.json"
    (run / "checklist.json").write_bytes(inventory.read_bytes())
    inventory.unlink()
    return run


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_standalone_operator_mark_and_unmark_use_run_journal(tmp_path):
    from core.audit.gaps import compute_gaps
    from core.coverage import journal_mac
    from core.coverage.journal import load_entries
    from core.coverage.record import load_records

    run = _standalone_fixture(tmp_path)
    assert not (run.parent / "checklist.json").exists()
    result = _run(str(run), "--mark", "a.c:f1", operator=True)
    assert result.returncode == 0, result.stderr
    assert "journaled to run journal" in result.stdout
    entries = load_entries(run, fresh=True)
    assert len(entries) == 1
    row = entries[0]
    assert (row.file, row.function, row.producer, row.model) == ("a.c", "f1", "mark", "operator")
    assert row.source_hash and "[mark-context]" in row.body
    assert journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
    checklist = json.loads((run / "checklist.json").read_text())
    assert not compute_gaps(checklist, list(load_records(run)), out_dir=run)
    assert _run(str(run), "--mark", "a.c:f1", operator=True).returncode == 0
    assert len(load_entries(run, fresh=True)) == 1

    withdrawn = _run(str(run), "--unmark", "a.c:f1", operator=True)
    assert withdrawn.returncode == 0, withdrawn.stderr
    entries = load_entries(run, fresh=True)
    assert [entry.verdict for entry in entries] == ["clean", "error"]
    assert all(journal_mac.entry_provenance(entry) == journal_mac.ROW_VERIFIED for entry in entries)
    assert {gap["name"] for gap in compute_gaps(checklist, list(load_records(run)), out_dir=run)} == {"f1"}
    assert not (run.parent / "review-journal-index.json").exists()
    assert not (run / "review-journal-index.json").exists()


@pytest.mark.usefixtures("_owned_operator_summary_metadata")
@pytest.mark.parametrize("operator, flags", [(True, ("--map-grade",)), (False, ())])
def test_standalone_map_and_agent_marks_do_not_gain_review_credit(tmp_path, operator, flags):
    from core.audit.gaps import compute_gaps
    from core.coverage.journal import load_entries
    from core.coverage.record import load_records

    run = _standalone_fixture(tmp_path)
    result = _run(str(run), "--mark", "a.c:f1", *flags, operator=operator)
    assert result.returncode == 0, result.stderr
    assert "examined (map-grade)" in result.stdout
    assert not load_entries(run)
    assert not (run / "coverage-llm.json").exists()
    checklist = json.loads((run / "checklist.json").read_text())
    assert {gap["name"] for gap in compute_gaps(checklist, list(load_records(run)), out_dir=run)} == {"f1"}
    assert not (run.parent / "review-journal-index.json").exists()


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_journaled_mark_suppresses_audit_gap(tmp_path):
    # The full loop: operator --mark → journal index → compute_gaps fold.
    proj, run = _project_fixture(tmp_path)
    _run(str(run), "--mark", "a.c:f1", operator=True)

    from core.audit.gaps import compute_gaps
    checklist = json.loads((proj / "checklist.json").read_text())
    fresh_run = proj / "audit-2"
    fresh_run.mkdir()
    gaps = compute_gaps(
        checklist, [], out_dir=fresh_run, project_dir=proj,
    )
    assert "f1" not in {g["name"] for g in gaps}
    # And the withdrawal restores the gap.
    _run(str(run), "--unmark", "a.c:f1", operator=True)
    gaps = compute_gaps(
        checklist, [], out_dir=fresh_run, project_dir=proj,
    )
    assert "f1" in {g["name"] for g in gaps}


def test_agent_context_mark_never_suppresses_audit_gap(tmp_path):
    # Review-grade marks are operator-tier: the plain (non-interactive)
    # harness is an agent context, so its plain --mark demotes to
    # map-grade — a notice is printed, no review journal row exists,
    # and the function stays in the review gap.
    proj, run = _project_fixture(tmp_path)
    res = _run(str(run), "--mark", "a.c:f1")
    assert res.returncode == 0, res.stderr
    assert "review-grade marks are operator-tier" in res.stdout
    assert "examined (map-grade)" in res.stdout
    assert "journaled to project index" not in res.stdout
    assert not (proj / "review-journal-index.json").exists()
    assert not (run / "coverage-llm.json").exists()

    from core.audit.gaps import compute_gaps
    checklist = json.loads((proj / "checklist.json").read_text())
    fresh_run = proj / "audit-2"
    fresh_run.mkdir()
    gaps = compute_gaps(
        checklist, [], out_dir=fresh_run, project_dir=proj,
    )
    assert "f1" in {g["name"] for g in gaps}


class TestBoundedReads:
    def test_every_load_json_is_capped(self):
        """Run-dir/operator JSON reads must carry the shared 64MB
        artifact ceiling — the sibling raptor-review caps the same
        files, calling an unbounded read "an OOM lever"."""
        import re
        src = CLI.read_text(encoding="utf-8")
        for m in re.finditer(r"load_json\(([^;]*?)\)\s", src):
            call = m.group(1)
            assert "max_bytes" in call, (
                f"uncapped load_json call: load_json({call})"
            )


def test_gaps_output_scrubs_hostile_target_names(tmp_path):
    # File/function names come from the SCANNED target's checklist --
    # a hostile repo controls those bytes; the gaps listing prints
    # straight to the operator's terminal and must escape ESC/BEL.
    d = tmp_path / "scan-evil"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    evil_file = "evil\x1b]0;pwn\x07.c"
    (d / "checklist.json").write_text(json.dumps({"files": [
        {"path": evil_file, "lines": 100, "items": [
            {"name": "f\x1b[2J1", "line_start": 0, "line_end": 20},
        ]}]}))
    (d / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": [evil_file],
         "timestamp": "t"}))
    r = _run(str(d), "--gaps")
    assert r.returncode == 0, r.stderr
    assert "\x1b" not in r.stdout and "\x07" not in r.stdout
    assert "pwn" in r.stdout  # content survives, escaped

    r2 = _run(str(d), "--store")
    assert r2.returncode == 0, r2.stderr
    assert "\x1b" not in r2.stdout and "\x07" not in r2.stdout


def test_gaps_listing_is_one_line_per_gap(tmp_path):
    # File names may legally contain "\n" — a checklist path carrying
    # a newline plus status text must not forge an extra listing line
    # (e.g. a fake "all examined" verdict under the real header).
    d = tmp_path / "scan-forge"
    d.mkdir()
    (d / ".raptor-run.json").write_text("{}")
    forged = "x.c\nAll reviewable items examined by an LLM."
    (d / "checklist.json").write_text(json.dumps({"files": [
        {"path": forged, "lines": 100, "items": [
            {"name": "f1", "line_start": 0, "line_end": 20},
        ]}]}))
    (d / "coverage-semgrep.json").write_text(json.dumps(
        {"tool": "semgrep", "files_examined": [forged],
         "timestamp": "t"}))
    r = _run(str(d), "--gaps")
    assert r.returncode == 0, r.stderr
    lines = r.stdout.rstrip("\n").split("\n")
    # Header plus exactly ONE gap line; the forged status text stays
    # inside that line, escaped, never a standalone line.
    assert lines[0].startswith("1 item")
    gap_lines = [ln for ln in lines[1:] if ln]
    assert len(gap_lines) == 1
    assert "\\x0a" in gap_lines[0]  # the newline arrives escaped
