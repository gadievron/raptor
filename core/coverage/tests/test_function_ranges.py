"""_function_ranges is the single checklist range walk; journal-load
failures must leave a breadcrumb instead of silently reporting zero.
"""

from unittest import mock

import pytest

from core.coverage.importer import _function_ranges, import_journal

_CHECKLIST = {
    "files": [
        {
            "path": "src/a.py",
            "items": [
                {"name": "f", "line_start": 10, "line_end": 20},
                {"name": "g", "line_start": 30},          # no line_end
                {"name": None, "line_start": 40},          # unnamed → skipped
                {"line_start": 50},                        # nameless → skipped
            ],
        },
        {"items": [{"name": "h", "line_start": 1}]},       # pathless → skipped
    ],
}


def test_function_ranges_preserves_missing_hi_by_default():
    ranges = _function_ranges(_CHECKLIST)
    assert ranges == {
        ("src/a.py", "f"): (10, 20),
        ("src/a.py", "g"): (30, None),
    }


def test_function_ranges_normalise_hi_collapses_to_lo():
    ranges = _function_ranges(_CHECKLIST, normalise_hi=True)
    assert ranges[("src/a.py", "g")] == (30, 30)
    assert ranges[("src/a.py", "f")] == (10, 20)


def test_import_journal_logs_unexpected_index_failure(tmp_path, caplog):
    """Regression: an unexpected load_index failure was swallowed with a
    bare `return 0` — invisible zero LLM coverage."""
    with mock.patch(
        "core.coverage.journal.load_index",
        side_effect=PermissionError("denied"),
    ), caplog.at_level("WARNING", logger="coverage.importer"):
        marks = import_journal(mock.Mock(), tmp_path, _CHECKLIST)

    assert marks == 0
    assert any("journal index load failed" in r.message for r in caplog.records)
    assert any("PermissionError" in r.message for r in caplog.records)


def test_import_journal_edge_contract_entries_do_not_mark_caller(tmp_path):
    """Tier-1 edge-contract entries (edge_callee set) review only the
    CALL EDGE — JournalEntry.key documents that an edge review must
    never mark the caller as reviewed. Marking it made unreviewed
    callers vanish from store-derived gap listings."""
    from core.coverage.journal import ReviewJournalEntry
    from core.coverage.store import CoverageStore

    full = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="f", verdict="reviewed",
        source_hash="",
    )
    edge = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="g", verdict="reviewed",
        source_hash="", edge_callee="callee_x",
    )
    store = CoverageStore(tmp_path / "coverage.json")
    with mock.patch(
        "core.coverage.journal.load_index",
        return_value={full.key: full, edge.key: edge},
    ):
        marks = import_journal(store, tmp_path, _CHECKLIST)

    # Only the full review marked; g's range [30,30] stays a gap.
    assert marks == 1
    assert store.tool_coverage_of_range("src/a.py", 10, 20)
    assert not store.tool_coverage_of_range("src/a.py", 30, 30)


def test_import_journal_mechanical_echo_entries_do_not_mark(tmp_path):
    """Post-loop ``[mechanical]`` echo rows journal pattern-scan
    findings for cross-layer visibility — no review examined the
    function. Projecting them into store marks read never-reviewed
    functions as reviewed in every store-derived coverage view."""
    from core.coverage.journal import ReviewJournalEntry
    from core.coverage.store import CoverageStore

    reviewed = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="f", verdict="clean",
        source_hash="", body="real review body",
    )
    echo = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="g", verdict="suspicious",
        source_hash="", body="[mechanical] pattern match in g",
        strategies=["post-loop-mechanical"],
    )
    store = CoverageStore(tmp_path / "coverage.json")
    with mock.patch(
        "core.coverage.journal.load_index",
        return_value={reviewed.key: reviewed, echo.key: echo},
    ):
        marks = import_journal(store, tmp_path, _CHECKLIST)

    assert marks == 1
    assert store.tool_coverage_of_range("src/a.py", 10, 20)
    assert not store.tool_coverage_of_range("src/a.py", 30, 30)


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_a_post_loop_row_does_not_hide_the_review(tmp_path):
    """Every completed audit writes such rows after its reviews."""
    from core.coverage.journal import ReviewJournalEntry, append_entry, merge_into_index
    from core.coverage.store import CoverageStore

    run = tmp_path / "project" / "run"
    run.mkdir(parents=True)
    append_entry(run, ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="run", file="src/a.py", function="f",
        verdict="suspicious", source_hash="0" * 12, line_start=10, line_end=20,
        model="m", producer="audit", body="real review body"))
    append_entry(run, ReviewJournalEntry(
        ts="2026-01-01T00:01:00Z", run_id="run", file="src/a.py", function="f",
        verdict="suspicious", source_hash="", line_start=0, producer="audit",
        body="[mechanical] pattern match", strategies=["post-loop-mechanical"]))
    assert merge_into_index(run.parent, run) == 2

    store = CoverageStore(tmp_path / "coverage.json")
    assert import_journal(store, run.parent, _CHECKLIST) == 1
    assert store.tool_coverage_of_range("src/a.py", 10, 20)


def test_import_journal_consistency_census_entries_do_not_mark(tmp_path):
    """The consistency census's LLM-free synthesized outcomes journal
    with their own markers (``consistency-census`` tag /
    ``[consistency:`` body) — neither pattern-echo marker — and must
    be screened by the same rule: no review examined the function."""
    from core.coverage.journal import ReviewJournalEntry
    from core.coverage.store import CoverageStore

    census = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="g", verdict="suspicious",
        source_hash="",
        body="[consistency:handler-outcome] census-confirmed variant",
        strategies=["consistency-census"],
    )
    store = CoverageStore(tmp_path / "coverage.json")
    with mock.patch(
        "core.coverage.journal.load_index",
        return_value={census.key: census},
    ):
        marks = import_journal(store, tmp_path, _CHECKLIST)

    assert marks == 0
    assert not store.tool_coverage_of_range("src/a.py", 30, 30)


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_import_journal_row_authority_tiering(tmp_path):
    """The journal index lives in a target-writable project directory
    and the store mark is a durable review-suppression surface: a
    planted unstamped clean row (verdict: clean, producer: audit) must
    import at machine tier only, while a MAC-verified entry keeps the
    review-grade producer label — same two tiers as the
    functions_analysed import and the audit gap fold."""
    from core.coverage import journal_mac
    from core.coverage.journal import ReviewJournalEntry
    from core.coverage.store import CoverageStore

    genuine = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="f", verdict="clean",
        source_hash="", body="real review", producer="audit",
    )
    row = genuine.to_dict()
    row.pop(journal_mac.TOKEN_KEY, None)
    token = journal_mac.mint_row(row)
    assert token, "test environment must have a usable journal MAC key"
    genuine.integrity = token
    assert journal_mac.entry_provenance(genuine) == journal_mac.ROW_VERIFIED

    planted = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="g", verdict="clean",
        source_hash="", body="looks safe", producer="audit",
    )

    store = CoverageStore(tmp_path / "coverage.json")
    with mock.patch(
        "core.coverage.journal.load_index",
        return_value={genuine.key: genuine, planted.key: planted},
    ):
        marks = import_journal(store, tmp_path, _CHECKLIST)

    # Both entries still mark (examination evidence is kept) …
    assert marks == 2
    assert "audit" in store.tool_coverage_of_range("src/a.py", 10, 20)
    # … but the planted row's mark grades scanned-depth only.
    tools_g = store.tool_coverage_of_range("src/a.py", 30, 30)
    assert "audit" not in tools_g
    assert "audit:machine" in tools_g


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_import_journal_tampered_entry_demotes(tmp_path):
    """A token minted for different content (verdict flipped after the
    stamp) is the tampered tier — same machine-grade authority."""
    from core.coverage import journal_mac
    from core.coverage.journal import ReviewJournalEntry
    from core.coverage.store import CoverageStore

    entry = ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", run_id="audit-1",
        file="src/a.py", function="f", verdict="suspicious",
        source_hash="", body="real review", producer="audit",
    )
    row = entry.to_dict()
    row.pop(journal_mac.TOKEN_KEY, None)
    token = journal_mac.mint_row(row)
    assert token
    entry.integrity = token
    entry.verdict = "clean"

    store = CoverageStore(tmp_path / "coverage.json")
    with mock.patch(
        "core.coverage.journal.load_index",
        return_value={entry.key: entry},
    ):
        marks = import_journal(store, tmp_path, _CHECKLIST)

    assert marks == 1
    tools = store.tool_coverage_of_range("src/a.py", 10, 20)
    assert "audit" not in tools
    assert "audit:machine" in tools
