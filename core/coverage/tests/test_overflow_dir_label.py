"""Directory-granularity rollup labels for the aggregating merge.

The bare first-component split mislabelled the edges: a top-level
file's own name leaked as a pseudo-directory (one rollup row per file,
defeating the cascade's row reduction) and an absolute path yielded
the empty string.
"""

from __future__ import annotations

import pytest

import core.coverage.journal as journal_mod
from core.coverage.journal import ReviewJournalEntry, now_iso


def _entry(i: int, file: str) -> ReviewJournalEntry:
    return ReviewJournalEntry(
        ts=now_iso(),
        run_id="run-x",
        file=file,
        function=f"fn{i}",
        verdict="clean",
        source_hash=f"hash{i}",
    )


@pytest.mark.parametrize("file,label", [
    ("src/sub/a.c", "src"),
    ("top.c", "."),
    ("/abs/path/b.c", "/abs"),
    ("/c.c", "/c.c"),
])
def test_dir_label_edges(file: str, label: str) -> None:
    assert journal_mod._overflow_dir_label(_entry(0, file)) == label


def test_top_level_files_fold_into_one_dir_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Four distinct top-level files exceed the row cap at file
    # granularity; grouping them under "." keeps the cascade at dir
    # granularity instead of leaking one pseudo-directory per file
    # and collapsing all the way to a single total row.
    monkeypatch.setattr(journal_mod, "_MAX_ROLLUP_ROWS", 2)
    entries = [_entry(i, f"f{i}.c") for i in range(4)]
    record = journal_mod._aggregate_overflow(entries)
    assert record["granularity"] == "dir"
    (row,) = record["rollups"]
    assert row["path"] == "."
    assert row["identities"] == 4
