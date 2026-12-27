"""Catalogue SQLite tuning: WAL pragmas and per-batch (not per-file)
commits keep indexing output and checkpointing semantics identical.

The catalogue used to open its store with no pragmas (DELETE rollback
journal, synchronous=FULL) and commit once per indexed file — ~2 fsyncs
per repo file. It now applies the repo's hot-store pragma discipline
(busy_timeout, journal_mode=WAL, synchronous=NORMAL) and commits once
per advance() batch. These tests pin: the pragmas, the commit count, a
golden comparison of final catalogue contents between batched multi-call
indexing with close/reopen checkpoints and a single-shot run, and that a
committed batch is durable (visible to an independent connection while
the first is still open).
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from core.audit.cross_entry import Limits
from core.audit.cross_entry.catalogue import Catalogue, _retrieval_terms


def _tree(tmp_path: Path, count: int = 5) -> tuple[Path, Path]:
    root = tmp_path / "src"
    root.mkdir()
    sub = root / "sub"
    sub.mkdir()
    for n in range(count):
        (root / f"{n}.c").write_text(
            f"void f{n}(struct state *p) {{ p->len = {n}; }}"
        )
    (sub / "deep.c").write_text("void g(struct other *q) { q->novel = 1; }")
    out = tmp_path / "out"
    out.mkdir()
    return root, out


def _snapshot(cat: Catalogue) -> dict:
    """Comparable view of everything indexing produced."""
    rows = cat.db.execute(
        "SELECT path, sha, status, error, version FROM files ORDER BY path"
    ).fetchall()
    terms = cat.db.execute(
        "SELECT term, path FROM terms ORDER BY term, path"
    ).fetchall()
    summary = cat.summary()
    summary.pop("catalogue")  # differs per tmp dir by construction
    return {
        "files": [tuple(r) for r in rows],
        "terms": [tuple(r) for r in terms],
        "summary": summary,
    }


class _CommitCountingDb:
    """Delegating wrapper that counts commit() calls on the live store."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self.commits = 0

    def commit(self) -> None:
        self.commits += 1
        self._conn.commit()

    def __getattr__(self, name: str):
        return getattr(self._conn, name)


def test_store_applies_hot_store_pragmas(tmp_path):
    root, out = _tree(tmp_path)
    with closing(Catalogue(root, out)) as cat:
        assert cat.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        # synchronous: 1 = NORMAL (commits survive process death; only a
        # power loss can roll back the most recent batch, which stays
        # 'pending' and re-indexes).
        assert cat.db.execute("PRAGMA synchronous").fetchone()[0] == 1
        assert cat.db.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_advance_commits_per_batch_not_per_file(tmp_path):
    root, out = _tree(tmp_path, count=7)
    with closing(Catalogue(root, out)) as cat:
        cat.begin()
        counter = _CommitCountingDb(cat.db)
        cat.db = counter  # type: ignore[assignment]
        summary = cat.advance(Limits())
        assert summary["index_complete"]
        assert summary["batch_files"] == 8
        # One commit for the batch plus one from the completion sweep —
        # never one per file/directory (the old path committed 10+ times
        # for this tree: 8 files + 2 directories).
        assert counter.commits == 2


def test_batched_indexing_output_matches_single_shot(tmp_path):
    root, out_a = _tree(tmp_path)
    out_b = tmp_path / "out_b"
    out_b.mkdir()

    # Single-shot run: everything in one advance() call.
    with closing(Catalogue(root, out_a)) as single:
        single.begin()
        single.advance(Limits())
        golden = _snapshot(single)

    # Batched run: one file per advance(), with a full close/reopen
    # between calls (the checkpoint contract a crash recovery relies on).
    limits = replace(Limits(), index_batch_files=1)
    for _ in range(40):
        with closing(Catalogue(root, out_b)) as cat:
            cat.begin()
            if cat.advance(limits)["index_complete"]:
                break
    else:
        raise AssertionError("batched indexing never completed")

    with closing(Catalogue(root, out_b)) as cat:
        assert _snapshot(cat) == golden
        assert cat.matching_files({"field:novel"}) == ["sub/deep.c"]

    # The golden contents themselves match an independent term
    # extraction over the fixture sources.
    expected = sorted(
        (term, "0.c")
        for term in _retrieval_terms(
            "void f0(struct state *p) { p->len = 0; }"
        )
    )
    assert [t for t in golden["terms"] if t[1] == "0.c"] == expected


def test_batch_commit_is_visible_to_an_independent_connection(tmp_path):
    root, out = _tree(tmp_path, count=3)
    with closing(Catalogue(root, out)) as cat:
        cat.begin()
        assert cat.advance(Limits())["index_complete"]
        # Durability probe: a separate connection (a stand-in for the
        # next process after a crash) sees the committed batch while the
        # first connection is still open.
        with closing(sqlite3.connect(cat.path)) as probe:
            indexed = probe.execute(
                "SELECT count(*) FROM files WHERE status='indexed'"
            ).fetchone()[0]
        assert indexed == 4
