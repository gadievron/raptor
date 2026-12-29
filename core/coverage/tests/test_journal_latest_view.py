"""Cache-maintained latest-per-key view behind ``latest_entries``.

The audit context builder queries the latest entry per reviewed
function (twice). Each call used to re-collapse the WHOLE loaded
journal — quadratic once the journal itself scales with the reviewed
set. The view now memoizes on the load-cache record: built once per
cached parse, carried incrementally across active-shard extensions
by folding only the delta rows, and dropped whenever the fold cannot
locally prove equivalence.

The invariant under test (differential equivalence): the maintained
view is always equal — same keys, same chosen rows — to a
from-scratch collapse of the same load, including across appends,
rolls, re-emission pruning, hostile back-dated rows, and shed
records; and every guard fails toward a full recollapse, never
toward a wrong view.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from core.coverage import journal as journal_mod
from core.coverage.journal import (
    ReviewJournalEntry,
    append_entry,
    invalidate_load_cache,
    journal_shard_paths,
    latest_entries,
    latest_entry,
    load_entries,
    now_iso,
)


@pytest.fixture(autouse=True)
def _clean_cache():
    """Use a private load cache; publish and restore it under its lock."""
    cache_patch = pytest.MonkeyPatch()
    try:
        with journal_mod._load_cache_lock:
            cache_patch.setattr(journal_mod, "_load_cache", {})
        yield
    finally:
        with journal_mod._load_cache_lock:
            cache_patch.undo()


# ── helpers ──────────────────────────────────────────────────────────

def _ts(i: int) -> str:
    """Strictly monotone microsecond ISO stamp for row *i*."""
    return f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}.{i % 1_000_000:06d}Z"


def _line(i: int, *, key: int | None = None, verdict: str = "clean",
          reused: bool = False, body: str | None = None,
          ts: str | None = None) -> bytes:
    """One raw journal line; ``key`` reuses row *key*'s identity
    fields (file/function/source_hash) so twins and supersedes can be
    built explicitly while ``ts`` stays row-*i*'s."""
    ident = key if key is not None else i
    d: dict[str, Any] = {
        "ts": ts if ts is not None else _ts(i),
        "run_id": "run-x",
        "file": f"src/f{ident}.c",
        "function": f"fn{ident}",
        "verdict": verdict,
        "source_hash": f"hash{ident}",
        "schema_version": 1,
    }
    if reused:
        d["reused"] = True
    if body is not None:
        d["body"] = body
    return json.dumps(d).encode() + b"\n"


def _age_all(out_dir: Path, seconds: int = 60) -> None:
    """Back-date every shard past the racy window so identity-serves
    and sealed pins are eligible."""
    for shard in journal_shard_paths(out_dir):
        if shard.is_file():
            st = os.stat(shard)
            ns = st.st_mtime_ns - seconds * 1_000_000_000
            os.utime(shard, ns=(ns, ns))


def _record(out_dir: Path) -> journal_mod._CachedLoad | None:
    with journal_mod._load_cache_lock:
        return journal_mod._load_cache.get(os.path.realpath(out_dir))


def _scratch_collapse(out_dir: Path) -> dict[str, ReviewJournalEntry]:
    """The from-scratch oracle: a fresh parse collapsed by the shared
    fold — never the memoized view (fresh bypasses it by contract)."""
    return journal_mod._latest_collapse(load_entries(out_dir, fresh=True))


def _assert_equivalent(
    maintained: dict[str, ReviewJournalEntry],
    scratch: dict[str, ReviewJournalEntry],
) -> None:
    """Same keys AND same chosen rows (field-wise entry equality)."""
    assert maintained.keys() == scratch.keys()
    for k, entry in scratch.items():
        assert maintained[k] == entry, f"view chose a different row for {k}"


@pytest.fixture
def collapse_counter(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Count full latest-per-key collapses: the incremental carry's
    whole point is that extensions do NOT add to this."""
    counter = {"calls": 0}
    real = journal_mod._latest_collapse

    def counting(
        entries: Iterable[ReviewJournalEntry],
    ) -> dict[str, ReviewJournalEntry]:
        counter["calls"] += 1
        return real(entries)

    monkeypatch.setattr(journal_mod, "_latest_collapse", counting)
    return counter


class TestDifferentialEquivalence:
    def test_multishard_duplicates_and_supersedes(
        self, tmp_path: Path,
    ) -> None:
        # Duplicates (reused re-emission twins, pruned at load),
        # superseded rows (same key, newer ts), spread over 3 shards.
        run = tmp_path / "run"
        run.mkdir()
        shard1 = b"".join([
            _line(0, reused=True), _line(1), _line(2), _line(3),
        ])
        shard2 = b"".join([
            _line(4, key=1, verdict="suspicious"),   # supersedes fn1
            _line(5, key=0, reused=True),            # twin of row 0
            _line(6),
        ])
        shard3 = b"".join([
            _line(7, key=2, verdict="error"),        # supersedes fn2
            _line(8),
        ])
        (run / "review-journal.jsonl").write_bytes(shard1)
        (run / "review-journal.002.jsonl").write_bytes(shard2)
        (run / "review-journal.003.jsonl").write_bytes(shard3)
        _age_all(run)

        maintained = latest_entries(run)          # builds the view
        served = latest_entries(run)              # serves the view
        scratch = _scratch_collapse(run)

        _assert_equivalent(maintained, scratch)
        _assert_equivalent(served, scratch)
        assert maintained["src/f1.c:fn1"].verdict == "suspicious"
        assert maintained["src/f2.c:fn2"].verdict == "error"

    def test_equivalence_survives_extension(
        self, tmp_path: Path,
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(b"".join([
            _line(0, reused=True), _line(1), _line(2),
        ]))
        (run / "review-journal.002.jsonl").write_bytes(b"".join([
            _line(3),
        ]))
        _age_all(run)
        latest_entries(run)                       # view built

        # Append: a supersede, a new key, and a re-emission twin the
        # final prune folds against the OLD shard's row.
        with open(run / "review-journal.002.jsonl", "ab") as fh:
            fh.write(_line(10, key=1, verdict="finding"))
            fh.write(_line(11))
            fh.write(_line(12, key=0, reused=True))
        _age_all(run)

        maintained = latest_entries(run)
        _assert_equivalent(maintained, _scratch_collapse(run))
        assert maintained["src/f1.c:fn1"].verdict == "finding"
        assert "src/f11.c:fn11" in maintained

    def test_returned_dict_is_the_callers_own(
        self, tmp_path: Path,
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(_line(0))
        _age_all(run)
        first = latest_entries(run)
        first.clear()                             # caller mutation
        assert latest_entries(run), (
            "a caller's dict mutation leaked into the cached view"
        )


class TestIncrementalMaintenance:
    @pytest.mark.usefixtures("_owned_coverage_key_metadata")
    def test_extension_folds_without_recollapse(
        self, tmp_path: Path, collapse_counter: dict[str, int],
    ) -> None:
        # The load-bearing incrementality proof: after the one build,
        # append → latest_entries cycles never run a full collapse.
        run = tmp_path / "run"
        run.mkdir()
        for i in range(4):
            append_entry(run, _entry(f"fn{i}"))
        _age_all(run)
        latest_entries(run)
        assert collapse_counter["calls"] == 1     # the build

        for i in range(3):
            append_entry(run, _entry(f"fn{i}", verdict="suspicious"))
            append_entry(run, _entry(f"new{i}"))
            _age_all(run)
            view = latest_entries(run)
            assert view[f"src/a.c:fn{i}"].verdict == "suspicious"
            assert f"src/a.c:new{i}" in view
        assert collapse_counter["calls"] == 1, (
            "an extension re-ran the full collapse instead of folding "
            "the delta"
        )
        _assert_equivalent(latest_entries(run), _scratch_collapse(run))

    @pytest.mark.usefixtures("_owned_coverage_key_metadata")
    def test_roll_during_extension_still_folds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        collapse_counter: dict[str, int],
    ) -> None:
        monkeypatch.setattr(
            journal_mod, "_JOURNAL_SHARD_ROLL_BYTES", 256)
        run = tmp_path / "run"
        run.mkdir()
        append_entry(run, _entry("fn0"))
        _age_all(run)
        latest_entries(run)
        assert collapse_counter["calls"] == 1
        for i in range(1, 6):                     # forces shard rolls
            append_entry(run, _entry(f"fn{i}"))
        _age_all(run)
        view = latest_entries(run)
        assert len(journal_shard_paths(run)) > 1, "no roll happened"
        assert collapse_counter["calls"] == 1, (
            "a shard roll broke the incremental fold"
        )
        _assert_equivalent(view, _scratch_collapse(run))

    @pytest.mark.usefixtures("_owned_coverage_key_metadata")
    def test_identity_serve_reuses_the_view(
        self, tmp_path: Path, collapse_counter: dict[str, int],
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()
        append_entry(run, _entry("fn0"))
        _age_all(run)
        for _ in range(5):
            latest_entries(run)
        assert collapse_counter["calls"] == 1


class TestGuardsFailToRecollapse:
    def test_backdated_delta_row_rebuilds_from_scratch(
        self, tmp_path: Path, collapse_counter: dict[str, int],
    ) -> None:
        # A hostile back-dated row can flip which twin the positional
        # prune keeps vs which row the ts-collapse picks — the fold
        # must refuse and rebuild, and the rebuilt view must equal
        # the from-scratch collapse.
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(b"".join([
            _line(0), _line(1),
        ]))
        _age_all(run)
        latest_entries(run)
        assert collapse_counter["calls"] == 1
        with open(run / "review-journal.jsonl", "ab") as fh:
            fh.write(_line(2, key=0, verdict="suspicious",
                           ts="2020-01-01T00:00:00.000000Z"))
        _age_all(run)
        view = latest_entries(run)
        assert collapse_counter["calls"] == 2, (
            "the fold accepted a non-monotone delta row"
        )
        _assert_equivalent(view, _scratch_collapse(run))
        # Strict > : the back-dated supersede attempt loses.
        assert view["src/f0.c:fn0"].verdict == "clean"

    def test_tied_ts_first_in_file_wins_both_paths(
        self, tmp_path: Path,
    ) -> None:
        # The consumer tie-break convention (matching merge_into_index):
        # strict > on ts, first-in-file wins the tie.
        run = tmp_path / "run"
        run.mkdir()
        tie = "2026-01-01T00:00:01.000001Z"
        (run / "review-journal.jsonl").write_bytes(b"".join([
            _line(0, body="first", ts=tie),
            _line(1, key=0, body="second", ts=tie),
        ]))
        _age_all(run)
        maintained = latest_entries(run)
        scratch = _scratch_collapse(run)
        assert maintained["src/f0.c:fn0"].body == "first"
        _assert_equivalent(maintained, scratch)

    def test_instream_prune_during_delta_rebuilds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        collapse_counter: dict[str, int],
    ) -> None:
        # The retained-entry budget prune rewrites the active list in
        # place mid-extension: the positional delta slice is then
        # unusable and the fold must rebuild instead of guessing.
        monkeypatch.setattr(journal_mod, "_MAX_RETAINED_ENTRIES", 4)
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(b"".join([
            _line(0, reused=True), _line(1, reused=True),
            _line(2, reused=True),
        ]))
        _age_all(run)
        latest_entries(run)
        assert collapse_counter["calls"] == 1
        with open(run / "review-journal.jsonl", "ab") as fh:
            fh.write(_line(3, key=0, reused=True))
            fh.write(_line(4, key=1, reused=True))
            fh.write(_line(5, key=2, reused=True))
        _age_all(run)
        view = latest_entries(run)
        record = _record(run)
        assert record is not None
        assert record.shard_states[-1].pruned > 0, (
            "test setup: the in-stream prune never fired"
        )
        assert collapse_counter["calls"] == 2, (
            "the fold used a positional delta the in-stream prune "
            "invalidated"
        )
        _assert_equivalent(view, _scratch_collapse(run))


class TestFreshAndInvalidation:
    @pytest.mark.usefixtures("_owned_coverage_key_metadata")
    def test_fresh_never_serves_the_memoized_view(
        self, tmp_path: Path,
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()
        append_entry(run, _entry("fn0"))
        _age_all(run)
        latest_entries(run)
        record = _record(run)
        assert record is not None and record.latest_view is not None
        # Poison the memoized view: a spend-side fresh read must
        # reflect disk truth, never this.
        poison = _entry("fn0", verdict="dormant")
        with journal_mod._load_cache_lock:
            record.latest_view["src/a.c:fn0"] = poison
        fresh = latest_entries(run, fresh=True)
        assert fresh["src/a.c:fn0"].verdict == "clean"
        # fresh repopulated the record; the next cached call rebuilds
        # an honest view rather than resurrecting the poisoned one.
        assert latest_entries(run)["src/a.c:fn0"].verdict == "clean"

    def test_invalidate_drops_the_view_with_the_record(
        self, tmp_path: Path,
    ) -> None:
        # The compaction seam: shard swaps call invalidate_load_cache
        # explicitly; the maintained view rides the same record drop.
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(_line(0))
        _age_all(run)
        assert latest_entries(run)["src/f0.c:fn0"].verdict == "clean"
        (run / "review-journal.jsonl").write_bytes(
            _line(1, key=0, verdict="finding"))
        _age_all(run)
        invalidate_load_cache(run)
        view = latest_entries(run)
        assert view["src/f0.c:fn0"].verdict == "finding"
        _assert_equivalent(view, _scratch_collapse(run))


class TestShedInteraction:
    def _sharded(self, tmp_path: Path) -> Path:
        run = tmp_path / "run"
        run.mkdir()
        (run / "review-journal.jsonl").write_bytes(
            b"".join(_line(i, body="x" * 64) for i in range(4)))
        (run / "review-journal.002.jsonl").write_bytes(
            b"".join(_line(i, body="x" * 64) for i in range(4, 8)))
        (run / "review-journal.003.jsonl").write_bytes(
            b"".join(_line(i, body="x" * 64) for i in range(8, 10)))
        _age_all(run)
        return run

    def test_shed_record_pins_no_view_and_stays_correct(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        run = self._sharded(tmp_path)
        sizes = [
            (run / n).stat().st_size
            for n in ("review-journal.jsonl", "review-journal.002.jsonl",
                      "review-journal.003.jsonl")
        ]
        # Cap forces the first sealed shard's rows to shed.
        monkeypatch.setattr(
            journal_mod, "_LOAD_CACHE_MAX_BYTES",
            sizes[1] + sizes[2] + 5)
        view = latest_entries(run)
        record = _record(run)
        assert record is not None
        assert record.shard_states[0].rows_evicted
        assert record.latest_view is None, (
            "a shed record kept a view that pins the freed rows"
        )
        _assert_equivalent(view, _scratch_collapse(run))
        # Steady state: repeated calls stay correct, still no pin.
        again = latest_entries(run)
        record = _record(run)
        assert record is not None and record.latest_view is None
        _assert_equivalent(again, _scratch_collapse(run))

    def test_shedding_an_existing_record_drops_its_view(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        run = self._sharded(tmp_path)
        latest_entries(run)
        record = _record(run)
        assert record is not None and record.latest_view is not None
        with journal_mod._load_cache_lock:
            monkeypatch.setattr(
                journal_mod, "_LOAD_CACHE_MAX_BYTES", 1)
            journal_mod._shed_sealed_rows(record)
        assert record.latest_view is None
        assert record.latest_view_ts_max == ""


def _entry(function: str, *, verdict: str = "clean") -> ReviewJournalEntry:
    return ReviewJournalEntry(
        ts=now_iso(),
        run_id="run-x",
        file="src/a.c",
        function=function,
        verdict=verdict,
        source_hash="h",
    )


class TestSingleEntry:
    def test_cold_lookup_builds_shared_view_and_missing_key_is_none(self, tmp_path):
        (tmp_path / "review-journal.jsonl").write_bytes(_line(0) + _line(1))
        _age_all(tmp_path)
        first = latest_entry(tmp_path, "src/f0.c:fn0")
        assert first is not None and first.verdict == "clean"
        assert latest_entries(tmp_path)[first.key] is first
        assert latest_entry(tmp_path, "missing.c:missing") is None

    @pytest.mark.parametrize("change", ["append", "roll", "replace", "tie", "backdated"])
    def test_lookup_matches_full_view_after_disk_changes(self, tmp_path, change):
        path = tmp_path / "review-journal.jsonl"
        path.write_bytes(_line(0) + _line(1))
        _age_all(tmp_path)
        assert latest_entry(tmp_path, "src/f0.c:fn0").verdict == "clean"
        row = _line(2, key=0, verdict="finding",
                    ts=_ts(0) if change == "tie" else _ts(2))
        if change == "roll":
            (tmp_path / "review-journal.002.jsonl").write_bytes(row)
        elif change == "replace":
            path.write_bytes(row)
        elif change == "backdated":
            path.write_bytes(path.read_bytes() + _line(2, key=0, verdict="finding", ts="2025-01-01T00:00:00Z"))
        else:
            path.write_bytes(path.read_bytes() + row)
        _age_all(tmp_path)
        expected = _scratch_collapse(tmp_path)
        for key in ("src/f0.c:fn0", "src/f1.c:fn1", "missing"):
            assert latest_entry(tmp_path, key) == expected.get(key)
        _assert_equivalent(latest_entries(tmp_path), expected)

    def test_cached_lookup_reads_one_key_without_copying_view(self, tmp_path):
        (tmp_path / "review-journal.jsonl").write_bytes(_line(0))
        _age_all(tmp_path)
        entry = latest_entry(tmp_path, "src/f0.c:fn0")
        record = _record(tmp_path)
        reads = []

        class PointOnly(dict):
            def get(self, key, default=None):
                reads.append(key)
                return super().get(key, default)

            def keys(self):
                pytest.fail("point lookup copied the full view")

            def __iter__(self):
                pytest.fail("point lookup traversed the full view")

        class EntriesWithoutCopy(list):
            def __iter__(self):
                pytest.fail("latest lookup copied the cached entry list")

        with journal_mod._load_cache_lock:
            record.latest_view = PointOnly(record.latest_view)
            record.result_entries = EntriesWithoutCopy(record.result_entries)
        assert latest_entry(tmp_path, entry.key) is entry
        assert reads == [entry.key]

    @pytest.mark.usefixtures("_owned_coverage_key_metadata")
    def test_fresh_lookup_bypasses_cached_winner(self, tmp_path):
        append_entry(tmp_path, _entry("fn0"))
        _age_all(tmp_path)
        latest_entry(tmp_path, "src/a.c:fn0")
        record = _record(tmp_path)
        with journal_mod._load_cache_lock:
            record.latest_view["src/a.c:fn0"] = _entry("fn0", verdict="dormant")
        assert latest_entry(tmp_path, "src/a.c:fn0", fresh=True).verdict == "clean"
        assert latest_entry(tmp_path, "src/a.c:fn0").verdict == "clean"

    def test_shed_lookup_does_not_pin_a_view(self, tmp_path, monkeypatch):
        run = TestShedInteraction()._sharded(tmp_path)
        sizes = [p.stat().st_size for p in journal_shard_paths(run)]
        monkeypatch.setattr(journal_mod, "_LOAD_CACHE_MAX_BYTES", sum(sizes[1:]) + 5)
        expected = _scratch_collapse(run)
        for key in ("src/f0.c:fn0", "src/f9.c:fn9", "missing"):
            assert latest_entry(run, key) == expected.get(key)
        record = _record(run)
        assert record is not None and record.result_entries is None
        assert record.latest_view is None


    def test_public_loads_and_views_still_own_their_containers(self, tmp_path):
        (tmp_path / "review-journal.jsonl").write_bytes(_line(0))
        _age_all(tmp_path)
        entry = latest_entry(tmp_path, "src/f0.c:fn0")
        loaded = journal_mod.load_entries_checked(tmp_path)
        full_view = latest_entries(tmp_path)
        loaded.entries.clear()
        full_view.clear()
        assert latest_entry(tmp_path, entry.key) is entry
        assert journal_mod.load_entries_checked(tmp_path).entries == [entry]

    def test_incomplete_cached_prefix_matches_full_view(self, tmp_path, monkeypatch):
        (tmp_path / "review-journal.jsonl").write_bytes(_line(0) + _line(1) + _line(2))
        _age_all(tmp_path)
        monkeypatch.setattr(journal_mod, "_MAX_RETAINED_ENTRIES", 1)
        expected = latest_entries(tmp_path, fresh=True)
        assert not journal_mod.load_entries_checked(tmp_path).complete
        for key in ("src/f0.c:fn0", "src/f1.c:fn1", "src/f2.c:fn2", "missing"):
            assert latest_entry(tmp_path, key) == expected.get(key)


def _echo(i: int, *, key: int) -> bytes:
    """A post-loop row: no lines, no source hash, newer than the review."""
    row = json.loads(_line(i, key=key, verdict="suspicious", body="[mechanical] fan-out"))
    row.update(source_hash="", line_start=0, strategies=["post-loop-mechanical"])
    return json.dumps(row).encode() + b"\n"


class TestPostLoopRowsHideNoReview:
    def test_in_a_fresh_and_in_a_maintained_view(
        self, tmp_path: Path, collapse_counter: dict[str, int],
    ) -> None:
        journal = tmp_path / "review-journal.jsonl"
        journal.write_bytes(_line(1) + _line(2) + _echo(3, key=1) + _echo(4, key=9))
        _age_all(tmp_path)
        assert latest_entries(tmp_path)["src/f1.c:fn1"].verdict == "clean"
        calls = collapse_counter["calls"]
        with journal.open("ab") as stream:
            stream.write(_echo(5, key=2) + _line(6, key=1, verdict="finding") + _echo(7, key=1)
                         + _line(8, key=9))
        view = latest_entries(tmp_path)
        assert collapse_counter["calls"] == calls
        assert {key: entry.verdict for key, entry in view.items()} == {
            "src/f1.c:fn1": "finding", "src/f2.c:fn2": "clean", "src/f9.c:fn9": "clean"}
        _assert_equivalent(view, _scratch_collapse(tmp_path))

    def test_a_function_with_no_review_keeps_its_row(self, tmp_path: Path) -> None:
        (tmp_path / "review-journal.jsonl").write_bytes(_echo(1, key=1) + _echo(2, key=1))
        found = latest_entry(tmp_path, "src/f1.c:fn1")
        assert found is not None and found.ts == _ts(2)
