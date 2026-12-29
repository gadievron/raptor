"""Tests for core.json.jsonl — the hardened append-only trail helpers.

Covers the substrate itself plus the hardening-consistency contract at
the three previously-divergent call sites (promotion-alarm,
reachability-suppression, audit-log): a symlink planted at the trail
path must be refused, not followed.
"""

import errno
import json
import os
from pathlib import Path

import pytest

from core.json import append_jsonl, load_jsonl


import core.json.jsonl as _os_fault_consumer
from core.testing.module_bindings import patch_module_attribute


class TestAppendJsonl:

    def test_round_trip(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"a": 1})
        append_jsonl(p, {"b": [2, 3]})
        assert load_jsonl(p) == [{"a": 1}, {"b": [2, 3]}]

    def test_appends_not_truncates(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"first": True})
        append_jsonl(p, {"second": True})
        assert len(p.read_text().splitlines()) == 2

    def test_sort_keys(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"z": 1, "a": 2}, sort_keys=True)
        assert p.read_text() == '{"a": 2, "z": 1}\n'

    def test_compact(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"a": 1, "b": 2}, compact=True)
        assert p.read_text() == '{"a":1,"b":2}\n'

    def test_refuses_symlinked_path(self, tmp_path: Path):
        victim = tmp_path / "victim.txt"
        victim.write_text("do not touch\n")
        link = tmp_path / "trail.jsonl"
        link.symlink_to(victim)
        with pytest.raises(OSError):
            append_jsonl(link, {"evil": True})
        assert victim.read_text() == "do not touch\n"

    @pytest.mark.skipif(
        not hasattr(os, "mkfifo"), reason="mkfifo unavailable (non-POSIX)")
    def test_refuses_readerless_fifo_without_blocking(self, tmp_path: Path):
        """A planted reader-less FIFO must fail fast (ENXIO via
        O_NONBLOCK), never wedge the appender on the open."""
        p = tmp_path / "trail.jsonl"
        os.mkfifo(p)
        with pytest.raises(OSError):
            append_jsonl(p, {"evil": True})

    @pytest.mark.skipif(
        not hasattr(os, "mkfifo"), reason="mkfifo unavailable (non-POSIX)")
    def test_refuses_fifo_with_reader(self, tmp_path: Path):
        """A FIFO that HAS a reader opens fine — the post-open fstat
        regularity check is what refuses it."""
        p = tmp_path / "trail.jsonl"
        os.mkfifo(p)
        reader = os.open(str(p), os.O_RDONLY | os.O_NONBLOCK)
        try:
            with pytest.raises(OSError):
                append_jsonl(p, {"evil": True})
        finally:
            os.close(reader)

    def test_raises_on_missing_parent(self, tmp_path: Path):
        with pytest.raises(OSError):
            append_jsonl(tmp_path / "no" / "such" / "dir.jsonl", {"a": 1})

    def test_non_serialisable_raises_typeerror(self, tmp_path: Path):
        with pytest.raises(TypeError):
            append_jsonl(tmp_path / "trail.jsonl", {"x": object()})

    def test_short_writes_complete_the_record(self, tmp_path: Path, monkeypatch):
        """``os.write`` returning short counts (RLIMIT_FSIZE, signal
        after partial progress) must not report a truncated record as
        success — the loop retries until every byte lands."""
        trail = tmp_path / "trail.jsonl"
        real_write = os.write

        def one_byte_writes(fd, data):
            return real_write(fd, bytes(data[:1]))

        patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", one_byte_writes)
        append_jsonl(trail, {"k": "value-long-enough-to-span-writes"})
        monkeypatch.undo()
        assert load_jsonl(trail) == [
            {"k": "value-long-enough-to-span-writes"}]

    def test_zero_progress_write_raises(self, tmp_path: Path, monkeypatch):
        """A write that makes no progress raises instead of spinning
        (and instead of silently succeeding)."""
        trail = tmp_path / "trail.jsonl"

        patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "write", lambda fd, data: 0)
        with pytest.raises(OSError, match="short write"):
            append_jsonl(trail, {"k": 1})

    def test_creates_with_requested_mode(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"a": 1}, mode=0o600)
        assert (p.stat().st_mode & 0o777) <= 0o600

    def test_failed_append_terminates_torn_tail(
            self, tmp_path: Path, monkeypatch):
        """A mid-record write failure must not leave a newline-less
        tail that a later healthy append would concatenate onto —
        losing BOTH records as one malformed line on read."""
        trail = tmp_path / "trail.jsonl"
        append_jsonl(trail, {"rec": 1})
        real_write = os.write
        calls = {"n": 0}

        def fail_after_partial(fd: int, data: bytes) -> int:
            calls["n"] += 1
            if calls["n"] == 1:
                # Land half the record, then fail the retry.
                return real_write(fd, bytes(data)[: len(bytes(data)) // 2])
            if calls["n"] == 2:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_write(fd, data)

        patch_module_attribute(
            monkeypatch, _os_fault_consumer, "os", "write",
            fail_after_partial)
        with pytest.raises(OSError):
            append_jsonl(trail, {"rec": 2, "pad": "x" * 64})
        monkeypatch.undo()
        # The torn tail was terminated, so it is one self-contained
        # malformed line...
        assert trail.read_bytes().endswith(b"\n")
        # ...and the next healthy record survives the read.
        append_jsonl(trail, {"rec": 3})
        assert load_jsonl(trail) == [{"rec": 1}, {"rec": 3}]

    def test_append_repairs_foreign_torn_tail(self, tmp_path: Path):
        """A newline-less tail left by a writer that could not run its
        own failure path (SIGKILL, hard ENOSPC) is terminated by the
        NEXT append, so the new record never merges into it."""
        trail = tmp_path / "trail.jsonl"
        trail.write_bytes(b'{"rec": 1}\n{"rec": 2, "pad": "x')
        append_jsonl(trail, {"rec": 3})
        assert load_jsonl(trail) == [{"rec": 1}, {"rec": 3}]

    @pytest.mark.skipif(
        not hasattr(os, "geteuid") or os.geteuid() == 0,
        reason="permission checks are bypassed as root")
    def test_write_only_trail_still_appends(self, tmp_path: Path):
        """A pre-existing write-only trail keeps its historical append
        path (the torn-tail probe needs read and is skipped)."""
        trail = tmp_path / "trail.jsonl"
        append_jsonl(trail, {"rec": 1})
        trail.chmod(0o200)
        try:
            append_jsonl(trail, {"rec": 2})
        finally:
            trail.chmod(0o644)
        assert load_jsonl(trail) == [{"rec": 1}, {"rec": 2}]


class TestLoadJsonl:

    def test_missing_file(self, tmp_path: Path):
        assert load_jsonl(tmp_path / "absent.jsonl") == []

    def test_skips_blank_and_malformed_lines(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        p.write_text('{"ok": 1}\n\n{truncated\n{"ok": 2}\n')
        assert load_jsonl(p) == [{"ok": 1}, {"ok": 2}]

    def test_invalid_utf8_line_skipped_not_raised(self, tmp_path: Path):
        """One corrupt byte (torn write, foreign writer) must skip its
        own line, never raise UnicodeDecodeError out of the never-raise
        contract and lose every well-formed record in the trail."""
        p = tmp_path / "trail.jsonl"
        p.write_bytes(
            b'{"ok": 1}\n'
            b'{"bad": "\xff\xfe"}\n'   # invalid UTF-8 mid-record
            b'\xc3\n'                  # truncated multi-byte sequence
            b'{"ok": 2}\n'
        )
        assert load_jsonl(p) == [{"ok": 1}, {"ok": 2}]

    def test_invalid_utf8_final_partial_line_keeps_earlier(
        self, tmp_path: Path,
    ):
        """Writer killed mid-append leaving raw bytes: earlier records
        survive."""
        p = tmp_path / "trail.jsonl"
        p.write_bytes(b'{"a": 1}\n{"b": "tru\x80')
        assert load_jsonl(p) == [{"a": 1}]

    def test_non_dict_records_preserved(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        p.write_text('[1, 2]\n"str"\n{"d": true}\n')
        assert load_jsonl(p) == [[1, 2], "str", {"d": True}]

    def test_refuses_symlinked_path(self, tmp_path: Path):
        real = tmp_path / "real.jsonl"
        real.write_text('{"a": 1}\n')
        link = tmp_path / "link.jsonl"
        link.symlink_to(real)
        assert load_jsonl(link) == []

    def test_recursion_bomb_line_skipped_not_raised(
        self, tmp_path: Path, monkeypatch,
    ):
        """On Python <= 3.13 the stdlib parser raises RecursionError
        for deeply-nested lines; a foreign writer's bomb line must be
        skipped like any malformed line, keeping the rest of the
        trail. (Simulated: newer stdlib parsers are iterative.)"""
        trail = tmp_path / "trail.jsonl"
        trail.write_text('{"bomb": 1}\n{"ok": 2}\n')
        # Patch through the function's OWN globals so the patch holds
        # even after suites that purge core.json.* from sys.modules
        # (lazy-reexport tests) leave the imported function bound to a
        # detached module object.
        real_loads = load_jsonl.__globals__["_loads"]

        def bombing_loads(text, **kwargs):
            if "bomb" in text:
                raise RecursionError("maximum recursion depth exceeded")
            return real_loads(text, **kwargs)

        monkeypatch.setitem(load_jsonl.__globals__, "_loads", bombing_loads)
        assert load_jsonl(trail) == [{"ok": 2}]


class TestLoadJsonlBackends:
    """Line parsing must behave identically on both JSON backends."""

    def _both_backends(self):
        import core.json.utils as u
        backends = [("stdlib", None)]
        if u._orjson is not None:
            backends.append(("orjson", u._orjson))
        return u, backends

    def test_round_trip_both_backends(self, tmp_path: Path):
        u, backends = self._both_backends()
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"a": 1})
        append_jsonl(p, [1, "two", 3.5])
        for name, override in backends:
            saved = u._orjson
            try:
                u._orjson = override
                assert load_jsonl(p) == [{"a": 1}, [1, "two", 3.5]], name
            finally:
                u._orjson = saved

    def test_non_finite_line_skipped_both_backends(self, tmp_path: Path):
        """A NaN/Infinity line is malformed on BOTH backends — which
        records survive must not depend on which library is installed."""
        u, backends = self._both_backends()
        p = tmp_path / "trail.jsonl"
        p.write_text('{"ok": 1}\n{"bad": NaN}\n{"v": Infinity}\n{"ok": 2}\n')
        for name, override in backends:
            saved = u._orjson
            try:
                u._orjson = override
                assert load_jsonl(p) == [{"ok": 1}, {"ok": 2}], name
            finally:
                u._orjson = saved


class TestCallSiteHardeningConsistency:
    """The three previously-divergent trail writers all refuse symlinks."""

    def test_promotion_alarm_refuses_symlinked_trail(self, tmp_path: Path):
        from core.audit.promotion_alarm import ALARM_FILENAME, _emit_alarm
        victim = tmp_path / "victim.txt"
        victim.write_text("")
        (tmp_path / ALARM_FILENAME).symlink_to(victim)
        # best-effort contract: swallowed, logged, victim untouched
        _emit_alarm(tmp_path, {"event": "x", "file": "a", "function": "f",
                              "verdict": "finding", "evidence_tool": "",
                              "stage": "test"})
        assert victim.read_text() == ""

    def test_suppressions_refuses_symlinked_trail(self, tmp_path: Path):
        from core.analysis.reach_chokepoint import record_suppression
        victim = tmp_path / "victim.txt"
        victim.write_text("")
        (tmp_path / "suppressions.jsonl").symlink_to(victim)
        record_suppression(
            tmp_path, finding={"id": "F1"}, verdict="v", reason="r",
        )
        assert victim.read_text() == ""

    def test_audit_log_refuses_symlinked_trail(self, tmp_path: Path):
        from core.audit.record import append_audit_log
        victim = tmp_path / "victim.txt"
        victim.write_text("")
        (tmp_path / ".audit-log.jsonl").symlink_to(victim)
        with pytest.raises(OSError):
            append_audit_log(tmp_path, {"action": "x"})
        assert victim.read_text() == ""

    def test_audit_log_round_trip_modulo_stamp(
        self, tmp_path: Path, monkeypatch,
    ):
        # Row contract: the writer stamps every appended row with the
        # per-purpose, run-bound `integrity` token, and loaded rows
        # carry it verbatim — consumers treat it like any additive
        # key. Everything else round-trips unchanged.
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        from core.audit.record import append_audit_log, load_audit_log
        from core.coverage import journal_mac
        append_audit_log(tmp_path, {"action": "context", "n": 1})
        append_audit_log(tmp_path, {"action": "batch_flush"})
        recs = load_audit_log(tmp_path)
        stripped = [
            {k: v for k, v in r.items() if k != journal_mac.TOKEN_KEY}
            for r in recs
        ]
        assert stripped == [{"action": "context", "n": 1},
                            {"action": "batch_flush"}]
        binding = journal_mac.audit_log_run_binding(tmp_path)
        for r in recs:
            assert journal_mac.verify_audit_log_row(
                r, r.get(journal_mac.TOKEN_KEY), binding)
        # compact separators preserved (telemetry-size parity)
        first = (tmp_path / ".audit-log.jsonl").read_text().splitlines()[0]
        assert first.startswith('{"action":"context","n":1')

    def test_suppression_record_shape_unchanged(self, tmp_path: Path):
        from core.analysis.reach_chokepoint import record_suppression
        record_suppression(
            tmp_path,
            finding={"finding_id": "F1", "rule_id": "R", "file_path": "a.c",
                     "line": 3, "function": "f"},
            verdict="binary_oracle_absent", reason="dead",
            extra={"tier": "full"},
        )
        rec = json.loads(
            (tmp_path / "suppressions.jsonl").read_text().splitlines()[0])
        assert rec == {
            "finding_id": "F1", "rule_id": "R", "file_path": "a.c",
            "line": 3, "function": "f", "verdict": "binary_oracle_absent",
            "reason": "dead", "dropped": True, "tier": "full",
        }

    def test_alarm_lines_key_stable(self, tmp_path: Path):
        from core.audit.promotion_alarm import ALARM_FILENAME, _emit_alarm
        _emit_alarm(tmp_path, {"z": 1, "a": 2, "file": "f", "function": "g",
                              "verdict": "finding", "evidence_tool": "",
                              "stage": "s"})
        line = (tmp_path / ALARM_FILENAME).read_text().splitlines()[0]
        keys = list(json.loads(line))
        assert keys == sorted(keys)


def test_lazy_reexport_surface():
    # NB: attribute access (not `is` against the top-of-file import) —
    # the f046 suite force-reimports core.json in-process, so module
    # object identity is not stable across test ordering.
    import core.json as cj
    assert "append_jsonl" in dir(cj)
    assert "load_jsonl" in dir(cj)
    assert callable(cj.append_jsonl)
    assert callable(cj.load_jsonl)
    assert "append_jsonl" in cj.__all__
    assert "load_jsonl" in cj.__all__


class TestLoadJsonlBudgets:
    """Byte budgets: fstat total gate before read, per-line skip."""

    def test_total_budget_oversize_loads_empty(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        for i in range(100):
            append_jsonl(p, {"i": i})
        assert load_jsonl(p, max_total_bytes=32) == []

    def test_total_budget_under_loads_all(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"a": 1})
        append_jsonl(p, {"b": 2})
        size = p.stat().st_size
        assert load_jsonl(p, max_total_bytes=size) == [{"a": 1}, {"b": 2}]

    def test_line_budget_skips_only_oversize(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"small": 1})
        append_jsonl(p, {"huge": "x" * 4096})
        append_jsonl(p, {"small": 2})
        assert load_jsonl(p, max_line_bytes=1024) == [
            {"small": 1}, {"small": 2},
        ]

    def test_default_unbounded_unchanged(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"huge": "x" * 4096})
        assert load_jsonl(p) == [{"huge": "x" * 4096}]

    def test_missing_file_with_budgets(self, tmp_path: Path):
        p = tmp_path / "absent.jsonl"
        assert load_jsonl(p, max_line_bytes=10, max_total_bytes=10) == []


class TestLoadJsonlOversizeTail:
    """``oversize_tail=True``: an over-budget trail degrades to its
    bounded newest tail instead of loading as ``[]`` — while the
    budget keeps binding on hostile input (two-direction contract)."""

    def _trail(self, tmp_path: Path, n: int = 200) -> Path:
        p = tmp_path / "trail.jsonl"
        for i in range(n):
            append_jsonl(p, {"i": i}, compact=True)
        return p

    def test_tail_reads_newest_records(self, tmp_path: Path):
        p = self._trail(tmp_path)
        size = p.stat().st_size
        records = load_jsonl(p, max_total_bytes=size // 4,
                             oversize_tail=True)
        # Legitimate-scale direction: the trail is no longer lost.
        assert records, "over-budget trail must not load as []"
        # Newest records win, in original order, ending at the true
        # last record.
        assert records[-1] == {"i": 199}
        idx = [r["i"] for r in records]
        assert idx == sorted(idx)
        # Hostile direction: the budget still binds — the oldest
        # records beyond the tail are NOT loaded.
        assert {"i": 0} not in records
        assert len(records) < 200

    def test_tail_budget_bounds_bytes_read(self, tmp_path: Path):
        p = self._trail(tmp_path)
        budget = 64
        records = load_jsonl(p, max_total_bytes=budget,
                             oversize_tail=True)
        # At most ``budget`` bytes past the seek survive: the memory
        # bound a hostile multi-GiB plant meets.
        assert records
        line_bytes = sum(
            len(json.dumps(r, separators=(",", ":"))) + 1
            for r in records
        )
        assert line_bytes <= budget

    def test_tail_discards_partial_first_line(self, tmp_path: Path):
        p = self._trail(tmp_path)
        size = p.stat().st_size
        records = load_jsonl(p, max_total_bytes=size - 3,
                             oversize_tail=True)
        # The seek lands mid-line; the cut record must be skipped,
        # not parsed as garbage, and everything after it survives.
        assert all(isinstance(r, dict) and "i" in r for r in records)
        assert records[-1] == {"i": 199}

    def test_under_budget_identical_to_plain_load(self, tmp_path: Path):
        p = self._trail(tmp_path, n=5)
        size = p.stat().st_size
        assert load_jsonl(p, max_total_bytes=size, oversize_tail=True) \
            == load_jsonl(p)

    def test_default_still_refuses_whole(self, tmp_path: Path):
        p = self._trail(tmp_path)
        assert load_jsonl(p, max_total_bytes=32) == []

    def test_tail_warns(self, tmp_path: Path, caplog):
        p = self._trail(tmp_path)
        with caplog.at_level("WARNING", logger="core.json.jsonl"):
            load_jsonl(p, max_total_bytes=64, oversize_tail=True)
        assert any("over budget" in r.message for r in caplog.records)


class TestLoadJsonlMaxRecords:
    """``max_records``: newest-wins retained-count bound."""

    def _trail(self, tmp_path: Path, n: int = 50) -> Path:
        p = tmp_path / "trail.jsonl"
        for i in range(n):
            append_jsonl(p, {"i": i}, compact=True)
        return p

    def test_over_bound_keeps_newest(self, tmp_path: Path):
        p = self._trail(tmp_path)
        records = load_jsonl(p, max_records=10)
        # Hostile direction: the count bound binds (object-overhead
        # OOM defence the byte budgets cannot see).
        assert len(records) == 10
        # Newest-wins: last-row-per-key consumers still see the true
        # last record.
        assert records == [{"i": i} for i in range(40, 50)]

    def test_under_bound_keeps_all(self, tmp_path: Path):
        # Legitimate-scale direction: a trail within the bound loads
        # complete and order-identical to the unbounded read.
        p = self._trail(tmp_path, n=8)
        assert load_jsonl(p, max_records=8) == load_jsonl(p)

    def test_none_unbounded_unchanged(self, tmp_path: Path):
        p = self._trail(tmp_path)
        assert len(load_jsonl(p)) == 50

    def test_eviction_warns(self, tmp_path: Path, caplog):
        p = self._trail(tmp_path)
        with caplog.at_level("WARNING", logger="core.json.jsonl"):
            load_jsonl(p, max_records=10)
        assert any("newest 10 of 50" in r.message for r in caplog.records)

    def test_returns_plain_list(self, tmp_path: Path):
        p = self._trail(tmp_path, n=3)
        assert type(load_jsonl(p, max_records=2)) is list


class TestNegativeBudgetsRejected:
    """Budgets are caller constants, not trail data: negative values
    raise ``ValueError`` BEFORE the file is opened (no fd to leak),
    instead of arithmetic like ``seek(size - (-5))`` or a warning
    rendering 'newest -5 bytes'."""

    def _trail(self, tmp_path: Path) -> Path:
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"i": 1}, compact=True)
        return p

    def test_negative_max_records_raises(self, tmp_path: Path):
        p = self._trail(tmp_path)
        with pytest.raises(ValueError):
            load_jsonl(p, max_records=-1)

    def test_negative_max_total_bytes_raises(self, tmp_path: Path):
        p = self._trail(tmp_path)
        with pytest.raises(ValueError, match="max_total_bytes"):
            load_jsonl(p, max_total_bytes=-5)

    def test_negative_max_line_bytes_raises(self, tmp_path: Path):
        p = self._trail(tmp_path)
        with pytest.raises(ValueError, match="max_line_bytes"):
            load_jsonl(p, max_line_bytes=-1)

    def test_zero_budgets_still_valid(self, tmp_path: Path):
        # The boundary stays where it was: zero is a meaningful
        # bound (retain/read nothing), only negatives are nonsense.
        p = self._trail(tmp_path)
        assert load_jsonl(p, max_records=0) == []
        assert load_jsonl(p, max_total_bytes=0) == []


def test_o_nofollow_available():
    # The hardening this module exists for requires O_NOFOLLOW on the
    # platforms RAPTOR supports (Linux/macOS).
    assert getattr(os, "O_NOFOLLOW", 0) != 0


class TestAppendNonFiniteParity:
    """Write/read parity: the reader skips NaN/Infinity lines as
    malformed, so the writer must refuse to emit them (allow_nan=False)
    instead of silently losing the record on the NEXT read."""

    def test_append_rejects_non_finite(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"ok": 1})
        for bad in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(ValueError):
                append_jsonl(p, {"score": bad})
        # Nothing was appended for the rejected records.
        assert load_jsonl(p) == [{"ok": 1}]

    def test_finite_floats_still_append(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        append_jsonl(p, {"score": 0.5})
        assert load_jsonl(p) == [{"score": 0.5}]


class TestLineSeparators:
    """The byte-mode read iterates on ``\\n`` only; foreign-writer
    files delimited by bare ``\\r`` parsed under the old text-mode
    universal-newlines read and must keep parsing."""

    def test_bare_cr_separators_still_load(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        p.write_bytes(b'{"a": 1}\r{"b": 2}')
        assert load_jsonl(p) == [{"a": 1}, {"b": 2}]

    def test_crlf_separators_still_load(self, tmp_path: Path):
        p = tmp_path / "trail.jsonl"
        p.write_bytes(b'{"a": 1}\r\n{"b": 2}\r\n')
        assert load_jsonl(p) == [{"a": 1}, {"b": 2}]

    def test_oversize_line_gate_applies_per_cr_segment(self, tmp_path: Path):
        """A bare-CR file is ONE ``\\n``-iteration chunk; the byte
        budget must gate each record, not the whole chunk."""
        p = tmp_path / "trail.jsonl"
        p.write_bytes(b'{"a": 1}\r{"pad": "' + b"x" * 64 + b'"}\r{"b": 2}')
        assert load_jsonl(p, max_line_bytes=32) == [{"a": 1}, {"b": 2}]
