"""Tests for core.sandbox.summary — per-run sandbox denial aggregation."""

import json
import os
import threading
from pathlib import Path

import pytest

from core.sandbox import evidence as evidence_mod
from core.sandbox import summary as summary_mod


import core.sandbox.summary as _os_fault_consumer
from core.testing.module_bindings import patch_module_attribute

from core.testing.sandbox_state_scope import isolated_summary_state


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path: Path):
    """User registries stay out of the real home: the root-conftest
    layer doing this is stripped from release extracts (conftest.py
    is export-ignore), so the pin must travel in-file."""
    from core.testing.state_isolation import pin_user_state_dirs
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, tmp_path)
        yield


@pytest.fixture
def monkeypatch(_user_state_in_tmp):
    """Undo body patches before restoring the file-owned registry pins."""
    with pytest.MonkeyPatch.context() as patch:
        yield patch


def _denials_path(run_dir):
    """Canonical (post-relocation) denials JSONL path for a run dir:
    ``<run_dir>/.audit/.sandbox-denials.jsonl``. Tests that pre-plant
    fixtures at the LEGACY ``<run_dir>/<name>`` location keep doing so
    deliberately — they double as back-compat-read coverage."""
    return evidence_mod.evidence_write_path(run_dir, summary_mod.DENIALS_FILE)


@pytest.fixture(autouse=True)
def _isolate_active_run(monkeypatch):
    """Own active recording state and evidence without clearing the caller."""
    with isolated_summary_state():
        try:
            summary_mod.set_active_run_dir(None)
            yield
            summary_mod.set_active_run_dir(None)
        finally:
            monkeypatch.undo()


class TestActiveRunState:
    def test_initially_none(self):
        assert summary_mod.get_active_run_dir() is None

    def test_set_and_clear(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        assert summary_mod.get_active_run_dir() == tmp_path
        summary_mod.set_active_run_dir(None)
        assert summary_mod.get_active_run_dir() is None

    def test_set_accepts_str_or_path(self, tmp_path):
        summary_mod.set_active_run_dir(str(tmp_path))
        assert summary_mod.get_active_run_dir() == Path(tmp_path)


class TestRecordDenial:
    def test_no_op_when_no_active_run(self, tmp_path):
        # Must not crash, must not write anywhere
        summary_mod.record_denial("git clone", 1, "network")
        assert list(tmp_path.iterdir()) == []

    def test_appends_jsonl_when_active(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("git clone evil.com", 1, "network")
        jsonl = _denials_path(tmp_path)
        assert jsonl.exists()
        records = [json.loads(line) for line in jsonl.read_text().splitlines() if line]
        assert len(records) == 1
        r = records[0]
        assert r["cmd"] == "git clone evil.com"
        assert r["returncode"] == 1
        assert r["type"] == "network"
        assert "suggested_fix" in r
        assert "ts" in r

    def test_multiple_records_append(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("cmd1", 1, "network")
        summary_mod.record_denial("cmd2", 1, "write", path="/etc/foo")
        summary_mod.record_denial("cmd3", 137, "seccomp", profile="full")
        jsonl = _denials_path(tmp_path)
        records = [json.loads(line) for line in jsonl.read_text().splitlines() if line]
        assert len(records) == 3
        assert [r["type"] for r in records] == ["network", "write", "seccomp"]
        # type-specific details preserved
        assert records[1]["path"] == "/etc/foo"
        assert records[2]["profile"] == "full"

    def test_swallows_oserror_silently(self, tmp_path, monkeypatch):
        # If the run dir disappears mid-write, record_denial must not
        # raise — sandbox calls must succeed regardless of summary I/O.
        run_dir = tmp_path / "does-not-exist"
        summary_mod.set_active_run_dir(run_dir)
        # The real evidence open raises FileNotFoundError for this path.
        # Must not propagate the OSError or lose the failure observation.
        summary_mod.record_denial("cmd", 1, "network")
        assert summary_mod._evidence_handle is None
        assert summary_mod._evidence_write_failures[str(run_dir.resolve())] is True
        assert not run_dir.exists()

    def test_denial_lines_are_ascii_safe(self, tmp_path):
        """Sandbox telemetry pins ASCII-safe output by intent: denial
        detail strings are attacker-influenced, so non-ASCII must be
        escaped in the written line regardless of which JSON encoder is
        installed."""
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("curl café.example — ☕", 1, "network",
                                  host="café.example")
        raw = _denials_path(tmp_path).read_text(encoding="utf-8")
        assert raw.isascii()
        records = [json.loads(line) for line in raw.splitlines() if line]
        assert records[0]["host"] == "café.example"  # round-trips intact

    def test_serialises_non_jsonable_details_via_default_str(self, tmp_path):
        # Regression for 2R4 / 1R2 fix: future callers passing Path objects
        # (or other non-JSON-native values) must not crash record_denial.
        # The artifact encoder's stringify fallback coerces them; the broad
        # except catches anything else.
        summary_mod.set_active_run_dir(tmp_path)
        non_jsonable = Path("/tmp/some/path")  # Path is not JSON-serializable
        # Must not raise
        summary_mod.record_denial("cmd", 1, "write", path=non_jsonable)
        jsonl = _denials_path(tmp_path)
        records = [json.loads(line) for line in jsonl.read_text().splitlines() if line]
        assert len(records) == 1
        # Coerced to string via default=str
        assert records[0]["path"] == "/tmp/some/path"


class TestSuggestedFix:
    def test_network_with_host(self):
        s = summary_mod._suggested_fix("network", host="evil.com")
        assert "`evil.com`" in s
        # Must reference an actual operator-facing flag, not the kwarg form.
        assert "--sandbox" in s
        assert "none" in s

    def test_network_without_host(self):
        s = summary_mod._suggested_fix("network")
        assert "--sandbox" in s
        assert "none" in s

    def test_write_with_path(self):
        s = summary_mod._suggested_fix("write", path="/etc/foo")
        assert "/etc/foo" in s
        assert "--sandbox" in s
        # network-only drops Landlock (the layer that blocks writes)
        assert "network-only" in s

    def test_seccomp_full_profile(self):
        s = summary_mod._suggested_fix("seccomp", profile="full")
        assert "--sandbox" in s
        assert "debug" in s

    def test_seccomp_other_profile(self):
        s = summary_mod._suggested_fix("seccomp", profile="custom")
        assert "--sandbox" in s

    def test_unknown_type_returns_generic(self):
        s = summary_mod._suggested_fix("mystery")
        assert s  # non-empty

    def test_network_audit_mode_says_would_be_blocked(self):
        # Audit-mode network would-deny: the CONNECT was allowed, so the
        # suggestion is about full-enforcement behaviour, not unblocking
        # the current run.
        s = summary_mod._suggested_fix("network", host="evil.com", audit=True)
        assert "audit:" in s
        assert "would be blocked" in s
        assert "`evil.com`" in s
        assert "--sandbox full" in s

    def test_network_audit_mode_without_host(self):
        s = summary_mod._suggested_fix("network", audit=True)
        assert "audit:" in s
        assert "would be blocked" in s

    def test_no_kwarg_flag_names_in_suggestions(self):
        # Regression for 2R1: suggestions MUST NOT reference --proxy-hosts,
        # --writable-paths, --readable-paths since none exist as actual CLI
        # flags (they're sandbox API kwargs only). Operators reading the
        # summary would otherwise look for flags that don't exist.
        # Also covers proxy_hosts/writable_paths/readable_paths as bare
        # words (kwarg-style action verbs), which were a regression in
        # the audit-mode suggestion's first draft.
        for dt, kwargs in [
            ("network", {}), ("network", {"host": "x"}),
            ("network", {"audit": True}),
            ("network", {"host": "x", "audit": True}),
            ("write", {}), ("write", {"path": "/x"}),
            ("seccomp", {"profile": "full"}),
            ("seccomp", {"profile": "other"}),
        ]:
            s = summary_mod._suggested_fix(dt, **kwargs)
            assert "--proxy-hosts" not in s, f"stale flag in {dt}: {s}"
            assert "--writable-paths" not in s, f"stale flag in {dt}: {s}"
            assert "--readable-paths" not in s, f"stale flag in {dt}: {s}"
            # bare words too — "add to proxy_hosts" is the kwarg-style
            # verb the round-2 fix removed; reject it from any branch
            assert "proxy_hosts" not in s, f"kwarg verb in {dt}: {s}"
            assert "writable_paths" not in s, f"kwarg verb in {dt}: {s}"
            assert "readable_paths" not in s, f"kwarg verb in {dt}: {s}"


class TestSummarizeAndWrite:
    def test_no_jsonl_returns_none(self, tmp_path):
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is None
        assert not (tmp_path / summary_mod.SUMMARY_FILE).exists()

    def test_aggregates_jsonl_into_summary(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("cmd1", 1, "network")
        summary_mod.record_denial("cmd2", 1, "network")
        summary_mod.record_denial("cmd3", 1, "write", path="/etc/x")
        summary_mod.record_denial("cmd4", 137, "seccomp", profile="full")

        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["total_denials"] == 4
        assert result["by_type"] == {"network": 2, "write": 1, "seccomp": 1}
        assert len(result["denials"]) == 4

        # Summary file written
        summary_path = tmp_path / summary_mod.SUMMARY_FILE
        assert summary_path.exists()
        on_disk = json.loads(summary_path.read_text())
        assert on_disk["total_denials"] == 4

        # Intermediate JSONL removed (from the .audit/ evidence dir)
        assert not _denials_path(tmp_path).exists()

    def test_idempotent_when_called_twice(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("cmd", 1, "network")
        first = summary_mod.summarize_and_write(tmp_path)
        second = summary_mod.summarize_and_write(tmp_path)
        # First call wrote summary + removed JSONL; second call sees no
        # JSONL and returns None without overwriting the existing summary.
        assert first is not None
        assert second is None
        # Summary file from first call still intact
        assert (tmp_path / summary_mod.SUMMARY_FILE).exists()

    def test_malformed_jsonl_lines_flag_summary_as_corrupt(self, tmp_path):
        # Pre-populate JSONL with one valid + one garbage line
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "x", "type": "network", "cmd": "c", "returncode": 1}) + "\n"
            "this is not json\n"
            + json.dumps({"ts": "y", "type": "write", "cmd": "c2", "returncode": 1}) + "\n"
        )
        result = summary_mod.summarize_and_write(tmp_path)
        # Valid records still aggregate (operator forensics), but the
        # summary carries the tamper flag — pre-fix the garbage line
        # was skipped SILENTLY and the summary minted as fully
        # trustworthy, laundering an in-place evidence rewrite.
        assert result["total_denials"] == 2
        assert result["corrupt_lines"] == 1
        on_disk = json.loads(
            (tmp_path / summary_mod.SUMMARY_FILE).read_text())
        assert on_disk["corrupt_lines"] == 1

    def test_deeply_nested_line_counts_as_corrupt(self, tmp_path):
        """A deeply nested line ("["*200k) makes json.loads raise
        RecursionError, not JSONDecodeError. The line is
        target-writable content read AFTER the irreversible rename —
        it must count as corruption and flag the summary, never
        escape and suppress the drained records."""
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "x", "type": "network", "cmd": "c",
                        "returncode": 1}) + "\n"
            + "[" * 200_000 + "\n"
        )
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["total_denials"] == 1
        assert result["corrupt_lines"] == 1
        on_disk = json.loads(
            (tmp_path / summary_mod.SUMMARY_FILE).read_text())
        assert on_disk["corrupt_lines"] == 1

    def test_read_failure_closes_fd_exactly_once(self, tmp_path,
                                                 monkeypatch):
        """A host-I/O failure while draining the renamed JSONL takes
        the warn-and-return-None path — and the fd it was reading must
        be closed exactly once (a second close races a concurrent
        thread's fd reuse)."""
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "x", "type": "network", "cmd": "c",
                        "returncode": 1}) + "\n"
        )
        tracked_fds: set[int] = set()
        close_calls: list[int] = []
        real_open = os.open
        real_read = os.read
        real_close = os.close

        def fake_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if ".summarising." in str(path):
                tracked_fds.add(fd)
            return fd

        def fake_read(fd, n):
            if fd in tracked_fds:
                raise OSError(5, "injected read failure")
            return real_read(fd, n)

        def fake_close(fd):
            if fd in tracked_fds:
                close_calls.append(fd)
            real_close(fd)

        patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "open", fake_open)
        patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", fake_read)
        patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "close", fake_close)
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is None
        assert len(tracked_fds) == 1
        assert len(close_calls) == 1

    def test_space_overwritten_record_counts_as_corrupt(self, tmp_path,
                                                        monkeypatch):
        """The in-place-overwrite shape: same inode, same length, one
        record pwrite'd over with spaces. The inode check cannot see
        it; the whitespace-only line must count as corruption and flag
        the summary (MAC-bound), never silently vanish."""
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("incriminating", 1, "seccomp",
                                  profile="full")
        summary_mod.record_denial("benign", 1, "network")
        jsonl = _denials_path(tmp_path)
        raw = jsonl.read_bytes()
        first_len = raw.index(b"\n")
        fd = os.open(jsonl, os.O_WRONLY)
        try:
            os.pwrite(fd, b" " * first_len, 0)
        finally:
            os.close(fd)
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["corrupt_lines"] == 1
        assert result["total_denials"] == 1  # survivor kept for forensics
        # The tamper flag is bound into the MAC: stripping it must
        # break verification.
        from core.sandbox import telemetry_mac as tmac
        run = tmac.run_binding(tmp_path)
        import hashlib as _hashlib
        sha = _hashlib.sha256(
            json.dumps(result["denials"], sort_keys=True,
                       ensure_ascii=True).encode()).hexdigest()
        assert tmac.verify(
            tmac.summary_fields(1, sha, run=run, corrupt_lines=1),
            result["mac"])
        assert not tmac.verify(
            tmac.summary_fields(1, sha, run=run),  # flag stripped
            result["mac"])

    def test_inode_swap_flags_summary(self, tmp_path, monkeypatch):
        """A swapped evidence file (verify() fails at close) must flag
        the summary rather than mint verified provenance over whatever
        content now sits at the path."""
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("real", 1, "network")
        jsonl = _denials_path(tmp_path)
        content = jsonl.read_bytes()
        jsonl.unlink()
        jsonl.write_bytes(content)  # same bytes, NEW inode
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["inode_mismatch"] is True

    def test_inode_swap_flag_survives_run_dir_spelling_drift(
            self, tmp_path, monkeypatch):
        """The finalizer's evidence-handle match must resolve() both
        sides like every other run-dir key in the module: with a
        symlink-spelled run_dir the unresolved compare skipped the
        close-and-verify here, and the later set_active_run_dir close
        discarded the verdict — a swapped evidence file's
        inode_mismatch flag was silently lost for that run."""
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        real = tmp_path / "run"
        real.mkdir()
        alias = tmp_path / "alias"
        alias.symlink_to(real, target_is_directory=True)
        summary_mod.set_active_run_dir(real)
        summary_mod.record_denial("real", 1, "network")
        jsonl = _denials_path(real)
        content = jsonl.read_bytes()
        jsonl.unlink()
        jsonl.write_bytes(content)  # same bytes, NEW inode
        result = summary_mod.summarize_and_write(alias)
        assert result is not None
        assert result["inode_mismatch"] is True, (
            "spelling drift (symlinked run dir) lost the "
            "inode_mismatch tamper flag"
        )

    def test_planted_fifo_does_not_hang_and_flags_summary(self, tmp_path):
        """The legacy denials location is target-writable; a planted
        FIFO used to block summarize_and_write's plain open() forever
        inside complete_run/fail_run (no writer ever arrives). The
        O_NONBLOCK+S_ISREG read must return promptly, remove the
        object, and flag the summary as tampered."""
        fifo = tmp_path / summary_mod.DENIALS_FILE
        os.mkfifo(fifo)
        import errno
        import stat
        import time
        from contextlib import ExitStack
        from core.testing.threads import retiring_threads

        done = []
        finished = threading.Event()
        identity = fifo.stat()

        def _run():
            try:
                done.append(summary_mod.summarize_and_write(tmp_path))
            finally:
                finished.set()

        t = threading.Thread(target=_run, daemon=True)
        with ExitStack() as peers:
            peer = None

            def release_reader():
                nonlocal peer
                if peer is not None or t.ident is None:
                    return
                deadline = time.monotonic() + 5
                while t.is_alive() and not finished.is_set():
                    paths = [fifo, *tmp_path.glob(f"{fifo.name}.summarising.*")]
                    for path in paths:
                        try:
                            stamp = path.lstat()
                        except FileNotFoundError:
                            continue
                        if not stat.S_ISFIFO(stamp.st_mode) or (
                            stamp.st_dev, stamp.st_ino
                        ) != (identity.st_dev, identity.st_ino):
                            continue
                        try:
                            peer = os.open(
                                path, os.O_WRONLY | os.O_NONBLOCK
                                | getattr(os, "O_NOFOLLOW", 0),
                            )
                        except OSError as error:
                            if error.errno not in (errno.ENXIO, errno.ENOENT):
                                raise
                        else:
                            peers.callback(os.close, peer)
                            opened = os.fstat(peer)
                            assert (opened.st_dev, opened.st_ino) == (
                                identity.st_dev, identity.st_ino,
                            )
                            return
                    assert time.monotonic() < deadline, "summary reader never offered a peer"
                    finished.wait(0.005)

            with retiring_threads([t], release=release_reader, timeout=10):
                t.start()
                t.join(timeout=10)
                assert not t.is_alive(), (
                    "summarize_and_write hung on a planted FIFO at the legacy "
                    "denials path"
                )
        result = done[0]
        assert result is not None
        assert "non-regular" in result["planted_object"]
        assert result["total_denials"] == 0
        assert not fifo.exists()

    def test_planted_symlink_not_followed_and_flags_summary(self, tmp_path):
        """A symlink at the legacy location must not be followed (a
        /dev/zero target would drive unbounded reads); it reads as a
        planted object and flags the summary."""
        target = tmp_path / "attacker-target"
        target.write_text(
            json.dumps({"ts": "x", "type": "network", "cmd": "c",
                        "returncode": 1}) + "\n")
        link = tmp_path / summary_mod.DENIALS_FILE
        os.symlink(target, link)
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["planted_object"] == "symlink"
        assert result["total_denials"] == 0  # content never read

    def test_planted_oversized_file_bounded_and_flagged(self, tmp_path,
                                                        monkeypatch):
        """Oversized planted JSONL must not be slurped unboundedly."""
        monkeypatch.setattr(summary_mod, "_MAX_DENIALS_BYTES", 4096)
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_bytes(b"x" * 8192)
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["planted_object"].startswith("oversized")
        assert result["total_denials"] == 0

    def test_empty_jsonl_returns_none_and_removes_jsonl(self, tmp_path):
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text("")
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is None
        assert not jsonl.exists()

    def test_allow_verdict_records_not_counted_as_denials(self, tmp_path):
        """macOS audit mode logs ALLOWED operations with
        verdict "allow" ((allow X (with report))); they succeeded and
        must not inflate total_denials. They surface in a separate
        informational section instead."""
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "a", "type": "write", "cmd": "c1",
                        "returncode": 0, "verdict": "allow",
                        "path": "/tmp/x"}) + "\n"
            + json.dumps({"ts": "b", "type": "write", "cmd": "c2",
                          "returncode": 0, "verdict": "allow",
                          "path": "/tmp/y"}) + "\n"
            + json.dumps({"ts": "c", "type": "read", "cmd": "c3",
                          "returncode": 0, "verdict": "deny",
                          "path": "/etc/shadow"}) + "\n"
            # Verdict-less record — the Linux tracer / record_denial
            # shape; always a denial.
            + json.dumps({"ts": "d", "type": "network", "cmd": "c4",
                          "returncode": 1}) + "\n"
        )
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["total_denials"] == 2
        assert result["by_type"] == {"read": 1, "network": 1}
        denial_paths = [d.get("path") for d in result["denials"]]
        assert "/tmp/x" not in denial_paths
        assert result["total_allowed_reports"] == 2
        assert result["allowed_by_type"] == {"write": 2}
        allowed_paths = [r["path"] for r in result["allowed_reports"]]
        assert sorted(allowed_paths) == ["/tmp/x", "/tmp/y"]

    def test_all_allow_records_still_write_summary(self, tmp_path):
        """A run whose audit trail is entirely allow-with-report
        records must still produce a summary (total_denials 0) —
        operators asked for audit output, not a missing file."""
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "a", "type": "write", "cmd": "c",
                        "returncode": 0, "verdict": "allow",
                        "path": "/tmp/x"}) + "\n"
        )
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert result["total_denials"] == 0
        assert result["total_allowed_reports"] == 1
        assert (tmp_path / summary_mod.SUMMARY_FILE).exists()

    def test_linux_summary_shape_unchanged_without_allow_records(
            self, tmp_path):
        """No allow-verdict records → no allowed-report keys, so
        Linux-produced summaries keep their exact shape."""
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "a", "type": "network", "cmd": "c",
                        "returncode": 1}) + "\n"
        )
        result = summary_mod.summarize_and_write(tmp_path)
        assert result is not None
        assert "total_allowed_reports" not in result
        assert "allowed_by_type" not in result
        assert "allowed_reports" not in result


class TestRecordAuditDegraded:
    """Per-call marker file when audit was requested but b2/b3 couldn't
    actually run — distinguishes 'audit ran, no events' from 'audit
    didn't run at all'."""

    def test_writes_marker_with_required_fields(self, tmp_path):
        summary_mod.record_audit_degraded(
            tmp_path,
            reason="mount-ns unavailable",
            instructions="set sysctl=0",
        )
        marker = tmp_path / summary_mod.AUDIT_DEGRADED_FILE
        assert marker.exists()
        data = json.loads(marker.read_text())
        assert data["audit_requested"] is True
        assert data["audit_engaged"] is False
        assert data["degraded"] is True
        assert data["reason"] == "mount-ns unavailable"
        assert data["instructions"] == "set sysctl=0"
        assert "generated_at" in data

    def test_idempotent_does_not_overwrite(self, tmp_path):
        summary_mod.record_audit_degraded(
            tmp_path, reason="first", instructions="",
        )
        first_text = (tmp_path / summary_mod.AUDIT_DEGRADED_FILE).read_text()
        summary_mod.record_audit_degraded(
            tmp_path, reason="second-should-be-ignored", instructions="",
        )
        second_text = (tmp_path / summary_mod.AUDIT_DEGRADED_FILE).read_text()
        assert first_text == second_text, (
            "marker must be idempotent — many sandbox calls per run "
            "would otherwise rewrite it dozens of times"
        )

    def test_does_not_crash_on_missing_dir(self, tmp_path):
        # Best-effort: marker write must not raise even if the run dir
        # doesn't exist. The log warning is the primary signal.
        summary_mod.record_audit_degraded(
            tmp_path / "no-such-dir",
            reason="test",
            instructions="",
        )
        # parent.mkdir(parents=True, exist_ok=True) creates it, so the
        # file SHOULD now exist — but the contract is "doesn't crash".
        # We only assert no exception was raised.

    def test_marker_filename_is_stable(self):
        # Operator tooling will glob for this name across run dirs;
        # changing it silently breaks downstream scripts.
        assert summary_mod.AUDIT_DEGRADED_FILE == "sandbox-audit-degraded.json"


class TestThreadSafety:
    def test_concurrent_set_clear_is_serialised(self, tmp_path):
        # Hammer set/clear from multiple threads; the lock should keep
        # state consistent (no torn reads of the global).
        results = []

        def worker(d):
            for _ in range(50):
                summary_mod.set_active_run_dir(d)
                got = summary_mod.get_active_run_dir()
                results.append(got)
                summary_mod.set_active_run_dir(None)

        threads = [threading.Thread(target=worker, args=(tmp_path / f"d{i}",))
                   for i in range(4)]
        from core.testing.threads import retiring_threads

        with retiring_threads(threads, release=lambda: None, timeout=5):
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        # All non-None observations should be one of the four target dirs
        valid = {tmp_path / f"d{i}" for i in range(4)}
        for r in results:
            if r is not None:
                assert r in valid

    def test_concurrent_record_denial_doesnt_lose_records(self, tmp_path):
        # Multiple threads recording denials concurrently should all land
        # in the JSONL — POSIX append + small line size means atomicity.
        summary_mod.set_active_run_dir(tmp_path)
        n_threads = 8
        per_thread = 25

        def worker(tid):
            for i in range(per_thread):
                summary_mod.record_denial(f"cmd-t{tid}-{i}", 1, "network")

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
        from core.testing.threads import retiring_threads

        with retiring_threads(threads, release=lambda: None, timeout=5):
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        jsonl = _denials_path(tmp_path)
        records = [json.loads(line) for line in jsonl.read_text().splitlines() if line]
        # All n_threads * per_thread records should be present
        assert len(records) == n_threads * per_thread


@pytest.mark.fresh_process  # Starting a run may need a new signing key.
class TestLifecycleIntegration:
    """End-to-end: start_run → record_denial fires from _check_blocked →
    complete_run writes summary. Verifies the wiring across modules."""

    def test_full_lifecycle_writes_summary(self, tmp_path):
        from core.run.metadata import complete_run, start_run
        from core.sandbox.observe import _check_blocked

        run_dir = tmp_path / "agentic-20260427-150000-pid12345"

        # Start the run — should mark this dir as active for sandbox summary
        start_run(run_dir, command="agentic")
        assert summary_mod.get_active_run_dir() == run_dir

        # Simulate a sandbox call that detects an outbound network attempt.
        # _check_blocked is what observe calls after each subprocess; it
        # fires record_denial for each detected denial type.
        sandbox_info = {}
        _check_blocked(
            stderr="curl: (7) Failed to connect to evil.com\n",
            cmd_display="curl evil.com",
            returncode=7,
            sandbox_info=sandbox_info,
            network_engaged=True,
        )

        # Denial recorded in the JSONL (evidence dir)
        jsonl = _denials_path(run_dir)
        assert jsonl.exists()

        # Complete the run — should finalize summary + clear active state
        complete_run(run_dir)
        assert summary_mod.get_active_run_dir() is None

        # Summary file written, JSONL cleaned up
        summary_path = run_dir / summary_mod.SUMMARY_FILE
        assert summary_path.exists()
        assert not jsonl.exists()

        on_disk = json.loads(summary_path.read_text())
        assert on_disk["total_denials"] == 1
        assert on_disk["by_type"] == {"network": 1}
        assert on_disk["denials"][0]["type"] == "network"
        assert "--sandbox" in on_disk["denials"][0]["suggested_fix"]

    def test_failed_run_still_writes_summary(self, tmp_path):
        from core.run.metadata import fail_run, start_run
        from core.sandbox.observe import _check_blocked

        run_dir = tmp_path / "scan-failed"
        start_run(run_dir, command="scan")
        _check_blocked(
            stderr="cannot create '/etc/blocked': Permission denied\n",
            cmd_display="tool /etc/blocked",
            returncode=1,
            sandbox_info={},
            landlock_engaged=True,
        )
        fail_run(run_dir, error="something broke")

        # Summary lands even on failed run (operators want to see what
        # was blocked when diagnosing why the run failed)
        summary_path = run_dir / summary_mod.SUMMARY_FILE
        assert summary_path.exists()
        on_disk = json.loads(summary_path.read_text())
        assert on_disk["by_type"] == {"write": 1}

    def test_sandbox_call_outside_run_does_nothing(self, tmp_path):
        # No start_run → record_denial is a no-op → no files anywhere
        from core.sandbox.observe import _check_blocked

        _check_blocked(
            stderr="curl: (7) Failed to connect\n",
            cmd_display="curl",
            returncode=7,
            sandbox_info={},
            network_engaged=True,
        )
        # No files created
        assert list(tmp_path.iterdir()) == []


@pytest.mark.fresh_process  # Starting a run may need a new signing key.
class TestTrackedRunIntegration:
    """tracked_run() context manager wraps start_run + complete/fail/cancel.
    Summary recording must work for all three exit paths."""

    def _trigger_denial(self, cmd_display="curl", returncode=7):
        from core.sandbox.observe import _check_blocked
        _check_blocked(
            stderr="curl: (7) Failed to connect to evil.com\n",
            cmd_display=cmd_display,
            returncode=returncode,
            sandbox_info={},
            network_engaged=True,
        )

    def test_normal_exit_writes_summary(self, tmp_path):
        from core.run.metadata import tracked_run
        run_dir = tmp_path / "scan-normal"
        with tracked_run(run_dir, command="scan") as rd:
            assert summary_mod.get_active_run_dir() == rd
            self._trigger_denial()
        # Context exited normally → complete_run called → summary written
        assert (run_dir / summary_mod.SUMMARY_FILE).exists()
        assert summary_mod.get_active_run_dir() is None
        on_disk = json.loads((run_dir / summary_mod.SUMMARY_FILE).read_text())
        assert on_disk["total_denials"] == 1

    def test_exception_writes_summary_via_fail_run(self, tmp_path):
        from core.run.metadata import tracked_run
        run_dir = tmp_path / "scan-failed"

        with pytest.raises(RuntimeError), tracked_run(run_dir, command="scan"):
            self._trigger_denial()
            raise RuntimeError("simulated workflow failure")

        # Context exited via exception → fail_run called → summary written
        assert (run_dir / summary_mod.SUMMARY_FILE).exists()
        assert summary_mod.get_active_run_dir() is None

    def test_keyboard_interrupt_writes_summary_via_cancel_run(self, tmp_path):
        from core.run.metadata import tracked_run
        run_dir = tmp_path / "scan-cancelled"

        with pytest.raises(KeyboardInterrupt), \
                tracked_run(run_dir, command="scan"):
            self._trigger_denial()
            raise KeyboardInterrupt()

        # Context exited via Ctrl-C → cancel_run called → summary written
        # (operators want to see what was blocked even on cancelled runs)
        assert (run_dir / summary_mod.SUMMARY_FILE).exists()
        assert summary_mod.get_active_run_dir() is None


class TestRedactsSecretsInCmd:
    """Per 3R1, cmd_display is redact_secrets'd before persisting because
    the summary lives on disk indefinitely (operators paste run dirs into
    bug reports). Original log lines are ephemeral; the JSONL/summary is not."""

    def test_url_credentials_redacted(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial(
            "git clone https://user:secretpass@github.com/x/y.git",
            1, "network",
        )
        records = [
            json.loads(line)
            for line in _denials_path(tmp_path).read_text().splitlines()
            if line
        ]
        assert "secretpass" not in records[0]["cmd"]
        assert "REDACTED" in records[0]["cmd"]

    def test_bearer_header_redacted(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial(
            "curl -H 'Authorization: Bearer abcdef1234567890abcdef1234567890' https://api.example.com",
            1, "network",
        )
        records = [
            json.loads(line)
            for line in _denials_path(tmp_path).read_text().splitlines()
            if line
        ]
        assert "abcdef1234567890" not in records[0]["cmd"]
        assert "REDACTED" in records[0]["cmd"]

    def test_clean_cmd_passes_through(self, tmp_path):
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("git clone https://github.com/foo/bar", 1, "network")
        records = [
            json.loads(line)
            for line in _denials_path(tmp_path).read_text().splitlines()
            if line
        ]
        # No secrets to redact → cmd preserved verbatim
        assert records[0]["cmd"] == "git clone https://github.com/foo/bar"


class TestCli:
    """`python -m core.sandbox.summary <run_dir>` recovery tool — used when
    a process crashed mid-run and never finalized the summary."""

    def test_summarizes_existing_jsonl(self, tmp_path, capsys):
        # Pre-populate JSONL as if a crashed run had recorded denials.
        jsonl = tmp_path / summary_mod.DENIALS_FILE
        jsonl.write_text(
            json.dumps({"ts": "2026-04-27T15:00:00Z", "cmd": "c1",
                        "returncode": 1, "type": "network",
                        "suggested_fix": "..."}) + "\n"
            + json.dumps({"ts": "2026-04-27T15:00:01Z", "cmd": "c2",
                          "returncode": 1, "type": "write",
                          "suggested_fix": "..."}) + "\n"
        )

        rc = summary_mod._cli_main([str(tmp_path)])
        assert rc == 0

        # Stdout reports what was written
        out = capsys.readouterr().out
        assert "Wrote" in out
        assert "2 denials" in out

        # Summary file present, JSONL removed
        assert (tmp_path / summary_mod.SUMMARY_FILE).exists()
        assert not jsonl.exists()

    def test_no_denials_message_when_jsonl_absent(self, tmp_path, capsys):
        # Run dir exists but no JSONL → "no denials" + success exit
        rc = summary_mod._cli_main([str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "no denials" in out

    def test_nonexistent_dir_exits_1(self, tmp_path, capsys):
        bogus = tmp_path / "does-not-exist"
        rc = summary_mod._cli_main([str(bogus)])
        assert rc == 1
        err = capsys.readouterr().err
        assert "not a directory" in err

    def test_path_to_file_not_dir_exits_1(self, tmp_path, capsys):
        f = tmp_path / "a-file"
        f.write_text("")
        rc = summary_mod._cli_main([str(f)])
        assert rc == 1

    def test_no_args_exits_2(self, capsys):
        rc = summary_mod._cli_main([])
        assert rc == 2
        err = capsys.readouterr().err
        # argparse emits lowercase "usage:" by default
        assert "usage" in err.lower()

    def test_too_many_args_exits_2(self, tmp_path, capsys):
        rc = summary_mod._cli_main([str(tmp_path), "extra"])
        assert rc == 2


class TestCliSweep:
    """`python -m core.sandbox.summary --sweep <project_dir>` finalizes ALL
    stranded runs under a project directory, not just one. Used for cleanup
    of a project that accumulated abandoned runs across past sessions
    (cases where `_cleanup_abandoned` couldn't run — different session,
    different command type, or host died)."""

    def _write_jsonl(self, run_dir: Path, n_denials: int) -> None:
        run_dir.mkdir(parents=True, exist_ok=True)
        lines = []
        for i in range(n_denials):
            lines.append(json.dumps({
                "ts": f"2026-04-27T15:00:{i:02d}Z",
                "cmd": f"c{i}",
                "returncode": 1,
                "type": "network",
                "suggested_fix": "...",
            }))
        (run_dir / summary_mod.DENIALS_FILE).write_text("\n".join(lines) + "\n")

    def test_sweeps_multiple_stranded_runs(self, tmp_path, capsys):
        # Project dir with three abandoned runs, each with a JSONL on disk.
        self._write_jsonl(tmp_path / "scan-A", 2)
        self._write_jsonl(tmp_path / "scan-B", 5)
        self._write_jsonl(tmp_path / "scan-C", 1)

        rc = summary_mod._cli_main(["--sweep", str(tmp_path)])
        assert rc == 0

        # All three got summary files
        for name in ("scan-A", "scan-B", "scan-C"):
            assert (tmp_path / name / summary_mod.SUMMARY_FILE).exists()
            assert not (tmp_path / name / summary_mod.DENIALS_FILE).exists()

        out = capsys.readouterr().out
        assert "Swept 3" in out
        assert "3 summary file(s)" in out
        assert "8 total denials" in out  # 2+5+1

    def test_sweep_skips_already_finalized_runs(self, tmp_path, capsys):
        # One stranded run + two already-finalized runs (no JSONL, only
        # summary). Sweep should touch only the stranded one.
        self._write_jsonl(tmp_path / "scan-stranded", 3)
        (tmp_path / "scan-clean-1").mkdir()
        (tmp_path / "scan-clean-1" / summary_mod.SUMMARY_FILE).write_text(
            json.dumps({"total_denials": 0, "by_type": {}, "denials": []})
        )
        (tmp_path / "scan-clean-2").mkdir()  # nothing in it

        rc = summary_mod._cli_main(["--sweep", str(tmp_path)])
        assert rc == 0

        out = capsys.readouterr().out
        assert "Swept 1" in out
        assert "1 summary file(s)" in out
        assert "3 total denials" in out
        # clean-1's pre-existing summary untouched
        clean1 = json.loads((tmp_path / "scan-clean-1" / summary_mod.SUMMARY_FILE).read_text())
        assert clean1["total_denials"] == 0

    def test_sweep_empty_project_dir(self, tmp_path, capsys):
        rc = summary_mod._cli_main(["--sweep", str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Swept 0" in out
        assert "0 summary file(s)" in out

    def test_sweep_skips_dotfiles_and_underscore_dirs(self, tmp_path, capsys):
        # Hidden / underscore-prefixed dirs (e.g. .raptor-state, _tmp)
        # should be skipped even if they happen to contain a JSONL.
        self._write_jsonl(tmp_path / ".hidden", 1)
        self._write_jsonl(tmp_path / "_internal", 1)
        self._write_jsonl(tmp_path / "real-run", 1)

        rc = summary_mod._cli_main(["--sweep", str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Swept 1" in out  # only real-run

    def test_sweep_nonexistent_path_exits_1(self, tmp_path, capsys):
        bogus = tmp_path / "does-not-exist"
        rc = summary_mod._cli_main(["--sweep", str(bogus)])
        assert rc == 1
        err = capsys.readouterr().err
        assert "not a directory" in err

    def test_sweep_path_to_file_exits_1(self, tmp_path, capsys):
        f = tmp_path / "a-file"
        f.write_text("")
        rc = summary_mod._cli_main(["--sweep", str(f)])
        assert rc == 1


class TestAdversarial:
    """Adversarial-review fixes — verify defenses against
    misuse / DoS / symlink attacks / pathological inputs."""

    # ADV1
    def test_details_cannot_override_reserved_fields(self, tmp_path):
        # A caller that passed details containing reserved record keys
        # (`type`, `cmd`, `suggested_fix`, `ts`) used to mask the real
        # values via the dict spread. Fixed by spreading details FIRST
        # so explicit fields override.
        # Note: `returncode` and `denial_type` are positional/named
        # parameters of record_denial itself — passing them as kwargs
        # would TypeError before reaching the dict spread, so they're
        # not in scope for this footgun. The reserved RECORD keys that
        # CAN slip through via **details are: ts, cmd, type,
        # suggested_fix.
        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial(
            "real-cmd", 137, "seccomp",
            type="EVIL_TYPE",
            cmd="EVIL_CMD",
            suggested_fix="EVIL_FIX",
            ts="EVIL_TS",
        )
        records = [json.loads(line) for line in
                   _denials_path(tmp_path).read_text().splitlines() if line]
        r = records[0]
        # Explicit args win — the rogue details didn't override
        assert r["type"] == "seccomp"
        assert r["cmd"] == "real-cmd"
        assert r["suggested_fix"] != "EVIL_FIX"
        assert r["ts"] != "EVIL_TS"
        assert r["returncode"] == 137

    # ADV2
    def test_per_run_cap_drops_excess_denials(self, tmp_path, monkeypatch):
        monkeypatch.setattr(summary_mod, "_evidence_write_failures",
                            dict(summary_mod._evidence_write_failures))
        # Lower the cap so the test runs fast.
        monkeypatch.setattr(summary_mod, "MAX_DENIALS_PER_RUN", 5)
        summary_mod.set_active_run_dir(tmp_path)
        for i in range(20):
            summary_mod.record_denial(f"cmd{i}", 1, "network")
        records = [json.loads(line) for line in
                   _denials_path(tmp_path).read_text().splitlines() if line]
        assert len(records) == summary_mod.MAX_DENIALS_PER_RUN

    def test_denial_counter_resets_per_run(self, tmp_path, monkeypatch):
        monkeypatch.setattr(summary_mod, "_evidence_write_failures",
                            dict(summary_mod._evidence_write_failures))
        # Each set_active_run_dir resets the cap counter.
        monkeypatch.setattr(summary_mod, "MAX_DENIALS_PER_RUN", 3)
        # Run 1: hit the cap
        run1 = tmp_path / "r1"
        run1.mkdir()
        summary_mod.set_active_run_dir(run1)
        for i in range(10):
            summary_mod.record_denial(f"r1c{i}", 1, "network")
        # Run 2: counter resets, can record again
        run2 = tmp_path / "r2"
        run2.mkdir()
        summary_mod.set_active_run_dir(run2)
        for i in range(2):
            summary_mod.record_denial(f"r2c{i}", 1, "network")
        run2_records = [json.loads(line) for line in
                        _denials_path(run2).read_text().splitlines() if line]
        assert len(run2_records) == 2

    # ADV3
    def test_refuses_to_follow_symlink_at_jsonl_path(self, tmp_path):
        # If the JSONL path is a symlink (planted by an attacker who
        # somehow got write access to the run dir), record_denial must
        # NOT follow it and write to the target.
        target = tmp_path / "target-of-attack"
        target.write_text("ATTACKER-OWNED CONTENT\n")
        link = tmp_path / summary_mod.DENIALS_FILE
        os.symlink(target, link)

        summary_mod.set_active_run_dir(tmp_path)
        summary_mod.record_denial("cmd", 1, "network")

        # Target file unmodified — symlink was refused via O_NOFOLLOW
        assert target.read_text() == "ATTACKER-OWNED CONTENT\n"
        # The symlink itself is also unchanged (still a symlink, not a regular file)
        assert link.is_symlink()

    # ADV4
    def test_long_cmd_display_is_truncated(self, tmp_path):
        # A pathologically long cmd_display must be truncated to keep
        # the JSONL line within PIPE_BUF (atomic append guarantee).
        summary_mod.set_active_run_dir(tmp_path)
        long_cmd = "x" * 10_000  # well over MAX_CMD_LEN
        summary_mod.record_denial(long_cmd, 1, "network")
        records = [json.loads(line) for line in
                   _denials_path(tmp_path).read_text().splitlines() if line]
        assert len(records[0]["cmd"]) <= summary_mod.MAX_CMD_LEN
        # Truncation marker present
        assert records[0]["cmd"].endswith("…")
