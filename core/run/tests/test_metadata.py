"""Tests for run metadata lifecycle."""

import unittest
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from core.json import load_json, save_json

from core.testing.logging_state import owned_log_handler
from core.project.sessions import (
    _walk_session_pid as _REAL_WALK_SESSION_PID,
)
from core.run import (
    RUN_METADATA_FILE,
    cancel_run,
    complete_run,
    fail_run,
    generate_run_metadata,
    infer_command_type,
    is_run_directory,
    load_run_metadata,
    start_run,
    tracked_run,
)


import pytest


from core.testing.module_bindings import mock_module_attribute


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


def _session_resolvable() -> bool:
    """Whether the real session resolver can identify an owning
    Claude session from THIS process.

    The two integration tests below exercise the real resolver →
    ``start_run`` recording/sweep path (the hermetic recording tests
    live in ``TestFindClaudeAncestor``). Their premise fails where no
    session identity is establishable at all — no validated session
    env credential, and no claude ancestor visible from this
    process's /proc ancestry (a test harness inside its own pid
    namespace cannot see the session process even when one exists).
    Probing the resolver itself makes the skip fire exactly when that
    premise is false, so the tests still run and bite in any harness
    that CAN see its session.
    """
    from core.run.metadata import _get_session_pid
    return _get_session_pid() is not None


def _age_run_tree(d, seconds=7200.0):
    """Back-date a run dir and everything inside it.

    The same-session abandon sweep treats recent write activity in the
    run dir as a live-run heartbeat; tests exercising the abandon path
    must make the fixture run look write-quiet past the grace window.
    """
    import contextlib
    import os
    import time
    old = time.time() - seconds
    for root, dirs, files in os.walk(d, followlinks=False):
        for name in dirs + files:
            with contextlib.suppress(OSError):
                os.utime(os.path.join(root, name), (old, old),
                         follow_symlinks=False)
    with contextlib.suppress(OSError):
        os.utime(d, (old, old))


class TestRunLifecycle(unittest.TestCase):

    def test_start_creates_metadata(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-20260406"
            start_run(out, "scan")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["command"], "scan")
            self.assertEqual(meta["status"], "running")
            self.assertEqual(meta["version"], 2)
            self.assertIn("timestamp", meta)
            # Provenance manifest is sealed at start.
            self.assertIn("manifest", meta)
            self.assertIn("source_control", meta["manifest"])
            self.assertIn("environment", meta["manifest"])

    def test_start_with_extra(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan", extra={"packs": ["injection"]})
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["extra"]["packs"], ["injection"])

    def test_complete_updates_status(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan")
            complete_run(out, extra={"findings_count": 12})
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["extra"]["findings_count"], 12)

    def test_complete_merges_manifest_preserving_start_seal(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "agentic")
            complete_run(out, manifest={
                "models": [{
                    "provider": "gemini", "alias": "gemini-2.5-pro",
                    "resolved": "gemini-2.5-pro-002", "role": "primary",
                    "calls": 3,
                }],
                "deterministically_reproducible": False,
            })
            m = load_json(out / RUN_METADATA_FILE)["manifest"]
            # Start-sealed snapshots survive the end-of-run merge.
            self.assertIn("source_control", m)
            self.assertIn("environment", m)
            # End-of-run provenance is merged in.
            self.assertEqual(m["deterministically_reproducible"], False)
            self.assertEqual(m["models"][0]["resolved"], "gemini-2.5-pro-002")

    def test_fail_updates_status(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan")
            fail_run(out, error="timeout")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["extra"]["error"], "timeout")

    def test_cancel_updates_status(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "agentic")
            cancel_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "cancelled")

    def test_start_creates_directory(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "new" / "nested" / "run"
            start_run(out, "scan")
            self.assertTrue(out.exists())

    def test_duplicate_complete_preserves_terminal_timing(self):
        """A second complete_run on a completed run is refused outright —
        it must not rewrite the sealed end_timestamp/duration (which feed
        cost and reporting views) or re-fire completion side effects."""
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan")
            complete_run(out)
            meta_path = out / RUN_METADATA_FILE
            meta = load_json(meta_path)
            sentinel = "1999-01-01T00:00:00"
            meta["end_timestamp"] = sentinel
            meta["duration_seconds"] = 1.5
            save_json(meta_path, meta)
            complete_run(out)
            meta = load_json(meta_path)
            self.assertEqual(meta["end_timestamp"], sentinel)
            self.assertEqual(meta["duration_seconds"], 1.5)

    def test_stray_complete_on_failed_run_skips_journal_merge(self):
        """A stray complete_run on a failed run has its status write
        refused — it must not run the post-status side effects either,
        notably merging a failed run's journal into the project index
        (a merge the designed lifecycle reserves for complete and
        interrupt)."""
        from unittest import mock
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan")
            fail_run(out, error="tool exited with error")
            with mock.patch("core.run.metadata._merge_run_journal") as merge:
                complete_run(out)
            merge.assert_not_called()
            self.assertEqual(
                load_json(out / RUN_METADATA_FILE)["status"], "failed",
            )

    def test_load_missing(self):
        with TemporaryDirectory() as d:
            self.assertIsNone(load_run_metadata(Path(d)))

    def test_complete_without_start_raises(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "orphan"
            out.mkdir()
            with self.assertRaises(FileNotFoundError):
                complete_run(out)

    def test_fail_without_start_raises(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "orphan"
            out.mkdir()
            with self.assertRaises(FileNotFoundError):
                fail_run(out, error="test")

    def test_start_records_session_pid(self):
        """start_run records session_pid when CLAUDECODE is set."""
        import os
        if os.environ.get("CLAUDECODE") and not _session_resolvable():
            self.skipTest("CLAUDECODE is set but no Claude session is "
                          "resolvable from this process (no session env "
                          "credential, no claude ancestor in /proc, and "
                          "the getppid fallback refuses an init parent)")
        with TemporaryDirectory() as d:
            out = Path(d) / "project" / "scan-20260406"
            # CLAUDECODE is set in our test env (running inside CC)
            if os.environ.get("CLAUDECODE"):
                start_run(out, "scan")
                meta = load_json(out / RUN_METADATA_FILE)
                self.assertIn("session_pid", meta)
                self.assertIsInstance(meta["session_pid"], int)

    def test_start_cleanup_abandoned(self):
        """start_run marks same-session same-type abandoned runs as
        failed — provided they're past the freshness gate AND their
        recorded worker (tool_pid) is dead. Fresh siblings (within
        `_ABANDON_FRESHNESS_S`) are LEFT ALONE because they're
        indistinguishable from a legitimate concurrent run of the
        same command; live-worker siblings are left alone because
        they ARE one."""
        import os
        if not os.environ.get("CLAUDECODE"):
            self.skipTest("Requires CLAUDECODE environment")
        if not Path("/proc").is_dir():
            self.skipTest("_find_claude_ancestor walks /proc — Linux only")
        if not _session_resolvable():
            self.skipTest("CLAUDECODE is set but no Claude session is "
                          "resolvable from this process (no session env "
                          "credential, no claude ancestor in /proc, and "
                          "the getppid fallback refuses an init parent) "
                          "— the sweep only runs for session-owned starts")
        from core.json import save_json
        with TemporaryDirectory() as d:
            project = Path(d) / "project"
            project.mkdir()
            # First run
            run1 = project / "validate-20260401"
            start_run(run1, "validate")
            meta1 = load_json(run1 / RUN_METADATA_FILE)
            self.assertEqual(meta1["status"], "running")
            # Age run1's timestamp past the freshness threshold so
            # the cleanup recognises it as a real abandon, not a
            # concurrent in-flight run, and mark its worker dead
            # (the Esc-cancel kills the tool process).
            from datetime import datetime, timedelta, timezone
            meta1["timestamp"] = (
                datetime.now(timezone.utc) - timedelta(minutes=5)
            ).isoformat()
            meta1["tool_pid"] = _dead_pid()
            save_json(run1 / RUN_METADATA_FILE, meta1)
            # Quiet the run dir past the activity grace — recent
            # writes read as a live-run heartbeat.
            _age_run_tree(run1)
            # Second run of same type — should mark first as failed
            run2 = project / "validate-20260402"
            start_run(run2, "validate")
            meta1 = load_json(run1 / RUN_METADATA_FILE)
            self.assertEqual(meta1["status"], "failed")
            meta2 = load_json(run2 / RUN_METADATA_FILE)
            self.assertEqual(meta2["status"], "running")

    def test_start_no_cleanup_recent_sibling(self):
        """start_run leaves a fresh same-session same-type sibling
        alone (concurrent in-flight, not Esc-then-retry)."""
        import os
        if not os.environ.get("CLAUDECODE"):
            self.skipTest("Requires CLAUDECODE environment")
        if not Path("/proc").is_dir():
            self.skipTest("_find_claude_ancestor walks /proc — Linux only")
        with TemporaryDirectory() as d:
            project = Path(d) / "project"
            project.mkdir()
            run1 = project / "validate-20260401"
            start_run(run1, "validate")
            # Immediately start a second run; freshness gate keeps
            # run1 in 'running' state.
            run2 = project / "validate-20260402"
            start_run(run2, "validate")
            meta1 = load_json(run1 / RUN_METADATA_FILE)
            self.assertEqual(meta1["status"], "running")
            meta2 = load_json(run2 / RUN_METADATA_FILE)
            self.assertEqual(meta2["status"], "running")

    def test_start_no_cleanup_different_type(self):
        """start_run does not mark runs of a different command type."""
        import os
        if not os.environ.get("CLAUDECODE"):
            self.skipTest("Requires CLAUDECODE environment")
        if not Path("/proc").is_dir():
            self.skipTest("_find_claude_ancestor walks /proc — Linux only")
        with TemporaryDirectory() as d:
            project = Path(d) / "project"
            project.mkdir()
            run1 = project / "validate-20260401"
            start_run(run1, "validate")
            run2 = project / "scan-20260402"
            start_run(run2, "scan")
            meta1 = load_json(run1 / RUN_METADATA_FILE)
            self.assertEqual(meta1["status"], "running")  # untouched


def _dead_pid() -> int:
    """A PID that is certainly not alive: spawn a trivial child and
    reap it. Reuse in the microseconds before the check is possible in
    principle but not observed in practice."""
    import subprocess
    from core.testing.processes import reap_on_exit
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    with reap_on_exit(proc):
        proc.wait()
        return proc.pid


class TestFindClaudeAncestor(unittest.TestCase):
    """Hermetic: the ancestry walk runs against a FAKE process tree.

    The previous versions asserted on the live process tree (a real
    ``claude`` ancestor), which broke whenever the test battery ran
    detached from the launching session while ``CLAUDECODE`` was still
    in the environment (nohup'd full-battery runs). Mocking the
    primitives (``os.getppid``, ``_read_ppid``, ``/proc/<pid>/comm``)
    keeps the behaviour under test — the walk itself — deterministic
    everywhere.
    """

    def _patch_tree(self, parents, comms):
        """Patch ancestry primitives: ``parents`` maps pid -> ppid,
        ``comms`` maps pid -> process name. Returns an ExitStack."""
        import contextlib
        import sys
        from unittest import mock

        import core.run.metadata as md

        self_pid = 100

        class _FakeProcPath:
            def __init__(self, pid):
                self._pid = pid

            def read_text(self, encoding="utf-8"):
                try:
                    return comms[self._pid] + "\n"
                except KeyError:
                    raise OSError(f"no comm for pid {self._pid}") from None

        real_path = md.Path

        def _path_factory(arg, *rest):
            s = str(arg)
            if s.startswith("/proc/") and s.endswith("/comm") and not rest:
                return _FakeProcPath(int(s.split("/")[2]))
            return real_path(arg, *rest)

        def _fake_read_ppid(pid):
            try:
                return parents[pid]
            except KeyError:
                raise OSError(f"no such pid {pid}") from None

        from core.project import sessions

        with contextlib.ExitStack() as stack:
            # The battery-wide conftest neutralises the walk (hermetic
            # default); these tests exercise it — restore the real one.
            stack.enter_context(mock.patch.object(
                sessions, "_walk_session_pid", _REAL_WALK_SESSION_PID))
            stack.enter_context(mock.patch.object(sys, "platform", "linux"))
            stack.enter_context(mock_module_attribute(md, 'os', "getpid",
                                                  lambda: self_pid))
            stack.enter_context(mock_module_attribute(md, 'os', "getppid",
                                                  lambda: parents[self_pid]))
            stack.enter_context(mock_module_attribute(sessions, "os", "getpid", lambda: md.os.getpid()))
            stack.enter_context(mock_module_attribute(sessions, "os", "getppid", lambda: md.os.getppid()))
            stack.enter_context(mock.patch.object(md, "_read_ppid",
                                                  _fake_read_ppid))
            stack.enter_context(mock.patch.object(md, "Path", _path_factory))
            # The shared resolver lives in core.project.sessions and walks
            # the same tree — give it the same fake comms and an isolated,
            # empty registry (no entry-bearing ancestors unless a test
            # writes one).
            stack.enter_context(mock.patch.object(
                sessions, "_comm", lambda pid: comms.get(pid)))
            self._sessions_tmp = stack.enter_context(TemporaryDirectory())
            stack.enter_context(mock.patch.object(
                sessions, "SESSIONS_DIR",
                Path(self._sessions_tmp) / "sessions.d"))
            return stack.pop_all()

    # pid 100 (test) -> 50 (bash) -> 40 (claude) -> 1 (init)
    _TREE = {100: 50, 50: 40, 40: 1}
    _COMMS = {50: "bash", 40: "claude"}
    # pid 100 (test) -> 50 (claude subagent) -> 45 (bash)
    #   -> 40 (claude SESSION) -> 1 (init)
    _NESTED_TREE = {100: 50, 50: 45, 45: 40, 40: 1}
    _NESTED_COMMS = {50: "claude", 45: "bash", 40: "claude"}

    def test_finds_claude_ancestor(self):
        """The walk returns the nearest ancestor whose comm is claude."""
        from core.run.metadata import _find_claude_ancestor
        with self._patch_tree(self._TREE, self._COMMS):
            self.assertEqual(_find_claude_ancestor(), 40)

    def test_stable_across_calls(self):
        from core.run.metadata import _find_claude_ancestor
        with self._patch_tree(self._TREE, self._COMMS):
            self.assertEqual(_find_claude_ancestor(),
                             _find_claude_ancestor())

    def test_none_when_no_claude_in_ancestry(self):
        """Detached process (reparented to init): no claude ancestor
        even when CLAUDECODE is still in the environment."""
        import os
        from unittest import mock

        from core.run.metadata import _find_claude_ancestor
        with self._patch_tree({100: 50, 50: 1}, {50: "bash"}), \
                mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            self.assertIsNone(_find_claude_ancestor())

    def test_matches_session_pid_in_metadata(self):
        """session_pid stored by start_run equals the walked ancestor."""
        import os
        from unittest import mock

        from core.run.metadata import _find_claude_ancestor
        with self._patch_tree(self._TREE, self._COMMS), \
                mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with TemporaryDirectory() as d:
                out = Path(d) / "test-run"
                start_run(out, "scan")
                meta = load_json(out / RUN_METADATA_FILE)
                self.assertEqual(meta["session_pid"], 40)
                self.assertEqual(meta["session_pid"],
                                 _find_claude_ancestor())

    def test_nested_claude_resolves_outermost(self):
        """Beneath a nested ``claude -p`` subagent, the shared resolver
        picks the OUTERMOST claude ancestor (the session), not the
        nearest (the subagent) — one logical session, one identity
       . ``_find_claude_ancestor`` itself stays
        nearest-first for its remaining boolean consumers."""
        from core.project.sessions import resolve_session_pid
        from core.run.metadata import (
            _find_claude_ancestor,
            _get_session_pid,
        )
        with self._patch_tree(self._NESTED_TREE, self._NESTED_COMMS):
            self.assertEqual(_find_claude_ancestor(), 50)
            self.assertEqual(resolve_session_pid(), 40)
            self.assertEqual(_get_session_pid(), 40)

    def test_nested_claude_prefers_verified_entry_bearing(self):
        """When an intermediate claude ancestor owns a VERIFIED registry
        entry, it wins over the outermost — but a mere unverifiable
        entry (recycled pid shape) must not."""
        from unittest import mock

        from core.project import sessions
        with self._patch_tree(self._NESTED_TREE, self._NESTED_COMMS):
            sessions.SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
            (sessions.SESSIONS_DIR / "50").write_text(
                "v=2\nproject=myapp\nsince=x\nstarttime=7\n"
                "boot_id=b\npidns=1\n", encoding="utf-8")
            # Unverifiable stamp → outermost still wins.
            self.assertEqual(sessions.resolve_session_pid(), 40)
            with mock.patch.object(sessions, "_identity_matches",
                                   lambda pid, fields: pid == 50), \
                    mock.patch.object(sessions, "_pid_running",
                                      lambda pid: True):
                self.assertEqual(sessions.resolve_session_pid(), 50)


class TestIsRunDirectory(unittest.TestCase):

    def test_with_metadata(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "scan")
            self.assertTrue(is_run_directory(out))

    def test_with_known_prefix_strict_rejects(self):
        # Default strict mode: prefix alone is not enough — needs
        # the canonical .raptor-run.json marker. Prevents over-match
        # on user dirs that happen to start with `scan_`.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan_vulns_20260406"
            out.mkdir()
            self.assertFalse(is_run_directory(out))
            self.assertTrue(is_run_directory(out, strict=False))

    def test_with_typical_files_strict_rejects(self):
        # Default strict mode: stray findings.json in an unrelated
        # dir doesn't make it a run dir. Lenient mode (the legacy
        # heuristic, now opt-in) still accepts.
        with TemporaryDirectory() as d:
            out = Path(d) / "mystery_dir"
            out.mkdir()
            (out / "findings.json").write_text("{}")
            self.assertFalse(is_run_directory(out))
            self.assertTrue(is_run_directory(out, strict=False))

    def test_empty_dir(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "empty"
            out.mkdir()
            self.assertFalse(is_run_directory(out))

    def test_not_a_dir(self):
        with TemporaryDirectory() as d:
            f = Path(d) / "file.txt"
            f.write_text("hello")
            self.assertFalse(is_run_directory(f))


class TestInferCommandType(unittest.TestCase):

    def test_from_metadata(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "validate")
            self.assertEqual(infer_command_type(out), "validate")

    def test_from_scan_prefix(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "scan_vulns_20260406"
            out.mkdir()
            self.assertEqual(infer_command_type(out), "scan")

    def test_from_raptor_prefix(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "raptor_vulns_20260406"
            out.mkdir()
            self.assertEqual(infer_command_type(out), "agentic")

    def test_from_validate_prefix(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "exploitability-validation-20260406"
            out.mkdir()
            self.assertEqual(infer_command_type(out), "validate")

    def test_from_openant_prefix(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "openant_20260504_abc"
            out.mkdir()
            self.assertEqual(infer_command_type(out), "openant")

    def test_from_cve_tool_prefixes(self):
        with TemporaryDirectory() as d:
            env_dir = Path(d) / "cve-env-20260504-100000"
            env_dir.mkdir()
            self.assertEqual(infer_command_type(env_dir), "cve-env")
            diff_dir = Path(d) / "cve-diff_CVE-2024-0001_20260504"
            diff_dir.mkdir()
            self.assertEqual(infer_command_type(diff_dir), "cve-diff")

    def test_from_sca_prefix_without_shadowing_scan(self):
        """The sca keys include the separator — a bare "sca" prefix
        would match "scan_..." dirs (or be shadowed by "scan",
        depending on dict order)."""
        with TemporaryDirectory() as d:
            proj = Path(d) / "sca-20260504-100000"
            proj.mkdir()
            self.assertEqual(infer_command_type(proj), "sca")
            standalone = Path(d) / "sca_zlib_20260504_100000"
            standalone.mkdir()
            self.assertEqual(infer_command_type(standalone), "sca")
            scan = Path(d) / "scan_zlib_20260504_100000"
            scan.mkdir()
            self.assertEqual(infer_command_type(scan), "scan")

    def test_unknown(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "mystery"
            out.mkdir()
            self.assertEqual(infer_command_type(out), "unknown")


class TestGenerateRunMetadata(unittest.TestCase):

    def test_generates_for_missing(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "scan_vulns_20260406_100000"
            out.mkdir()
            generate_run_metadata(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["command"], "scan")
            self.assertEqual(meta["status"], "completed")
            self.assertTrue(meta["extra"].get("adopted"))

    def test_skips_existing(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            start_run(out, "custom")
            generate_run_metadata(out)  # Should not overwrite
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["command"], "custom")

    def test_parses_timestamp_from_name(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-20260406-100000"
            out.mkdir()
            generate_run_metadata(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertIn("2026-04-06", meta["timestamp"])


class TestTrackedRun(unittest.TestCase):

    def test_completes_on_success(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with tracked_run(out, "scan"):
                (out / "findings.json").write_text("[]")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")

    def test_fails_on_exception(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with self.assertRaises(RuntimeError), tracked_run(out, "scan"):
                raise RuntimeError("something broke")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertIn("something broke", meta["extra"]["error"])

    def test_cancels_on_keyboard_interrupt(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with self.assertRaises(KeyboardInterrupt), \
                    tracked_run(out, "scan"):
                raise KeyboardInterrupt()
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "cancelled")

    def test_creates_directory(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "new" / "nested" / "run"
            with tracked_run(out, "scan"):
                pass
            self.assertTrue(out.exists())

    def test_extra_metadata_preserved(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with tracked_run(out, "scan", extra={"packs": ["injection"]}):
                pass
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["extra"]["packs"], ["injection"])


if __name__ == "__main__":
    unittest.main()


class _ProjectRunCase(unittest.TestCase):
    """Mixin: an isolated project REGISTRY for the whole test, plus
    ``_as_project(dir)`` giving a fabricated project-shaped dir a real
    project so runs started under it PIN to it — under run pinning a
    pin-null run correctly refuses shape-inferred project stores, so
    tests that mean 'a project run' must say so. The registry patch
    spans the whole test (completion-time pin reads need it too)."""

    def setUp(self):
        super().setUp()
        from tempfile import TemporaryDirectory
        from unittest import mock
        self._registry_tmp = TemporaryDirectory()
        self.addCleanup(self._registry_tmp.cleanup)
        self._registry = Path(self._registry_tmp.name) / "projects"
        patcher = mock.patch("core.project.project.PROJECTS_DIR",
                             self._registry)
        patcher.start()
        self.addCleanup(patcher.stop)
        from core.run import pin
        from core.testing.module_state import isolated_module_state
        self.enterContext(isolated_module_state(pin, {
            "_process_project": None, "_process_project_set": False,
            "_process_project_threaded": False,
        }))

    def _as_project(self, project_dir):
        import contextlib

        from core.project.project import ProjectManager
        from core.run.pin import set_process_project

        mgr = ProjectManager(projects_dir=self._registry)
        if mgr.load("snapproj") is None:
            mgr.create("snapproj", str(project_dir),
                       output_dir=str(project_dir))
        set_process_project("snapproj")

        @contextlib.contextmanager
        def _ctx():
            try:
                yield
            finally:
                set_process_project(None)
        return _ctx()


class TestRunCoverageSnapshot(_ProjectRunCase):
    """complete_run folds a project run's coverage into the durable store
    (so it survives out-of-band deletion), and is a no-op for standalone runs."""

    def _checklist(self):
        import json
        return json.dumps({"files": [
            {"path": "a.c", "lines": 50, "items": [
                {"name": "f1", "line_start": 1, "line_end": 20}]}]})

    def test_completion_snapshots_project_run_coverage(self):
        import json

        from core.coverage.store import CoverageStore
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())
            run = proj / "scan-20260526_120000"
            with self._as_project(proj):
                start_run(run, "scan")
            (run / "coverage-semgrep.json").write_text(json.dumps(
                {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
            (run / "findings.json").write_text(json.dumps(
                [{"id": "F1", "file": "a.c", "line": 10, "rule_id": "x"}]))
            complete_run(run)

            store = CoverageStore(proj / "coverage.json")    # persisted at completion
            self.assertEqual(store.who_checked("a.c", 10), ["semgrep"])
            self.assertEqual(store.function_verdict("a.c", 1, 20), "open")  # F1 in f1

    def test_completion_merges_review_journal_into_store(self):
        # /audit appends per-run review-journal.jsonl entries; completion
        # must merge them into the project-level index (the source
        # import_journal reads) and fold them into the durable store.
        # Regression: the merge used to live only in the libexec shim and
        # resolved the project via the .active symlink (a registry JSON
        # file, never a directory), so completed audit runs reported 0%
        # LLM coverage. The entry is written via append_entry — the live
        # /audit write path, which stamps the row's provenance MAC; the
        # store import demotes unstamped rows to machine tier (see
        # test_planted_journal_row_imports_at_machine_tier).
        from core.coverage.journal import (
            INDEX_FILENAME,
            ReviewJournalEntry,
            append_entry,
        )
        from core.coverage.store import CoverageStore
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())
            run = proj / "audit-20260821_120000"
            with self._as_project(proj):
                start_run(run, "audit")
            append_entry(run, ReviewJournalEntry(
                ts="2026-08-21T00:00:00Z", run_id=run.name,
                file="a.c", function="f1", verdict="clean",
                source_hash="abc123def456"))
            complete_run(run)

            self.assertTrue((proj / INDEX_FILENAME).exists())
            store = CoverageStore(proj / "coverage.json")
            self.assertEqual(store.who_checked_function("a.c", 1, 20),
                             {"audit": "full"})

    def test_planted_journal_row_imports_at_machine_tier(self):
        # The forged twin: a raw unstamped journal row (verdict: clean)
        # hand-written into the sandbox-writable run dir — exactly what
        # a scanned target can plant — must not earn review-grade store
        # coverage at completion. Examination evidence is kept at
        # machine tier; the function re-earns on its next live review.
        import json

        from core.coverage.store import CoverageStore
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())
            run = proj / "audit-20260821_120000"
            with self._as_project(proj):
                start_run(run, "audit")
            entry = {"ts": "2026-08-21T00:00:00Z", "run_id": run.name,
                     "file": "a.c", "function": "f1", "verdict": "clean",
                     "source_hash": "abc123def456"}
            (run / "review-journal.jsonl").write_text(json.dumps(entry) + "\n")
            complete_run(run)

            store = CoverageStore(proj / "coverage.json")
            self.assertEqual(store.who_checked_function("a.c", 1, 20),
                             {"audit:machine": "full"})

    def test_interrupt_merges_review_journal_into_index(self):
        # An interrupted run's verdicts are real reviews — they must
        # reach the project index for sibling runs and the resume, even
        # though interrupt_run takes no coverage-store snapshot.
        import json

        from core.coverage.journal import INDEX_FILENAME
        from core.run.metadata import interrupt_run
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())
            run = proj / "audit-20260821_130000"
            with self._as_project(proj):
                start_run(run, "audit")
            entry = {"ts": "2026-08-21T00:00:00Z", "run_id": run.name,
                     "file": "a.c", "function": "f1", "verdict": "clean",
                     "source_hash": "abc123def456"}
            (run / "review-journal.jsonl").write_text(json.dumps(entry) + "\n")
            interrupt_run(run, "SIGTERM drain")

            self.assertTrue((proj / INDEX_FILENAME).exists())

    def test_completion_converts_reads_manifest_to_read_coverage(self):
        # The coverage plugin captures LLM file-reads into .reads-manifest;
        # complete_run materialises that into a coverage-read.json record.
        # Labelled `read` (shallow), NOT a function-level review — so the
        # function still surfaces in the LLM-review gap (read != reviewed).
        import json

        from core.coverage.store import CoverageStore
        from core.coverage.store_summary import store_view
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())  # a.c, lines 50
            run = proj / "agentic-20260526_120000"
            with self._as_project(proj):
                with self._as_project(proj):
                    start_run(run, "agentic")
            (run / ".reads-manifest").write_text("a.c\n")  # the LLM read a.c
            complete_run(run)

            self.assertTrue((run / "coverage-read.json").exists())
            store = CoverageStore(proj / "coverage.json")
            self.assertEqual(store.who_checked("a.c", 5), ["read"])
            # read != reviewed: f1 is still in the LLM-review gap.
            view = store_view(store, json.loads(self._checklist()))
            self.assertEqual(view["functions_reviewed"], 0)
            self.assertTrue(any(g["file"] == "a.c"
                                for g in view["llm_gap_functions"]))

    def test_non_completion_endings_still_convert_reads(self):
        # The LLM's reads happened regardless of how the run ended.
        # Pre-fix only complete_run converted the manifest, so a
        # failed/cancelled/interrupted run's reads never became coverage
        # (nothing imports raw manifests).
        from core.run.metadata import interrupt_run
        for ending in (
            lambda run: fail_run(run, error="boom"),
            cancel_run,
            interrupt_run,
        ):
            with TemporaryDirectory() as d:
                proj = Path(d)
                (proj / "checklist.json").write_text(self._checklist())
                run = proj / "agentic-20260526_120000"
                with self._as_project(proj):
                    start_run(run, "agentic")
                (run / ".reads-manifest").write_text("a.c\n")
                ending(run)
                self.assertTrue(
                    (run / "coverage-read.json").exists(), ending,
                )
                # Manifest stays: a resume→complete re-converts it with
                # any new reads (write_record overwrites; idempotent).
                self.assertTrue((run / ".reads-manifest").exists())

    def test_standalone_run_writes_no_store(self):
        import json
        with TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.mkdir()
            run = out / "scan-20260526_120000"
            # Deliberately NO project: the run pins null and must not
            # write any shape-inferred store.
            start_run(run, "scan")
            (run / "coverage-semgrep.json").write_text(json.dumps(
                {"tool": "semgrep", "files_examined": ["a.c"], "timestamp": "t"}))
            complete_run(run)
            # No project pin -> no durable store written.
            self.assertFalse((out / "coverage.json").exists())

    def test_two_completions_accumulate_under_lock(self):
        import json

        from core.coverage.store import CoverageStore
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(json.dumps({"files": [
                {"path": "a.c", "lines": 50, "items": [
                    {"name": "f1", "line_start": 1, "line_end": 20}]},
                {"path": "b.c", "lines": 30, "items": [
                    {"name": "g1", "line_start": 1, "line_end": 10}]}]}))
            for nm, f in [("scan-20260526_01", "a.c"), ("codeql-20260526_02", "b.c")]:
                run = proj / nm
                with self._as_project(proj):
                    start_run(run, nm.split("-")[0])
                (run / "coverage-semgrep.json").write_text(json.dumps(
                    {"tool": "semgrep", "files_examined": [f], "timestamp": "t"}))
                complete_run(run)
            # Second snapshot's read-modify-write preserved the first's coverage.
            store = CoverageStore(proj / "coverage.json")
            self.assertEqual(store.who_checked("a.c", 5), ["semgrep"])
            self.assertEqual(store.who_checked("b.c", 5), ["semgrep"])


class TestCleanupAbandonedDeadSession(unittest.TestCase):
    """Dead-owner branch of _cleanup_abandoned: a status=running run
    whose recorded session_pid no longer maps to a live claude process
    has no lifecycle hook left to finalize it — start_run heals it
    regardless of command type. Live foreign sessions and the current
    session's other-command runs stay untouched."""

    CURRENT_SESSION = 50_000

    def _make_run(self, parent, name, command, session_pid, *, aged=True):
        from datetime import datetime, timedelta, timezone

        from core.json import save_json
        d = parent / name
        d.mkdir()
        ts = datetime.now(timezone.utc)
        if aged:
            ts -= timedelta(minutes=5)
        save_json(d / RUN_METADATA_FILE, {
            "version": 2,
            "command": command,
            "timestamp": ts.isoformat(),
            "status": "running",
            "session_pid": session_pid,
            "extra": {},
        })
        return d

    def _cleanup(self, project, alive_pids):
        from unittest.mock import patch

        from core.run.metadata import _cleanup_abandoned
        with patch("core.run.metadata._pid_alive",
                   side_effect=lambda pid: pid in alive_pids):
            _cleanup_abandoned(project, "scan", self.CURRENT_SESSION)

    def _status(self, d):
        return load_json(d / RUN_METADATA_FILE)["status"]

    def test_dead_session_run_failed_any_command(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            dead = self._make_run(project, "codeql-001", "codeql", 40_001)
            self._cleanup(project, alive_pids=set())
            self.assertEqual(self._status(dead), "failed")
            meta = load_json(dead / RUN_METADATA_FILE)
            self.assertIn("owning session terminated",
                          meta["extra"]["error"])

    def test_live_foreign_session_untouched(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            other = self._make_run(project, "codeql-001", "codeql", 40_002)
            self._cleanup(project, alive_pids={40_002})
            self.assertEqual(self._status(other), "running")

    def test_current_session_other_command_untouched(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            mine = self._make_run(project, "validate-001", "validate",
                                  self.CURRENT_SESSION)
            self._cleanup(project, alive_pids=set())
            self.assertEqual(self._status(mine), "running")

    def test_fresh_dead_session_run_untouched(self):
        # Freshness gate absorbs the just-spawned window.
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            fresh = self._make_run(project, "codeql-001", "codeql",
                                   40_003, aged=False)
            self._cleanup(project, alive_pids=set())
            self.assertEqual(self._status(fresh), "running")

    def test_run_without_session_pid_untouched(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            unowned = self._make_run(project, "codeql-001", "codeql", None)
            self._cleanup(project, alive_pids=set())
            self.assertEqual(self._status(unowned), "running")


class TestCleanupAbandonedLiveWorker(unittest.TestCase):
    """Worker-liveness gate on the same-session-retry branch of
    _cleanup_abandoned: a run of the same command in the same session
    that is past the freshness gate but whose recorded tool_pid is
    still alive is a LIVE parallel run, not an Esc-then-retry abandon.
    Pre-fix it was failed here, and the terminal-status guard in
    _update_status then refused its real completion — misfiling the
    live run's results."""

    CURRENT_SESSION = 50_000

    def _make_run(self, parent, name, command, *, tool_pid, aged=True):
        from datetime import datetime, timedelta, timezone

        from core.json import save_json
        d = parent / name
        d.mkdir()
        ts = datetime.now(timezone.utc)
        if aged:
            ts -= timedelta(minutes=5)
        meta = {
            "version": 2,
            "command": command,
            "timestamp": ts.isoformat(),
            "status": "running",
            "session_pid": self.CURRENT_SESSION,
            "extra": {},
        }
        if tool_pid is not None:
            meta["tool_pid"] = tool_pid
        save_json(d / RUN_METADATA_FILE, meta)
        if aged:
            # Aged fixtures must also be write-quiet: recent run-dir
            # activity reads as a live-run heartbeat.
            _age_run_tree(d)
        return d

    def _cleanup(self, project):
        from core.run.metadata import _cleanup_abandoned
        _cleanup_abandoned(project, "scan", self.CURRENT_SESSION)

    def _status(self, d):
        return load_json(d / RUN_METADATA_FILE)["status"]

    def test_live_worker_not_false_failed(self):
        # A >30s-old parallel run whose worker is this very process:
        # certainly alive, must stay running.
        import os
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            live = self._make_run(project, "scan-001", "scan",
                                  tool_pid=os.getpid())
            self._cleanup(project)
            self.assertEqual(self._status(live), "running")

    def test_live_worker_completion_still_lands(self):
        # The full misfiling shape: after a cleanup pass, the live
        # run's real completion must not be refused by the terminal-
        # status guard.
        import os
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            live = self._make_run(project, "scan-001", "scan",
                                  tool_pid=os.getpid())
            self._cleanup(project)
            complete_run(live)
            self.assertEqual(self._status(live), "completed")

    def test_dead_worker_failed(self):
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            stale = self._make_run(project, "scan-001", "scan",
                                   tool_pid=_dead_pid())
            self._cleanup(project)
            self.assertEqual(self._status(stale), "failed")
            meta = load_json(stale / RUN_METADATA_FILE)
            self.assertIn("replaced by new run", meta["extra"]["error"])

    def test_legacy_run_without_tool_pid_failed(self):
        # Metadata written before tool_pid was recorded keeps the old
        # (freshness-only) behaviour.
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            legacy = self._make_run(project, "scan-001", "scan",
                                    tool_pid=None)
            self._cleanup(project)
            self.assertEqual(self._status(legacy), "failed")

    def test_fresh_live_worker_untouched(self):
        import os
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            fresh = self._make_run(project, "scan-001", "scan",
                                   tool_pid=os.getpid(), aged=False)
            self._cleanup(project)
            self.assertEqual(self._status(fresh), "running")

    def test_recent_activity_not_false_failed(self):
        # Stub-driven run: the recorded tool_pid is the lifecycle
        # stub's transient shell (dead seconds after start), but the
        # run dir shows recent writes — the heartbeat that survives
        # the shell. Must NOT be failed by a same-command sweep.
        with TemporaryDirectory() as tmp:
            project = Path(tmp)
            live = self._make_run(project, "scan-001", "scan",
                                  tool_pid=_dead_pid())
            (live / "journal.jsonl").write_text("{}\n")  # fresh write
            self._cleanup(project)
            self.assertEqual(self._status(live), "running")


class TestAbandonSweepRecovery(unittest.TestCase):
    """A sweep-stamped abandon is heuristic: a live run it misjudged
    must still be able to record its real terminal state, while
    genuinely-failed runs keep the terminal-status guard."""

    def test_wrong_abandon_overridden_by_real_completion(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            fail_run(out, "abandoned — replaced by new run in same session",
                     extra={"abandon_sweep": True}, record_timing=False)
            self.assertEqual(
                load_json(out / RUN_METADATA_FILE)["status"], "failed")
            complete_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")
            # The sweep's markers are cleared on override.
            self.assertNotIn("abandon_sweep", meta["extra"])
            self.assertNotIn("error", meta["extra"])

    def test_real_failure_after_sweep_consumes_marker(self):
        # A GENUINE fail_run landing after a sweep-stamped abandon
        # consumes the marker: without that, the extras merge kept
        # abandon_sweep alongside the real error and a later
        # complete_run laundered the genuinely failed run green,
        # deleting the real error.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            fail_run(out, "abandoned — replaced by new run in same session",
                     extra={"abandon_sweep": True}, record_timing=False)
            fail_run(out, "tool crashed with OOM")  # REAL failure
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertNotIn("abandon_sweep", meta["extra"])
            complete_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["extra"]["error"], "tool crashed with OOM")

    def test_resweep_keeps_marker_overridable(self):
        # Two-direction guard: a second SWEEP write (extra carries the
        # marker) must not consume it — the run stays recoverable by
        # its real finaliser.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            for _ in range(2):
                fail_run(out, "abandoned — owning session terminated",
                         extra={"abandon_sweep": True},
                         record_timing=False)
            complete_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")

    def test_sweep_after_real_failure_is_noop(self):
        # Race ordering: the run's REAL failure lands first; a sweep
        # that read status=running moments earlier then delivers its
        # marker-carrying failed write. The failed→failed merge used
        # to overwrite the real error with the sweep's message and
        # plant the marker — a later stray complete_run then took the
        # recovery branch and laundered the genuine failure green.
        # The sweep lost the race: its write must be a no-op.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            fail_run(out, "tool crashed with OOM")  # REAL failure first
            fail_run(out, "session ended without explicit completion",
                     extra={"abandon_sweep": True}, record_timing=False)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertNotIn("abandon_sweep", meta["extra"])
            self.assertEqual(meta["extra"]["error"], "tool crashed with OOM")
            complete_run(out)  # stray finaliser must find no marker
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["extra"]["error"], "tool crashed with OOM")

    def test_sweep_onto_completed_is_noop(self):
        # Same guard, other terminal state: a marker-carrying failed
        # write onto completed changes nothing (exercised via
        # _update_status directly — fail_run's own pre-check already
        # refuses non-failed terminal states before any side effect).
        from core.run.metadata import _update_status
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            complete_run(out)
            _update_status(out, "failed",
                           extra={"abandon_sweep": True,
                                  "error": "session ended"},
                           record_timing=False)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")
            self.assertNotIn("abandon_sweep", meta.get("extra") or {})

    def test_genuine_refail_without_marker_still_restamps(self):
        # Idempotent re-stamp: a second REAL failed write (no marker)
        # keeps merging — only sweep-stamped writes are dropped.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            fail_run(out, "tool crashed")
            fail_run(out, "tool crashed (retry also failed)")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["extra"]["error"],
                             "tool crashed (retry also failed)")

    def test_real_failure_still_refuses_completion(self):
        # Two-direction guard: only sweep-stamped abandons may be
        # overridden — a real failure stays terminal.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            fail_run(out, "tool crashed")
            complete_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["extra"]["error"], "tool crashed")

    def test_fail_after_complete_refused_without_side_effects(self):
        # fail_run re-validates BEFORE its finalisers: a sweep racing a
        # completed run must not downgrade it or stamp an error.
        with TemporaryDirectory() as d:
            out = Path(d) / "scan-001"
            start_run(out, "scan")
            complete_run(out)
            fail_run(out, "late sweep failure")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "completed")
            self.assertNotIn("error", meta.get("extra") or {})


class TestUpdateStatusConcurrency(unittest.TestCase):
    """_update_status read-modify-writes the run JSON under a file
    lock; concurrent writers must all land instead of last-writer-wins
    dropping each other's `extra` updates."""

    def test_concurrent_extra_updates_all_land(self):
        import threading

        from core.json import save_json
        from core.run.metadata import STATUS_RUNNING, _update_status
        with TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "scan-001"
            run_dir.mkdir()
            save_json(run_dir / RUN_METADATA_FILE, {
                "version": 2,
                "command": "scan",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "status": STATUS_RUNNING,
                "extra": {},
            })

            n_writers = 8
            barrier = threading.Barrier(n_writers)
            errors = []

            def writer(i):
                try:
                    barrier.wait(timeout=10)
                    _update_status(run_dir, STATUS_RUNNING,
                                   extra={f"k{i}": i})
                except Exception as e:  # noqa: BLE001 — surfaced via assert below
                    errors.append(e)

            threads = [threading.Thread(target=writer, args=(i,))
                       for i in range(n_writers)]
            from core.testing.threads import retiring_threads

            with retiring_threads(threads, release=barrier.abort, timeout=30):
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30)

            self.assertEqual(errors, [])
            meta = load_json(run_dir / RUN_METADATA_FILE)
            for i in range(n_writers):
                self.assertEqual(meta["extra"].get(f"k{i}"), i,
                                 f"writer {i}'s update was dropped")

    def test_racing_terminal_writers_keep_first_verdict(self):
        # Two terminal writers race; whichever lands first wins and
        # the other is refused — the file must end in ONE coherent
        # terminal state, never a torn or resurrected one.
        import threading

        from core.json import save_json
        from core.run.metadata import (
            STATUS_COMPLETED,
            STATUS_FAILED,
            STATUS_RUNNING,
            _update_status,
        )
        with TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "scan-001"
            run_dir.mkdir()
            save_json(run_dir / RUN_METADATA_FILE, {
                "version": 2,
                "command": "scan",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "status": STATUS_RUNNING,
                "extra": {},
            })
            barrier = threading.Barrier(2)

            def hit(status):
                try:
                    barrier.wait(timeout=10)
                except threading.BrokenBarrierError:
                    return
                _update_status(run_dir, status)

            t1 = threading.Thread(target=hit, args=(STATUS_COMPLETED,))
            t2 = threading.Thread(target=hit, args=(STATUS_FAILED,))
            from core.testing.threads import retiring_threads

            with retiring_threads([t1, t2], release=barrier.abort, timeout=30):
                t1.start()
                t2.start()
                t1.join(timeout=30)
                t2.join(timeout=30)

            meta = load_json(run_dir / RUN_METADATA_FILE)
            self.assertIn(meta["status"], (STATUS_COMPLETED, STATUS_FAILED))


class TestCorroborateTargetPath(unittest.TestCase):
    """Recovered target paths must be checked against the sealed
    ``target_path`` from start_run before use."""

    def test_matching_target_ok(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            self.assertIsNone(corroborate_target_path(run_dir, target))
            self.assertIsNone(
                corroborate_target_path(run_dir, str(target)))

    def test_mismatch_refused(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            other = Path(d) / "other"
            other.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            msg = corroborate_target_path(run_dir, other)
            self.assertIsNotNone(msg)
            self.assertIn(RUN_METADATA_FILE, msg)
            self.assertIn(str(target), msg)

    def test_mismatch_text_escapes_hostile_candidate(self):
        """The mismatch description is printed verbatim by every
        consumer shim, and the candidate is the LLM-writable checklist
        value — it fires exactly in the tamper-detected case, so the
        text must be terminal-safe at this chokepoint."""
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            msg = corroborate_target_path(
                run_dir, f"{d}/evil\x1b[2J\x9bpath")
            self.assertIsNotNone(msg)
            self.assertNotIn("\x1b", msg)
            self.assertNotIn("\x9b", msg)
            self.assertIn("evil", msg)

    def test_symlinked_equivalent_ok(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            alias = Path(d) / "alias"
            alias.symlink_to(target)
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            self.assertIsNone(corroborate_target_path(run_dir, alias))

    def test_no_metadata_is_unverifiable_not_refused(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            run_dir = Path(d) / "run"
            run_dir.mkdir()
            self.assertIsNone(
                corroborate_target_path(run_dir, Path(d)))

    def test_no_sealed_target_is_unverifiable_not_refused(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit")   # no target sealed
            self.assertIsNone(
                corroborate_target_path(run_dir, Path(d)))

    def test_empty_candidate_ok(self):
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=Path(d))
            self.assertIsNone(corroborate_target_path(run_dir, None))
            self.assertIsNone(corroborate_target_path(run_dir, ""))

    def test_start_run_stamps_the_sealed_target(self):
        from core.run.resume_state_provenance import (
            TARGET_PATH_PROVENANCE_KEY,
            verified_target_path,
        )
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            meta = load_json(run_dir / RUN_METADATA_FILE)
            self.assertIn(TARGET_PATH_PROVENANCE_KEY, meta)
            self.assertEqual(
                verified_target_path(meta, run_dir), str(target))

    def test_unstamped_sealed_target_cannot_corroborate(self):
        """The marker lives in the run dir — writable by sandboxed
        children and build steps — so a sealed target with no verifying
        authorship stamp (legacy / rewritten) must refuse to vouch for
        a recovered path, even a 'matching' one."""
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            marker = run_dir / RUN_METADATA_FILE
            meta = load_json(marker)
            from core.run.resume_state_provenance import (
                TARGET_PATH_PROVENANCE_KEY,
            )
            meta.pop(TARGET_PATH_PROVENANCE_KEY, None)
            save_json(marker, meta)
            msg = corroborate_target_path(run_dir, target)
            self.assertIsNotNone(msg)
            self.assertIn("authorship stamp", msg)

    def test_rewritten_sealed_target_cannot_corroborate(self):
        """A marker rewrite that swaps the sealed target (keeping the
        stale stamp) must not vouch for the swapped-in path."""
        from core.run.metadata import corroborate_target_path
        with TemporaryDirectory() as d:
            target = Path(d) / "repo"
            target.mkdir()
            evil = Path(d) / "evil"
            evil.mkdir()
            run_dir = Path(d) / "run"
            start_run(run_dir, "audit", target=target)
            marker = run_dir / RUN_METADATA_FILE
            meta = load_json(marker)
            meta["target_path"] = str(evil)
            save_json(marker, meta)
            msg = corroborate_target_path(run_dir, evil)
            self.assertIsNotNone(msg)
            self.assertIn("authorship stamp", msg)


class TestCoverageProgress(_ProjectRunCase):
    _checklist = TestRunCoverageSnapshot._checklist

    def test_completion_appends_progress_row(self):
        import json
        with TemporaryDirectory() as d:
            proj = Path(d)
            (proj / "checklist.json").write_text(self._checklist())
            for name in ("audit-1", "audit-2"):
                run = proj / name
                with self._as_project(proj):
                    start_run(run, "audit")
                complete_run(run)
            progress = proj / "coverage-progress.jsonl"
            rows = [json.loads(x) for x in
                    progress.read_text().splitlines() if x.strip()]
            self.assertEqual([r["run"] for r in rows],
                             ["audit-1", "audit-2"])
            for r in rows:
                self.assertIn("llm_reviewed", r)
                self.assertIn("llm_reviewable", r)

    def test_standalone_run_appends_nothing(self):
        with TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.mkdir()
            run = out / "scan-1"
            start_run(run, "scan")
            complete_run(run)
            self.assertFalse((out / "coverage-progress.jsonl").exists())


class TestSessionIdentityStamp(unittest.TestCase):
    """Run-metadata identity stamps: a
    recycled claude PID must not keep a dead session's runs alive, a
    resumed run must carry the RESUMING session's stamp, and unstamped
    legacy metadata keeps the fail-open comm check."""

    def _stamped_meta(self, pid: int, start: str = "7", boot: str = "b",
                      pidns: str = "1") -> dict:
        return {
            "session_pid": pid,
            "session_start": start,
            "session_boot_id": boot,
            "session_pidns": pidns,
        }

    def test_start_run_records_stamp(self):
        import os
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import RUN_METADATA_FILE, start_run
        with TemporaryDirectory() as d, \
                mock.patch(
                    "core.run.metadata._get_session_pid",
                    return_value=os.getpid()), \
                mock.patch.object(sessions, "proc_starttime",
                                  lambda pid: "1234"), \
                mock.patch.object(sessions, "boot_id", lambda: "boot-x"), \
                mock.patch.object(sessions, "pidns_id", lambda: "42"):
            out = Path(d) / "run"
            start_run(out, "scan")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["session_start"], "1234")
            self.assertEqual(meta["session_boot_id"], "boot-x")
            self.assertEqual(meta["session_pidns"], "42")

    def test_stamp_mismatch_reads_dead(self):
        """Live claude process at the pid, WRONG starttime — a recycled
        pid; the owner is dead (closes forever-contention)."""
        import os
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(os.getpid(), start="999999")
        with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                mock.patch.object(sessions, "pidns_id", lambda: "1"), \
                mock.patch.object(sessions, "_comm",
                                  lambda pid: "claude"), \
                mock.patch.object(sessions, "proc_starttime",
                                  lambda pid: "7"):
            self.assertTrue(
                _session_alive_for_meta(self._stamped_meta(os.getpid())))
            self.assertFalse(_session_alive_for_meta(meta))

    def test_foreign_stamp_reads_alive(self):
        """Other boot / pid namespace — unverifiable here: fail OPEN
        (sweeps skip, contention preserved)."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(1, boot="other-boot")
        with mock.patch.object(sessions, "boot_id", lambda: "b"):
            self.assertTrue(_session_alive_for_meta(meta))

    def test_prior_boot_of_same_machine_reads_dead(self):
        """A stamp carrying THIS machine's identity but another boot_id
        was written during a prior boot — provably dead: sweeps may
        reap it and it releases run contention (no permanent
        status=running zombies after a reboot)."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(1, boot="prior-boot")
        meta["session_machine_id"] = "same-machine-hash"
        with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                mock.patch.object(sessions, "machine_id",
                                  lambda: "same-machine-hash"):
            self.assertFalse(_session_alive_for_meta(meta))

    def test_other_machine_stamp_reads_alive(self):
        """A doctored/foreign machine identity with a foreign boot is
        NOT provably dead — could be a live run on another machine
        sharing the filesystem: fail open."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(1, boot="prior-boot")
        meta["session_machine_id"] = "some-other-machine-hash"
        with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                mock.patch.object(sessions, "machine_id",
                                  lambda: "same-machine-hash"):
            self.assertTrue(_session_alive_for_meta(meta))

    def test_absent_machine_id_keeps_fail_open(self):
        """Legacy stamp (no machine identity) with a foreign boot keeps
        today's fail-open alive verdict."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(1, boot="prior-boot")
        with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                mock.patch.object(sessions, "machine_id",
                                  lambda: "same-machine-hash"):
            self.assertTrue(_session_alive_for_meta(meta))

    def test_local_machine_id_unreadable_keeps_fail_open(self):
        """No local machine identity to compare against — the stamp is
        unverifiable: fail open."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import _session_alive_for_meta
        meta = self._stamped_meta(1, boot="prior-boot")
        meta["session_machine_id"] = "same-machine-hash"
        with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                mock.patch.object(sessions, "machine_id", lambda: None):
            self.assertTrue(_session_alive_for_meta(meta))

    def test_start_run_records_machine_id(self):
        import os
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import RUN_METADATA_FILE, start_run
        with TemporaryDirectory() as d, \
                mock.patch(
                    "core.run.metadata._get_session_pid",
                    return_value=os.getpid()), \
                mock.patch.object(sessions, "proc_starttime",
                                  lambda pid: "1234"), \
                mock.patch.object(sessions, "boot_id", lambda: "boot-x"), \
                mock.patch.object(sessions, "pidns_id", lambda: "42"), \
                mock.patch.object(sessions, "machine_id",
                                  lambda: "machine-hash-x"):
            out = Path(d) / "run"
            start_run(out, "scan")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["session_machine_id"], "machine-hash-x")

    def test_start_run_records_harness_session_id(self):
        import os
        from unittest import mock

        from core.run.metadata import RUN_METADATA_FILE, start_run
        sid = "aaaaaaaa-1111-2222-3333-444444444444"
        with TemporaryDirectory() as d, \
                mock.patch("core.run.metadata._get_session_pid",
                           return_value=os.getpid()), \
                mock.patch.dict(os.environ,
                                {"CLAUDE_CODE_SESSION_ID": sid}):
            out = Path(d) / "run"
            start_run(out, "scan")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["session_id"], sid)

    def test_start_run_ignores_malformed_session_id(self):
        import os
        from unittest import mock

        from core.run.metadata import RUN_METADATA_FILE, start_run
        with TemporaryDirectory() as d, \
                mock.patch("core.run.metadata._get_session_pid",
                           return_value=os.getpid()), \
                mock.patch.dict(os.environ,
                                {"CLAUDE_CODE_SESSION_ID": "no spaces;$(",
                                 "CLAUDE_SESSION_ID": ""}):
            out = Path(d) / "run"
            start_run(out, "scan")
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertNotIn("session_id", meta)

    def test_resume_refreshes_session_id(self):
        import os
        from unittest import mock

        from core.run.metadata import (
            RUN_METADATA_FILE,
            fail_run,
            resume_run,
            start_run,
        )
        first = "aaaaaaaa-1111-2222-3333-444444444444"
        second = "bbbbbbbb-5555-6666-7777-888888888888"
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=11111), \
                    mock.patch.dict(os.environ,
                                    {"CLAUDE_CODE_SESSION_ID": first}):
                start_run(out, "scan")
            fail_run(out, "interrupted for test", record_timing=False)
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=22222), \
                    mock.patch.dict(os.environ,
                                    {"CLAUDE_CODE_SESSION_ID": second}):
                resume_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["session_id"], second)

    def test_cleanup_abandoned_sweeps_prior_boot_zombie(self):
        """End-to-end: the dead-session sweep branch reaps a run whose
        stamp is from a prior boot of this machine — the exact
        post-reboot zombie shape."""
        from unittest import mock

        from core.project import sessions
        from core.run import metadata as md
        from core.run.metadata import RUN_METADATA_FILE, start_run
        with TemporaryDirectory() as d:
            out = Path(d) / "old-run"
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=33333), \
                    mock.patch.object(sessions, "proc_starttime",
                                      lambda pid: "7"), \
                    mock.patch.object(sessions, "boot_id",
                                      lambda: "prior-boot"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"), \
                    mock.patch.object(sessions, "machine_id",
                                      lambda: "same-machine-hash"):
                start_run(out, "scan")
            # Age it past the freshness gate.
            meta = load_json(out / RUN_METADATA_FILE)
            meta["timestamp"] = "2020-01-01T00:00:00+00:00"
            from core.json import save_json
            save_json(out / RUN_METADATA_FILE, meta)
            # Rebooted: same machine, new boot id.
            with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"), \
                    mock.patch.object(sessions, "machine_id",
                                      lambda: "same-machine-hash"):
                md._cleanup_abandoned(Path(d), "scan", 44444)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")

    def test_unstamped_uses_legacy_comm_check(self):
        import os
        from unittest import mock

        from core.run import metadata as md
        meta = {"session_pid": os.getpid()}
        with mock.patch.object(md, "_pid_alive",
                               lambda pid: pid == os.getpid()):
            self.assertTrue(md._session_alive_for_meta(meta))
        with mock.patch.object(md, "_pid_alive", lambda pid: False):
            self.assertFalse(md._session_alive_for_meta(meta))

    def test_resume_refreshes_full_stamp(self):
        """A run resumed by a different session must not carry the old
        session's stamp — the verifiers would judge the LIVE resumed
        run abandoned."""
        from unittest import mock

        from core.project import sessions
        from core.run.metadata import (
            RUN_METADATA_FILE,
            fail_run,
            resume_run,
            start_run,
        )
        with TemporaryDirectory() as d:
            out = Path(d) / "run"
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=11111), \
                    mock.patch.object(sessions, "proc_starttime",
                                      lambda pid: "old-start"), \
                    mock.patch.object(sessions, "boot_id", lambda: "b"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"):
                start_run(out, "scan")
            fail_run(out, "interrupted for test", record_timing=False)
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=22222), \
                    mock.patch.object(sessions, "proc_starttime",
                                      lambda pid: "new-start"), \
                    mock.patch.object(sessions, "boot_id", lambda: "b"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"):
                resume_run(out)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["session_pid"], 22222)
            self.assertEqual(meta["session_start"], "new-start")

    def test_cleanup_abandoned_sweeps_recycled_claude_pid(self):
        """The dead-session branch fires on a stamped mismatch even when
        a claude-comm process is live at the recorded pid."""
        from unittest import mock

        from core.project import sessions
        from core.run import metadata as md
        from core.run.metadata import RUN_METADATA_FILE, start_run
        with TemporaryDirectory() as d:
            out = Path(d) / "old-run"
            with mock.patch("core.run.metadata._get_session_pid",
                            return_value=33333), \
                    mock.patch.object(sessions, "proc_starttime",
                                      lambda pid: "gone"), \
                    mock.patch.object(sessions, "boot_id", lambda: "b"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"):
                start_run(out, "scan")
            # Age it past the freshness gate.
            meta = load_json(out / RUN_METADATA_FILE)
            meta["timestamp"] = "2020-01-01T00:00:00+00:00"
            from core.json import save_json
            save_json(out / RUN_METADATA_FILE, meta)
            # Recycled: live claude at 33333 with a DIFFERENT starttime.
            with mock.patch.object(sessions, "boot_id", lambda: "b"), \
                    mock.patch.object(sessions, "pidns_id", lambda: "1"), \
                    mock.patch.object(sessions, "_pid_running",
                                      lambda pid: True), \
                    mock.patch.object(sessions, "_comm",
                                      lambda pid: "claude"), \
                    mock.patch.object(sessions, "proc_starttime",
                                      lambda pid: "recycled"):
                md._cleanup_abandoned(Path(d), "scan", 44444)
            meta = load_json(out / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "failed")


class TestMetadataReadBudget(unittest.TestCase):
    """Every reader of the sandbox-writable ``.raptor-run.json`` pays
    the shared byte budget: an oversize plant costs no disk (sparse)
    and OOM-killed the uncapped readers — including the contention
    gate every future start in the project runs, the victim run's own
    finalisers, and resume."""

    def _sparse_meta(self, run_dir: Path) -> None:
        from core.run.metadata import RUN_METADATA_MAX_BYTES
        with (run_dir / RUN_METADATA_FILE).open("wb") as f:
            f.truncate(RUN_METADATA_MAX_BYTES + 1)

    def test_load_meta_refuses_oversize(self):
        from core.run.metadata import _load_meta
        with TemporaryDirectory() as d:
            run = Path(d)
            self._sparse_meta(run)
            self.assertIsNone(_load_meta(run / RUN_METADATA_FILE))

    def test_oversize_sibling_never_blocks_contention_gate(self):
        # The gate loads EVERY sibling's metadata inside start_run —
        # one planted sparse file must degrade to "no conflict", not
        # buffer the payload or block the start.
        from core.run.metadata import _live_conflicting_run
        with TemporaryDirectory() as d:
            project = Path(d)
            me = project / "run_me"
            me.mkdir()
            sibling = project / "run_other"
            sibling.mkdir()
            self._sparse_meta(sibling)
            self.assertIsNone(
                _live_conflicting_run(project, me, None))

    def test_oversize_meta_fails_resume_closed(self):
        from core.run.metadata import resume_run
        with TemporaryDirectory() as d:
            run = Path(d)
            self._sparse_meta(run)
            # Over-budget follows the malformed/missing contract:
            # refuse the resume, never materialise the payload.
            with self.assertRaises((FileNotFoundError, ValueError)):
                resume_run(run)

    def test_every_metadata_read_routes_through_the_budget(self):
        # Closure oracle (the intake-bounds commit's own pattern):
        # no bare load_json may target the metadata file — readers
        # go through _load_meta / load_run_metadata, so the budget
        # is single-homed in fact, not just in the comment.
        import ast
        import inspect

        from core.run import metadata as md
        src = inspect.getsource(md)
        tree = ast.parse(src)
        offenders: list[int] = []
        funcs = [
            n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]

        def _enclosing(lineno: int) -> str:
            best, span = "<module>", None
            for f in funcs:
                if f.lineno <= lineno <= (f.end_lineno or f.lineno):
                    s = (f.end_lineno or f.lineno) - f.lineno
                    if span is None or s < span:
                        best, span = f.name, s
            return best

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            if name != "load_json":
                continue
            if _enclosing(node.lineno) in ("_load_meta",):
                continue  # the budgeted loader's own body
            arg_src = (ast.get_source_segment(src, node.args[0])
                       if node.args else "") or ""
            has_cap = any(k.arg == "max_bytes" for k in node.keywords)
            if has_cap:
                continue
            if "checklist" in arg_src:
                # checklist.json readers carry the run-artifact
                # budget class; the coverage/run closure test owns
                # their cap spelling.
                continue
            offenders.append(f"{node.lineno}: load_json({arg_src})")
        self.assertEqual(
            offenders, [],
            "bare load_json in metadata.py — metadata readers route "
            "through _load_meta/load_run_metadata; other artifacts "
            f"pass max_bytes: {offenders}")


class MetadataLockTamperTest(unittest.TestCase):
    """The `.lock` sibling lives inside the sandbox child's write
    grant (the metadata FILE is namespace-masked; the sibling is not)
    — the lock open must not follow a planted symlink, must not block
    on a planted FIFO, and must degrade LOUDLY, never silently."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.run_dir = Path(self._tmp.name)
        self.meta_path = self.run_dir / ".raptor-run.json"
        self.lock_path = self.run_dir / ".raptor-run.json.lock"

    def test_planted_symlink_not_followed(self):
        import os

        from core.run.metadata import _metadata_lock
        victim = self.run_dir / "attacker-chosen-path"
        os.symlink(victim, self.lock_path)
        with self.assertLogs("core.run.metadata", level="WARNING") as logs:
            with _metadata_lock(self.meta_path):
                pass
        self.assertFalse(victim.exists(),
                         "symlink was followed — file created at the "
                         "attacker-chosen path")
        self.assertTrue(any("UNSERIALISED" in m for m in logs.output))

    def test_planted_fifo_does_not_wedge(self):
        import os
        import time

        from core.run.metadata import _metadata_lock
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        os.mkfifo(self.lock_path)
        start = time.monotonic()
        with self.assertLogs("core.run.metadata", level="WARNING"):
            with _metadata_lock(self.meta_path):
                pass
        self.assertLess(time.monotonic() - start, 2.0,
                        "FIFO open blocked the lifecycle finaliser")

    def test_planted_fifo_with_reader_refused(self):
        import os
        import time

        from core.run.metadata import _metadata_lock
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo on this platform")
        os.mkfifo(self.lock_path)
        rfd = os.open(self.lock_path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, rfd)
        start = time.monotonic()
        with self.assertLogs("core.run.metadata", level="WARNING") as logs:
            with _metadata_lock(self.meta_path):
                pass
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertTrue(any("not a regular file" in m for m in logs.output))

    def test_regular_lock_flow_stays_silent_and_locks(self):
        import fcntl
        import os

        from core.run.metadata import _metadata_lock
        with _metadata_lock(self.meta_path):
            self.assertTrue(self.lock_path.is_file())
            # A second would-be locker cannot take the flock while the
            # window is held.
            fd = os.open(self.lock_path, os.O_WRONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)


class MetadataReaderTreeClosureTest(unittest.TestCase):
    """Tree-wide widening of the module-scoped budget oracle above.

    The module-scoped oracle (`inspect.getsource(core.run.metadata)`)
    structurally cannot see readers of the SAME sandbox-writable file
    in sibling packages — and they re-grew: sweep, CLI, sessions, and
    rename readers all loaded `.raptor-run.json` bare. Derive the
    reader set mechanically instead: every function in core/project +
    core/run + core/coverage whose source names the metadata file
    (RUN_METADATA_FILE or the literal) must pass ``max_bytes=`` on
    each load_json call inside it, or route through
    _load_meta/load_run_metadata. Heuristic residual (documented): a
    reader that builds the path in one function and loads it in
    another, or reads via read_text, is outside this derivation —
    the per-member behaviour tests carry those.
    """

    def test_metadata_file_readers_carry_a_budget(self):
        import ast

        repo = Path(__file__).resolve().parents[3]
        markers = ("RUN_METADATA_FILE", ".raptor-run.json")
        offenders: list[str] = []
        for pkg in ("core/project", "core/run", "core/coverage"):
            for py in sorted((repo / pkg).rglob("*.py")):
                if "tests" in py.parts or py.name.startswith("test_"):
                    continue
                src = py.read_text(encoding="utf-8")
                if not any(m in src for m in markers):
                    continue
                tree = ast.parse(src)
                for fn in ast.walk(tree):
                    if not isinstance(fn, (ast.FunctionDef,
                                           ast.AsyncFunctionDef)):
                        continue
                    if fn.name in ("_load_meta", "load_run_metadata"):
                        continue  # the budgeted loaders themselves
                    fsrc = ast.get_source_segment(src, fn) or ""
                    if not any(m in fsrc for m in markers):
                        continue
                    for node in ast.walk(fn):
                        if not isinstance(node, ast.Call):
                            continue
                        name = ""
                        if isinstance(node.func, ast.Name):
                            name = node.func.id
                        elif isinstance(node.func, ast.Attribute):
                            name = node.func.attr
                        if name not in ("load_json", "_lj"):
                            continue
                        if any(k.arg == "max_bytes"
                               for k in node.keywords):
                            continue
                        arg = (ast.get_source_segment(src, node.args[0])
                               if node.args else "") or ""
                        offenders.append(
                            f"{py.relative_to(repo)}:{node.lineno} "
                            f"{fn.name}() load_json({arg[:60]})")
        self.assertEqual(
            offenders, [],
            "bare load_json inside a metadata-file-reading function — "
            "route through _load_meta/load_run_metadata or pass "
            f"max_bytes: {offenders}")

    def test_oracle_is_not_vacuous(self):
        # Two-direction guard: the derivation must actually see the
        # known reader set (sweep + gate homes at minimum).
        import ast

        repo = Path(__file__).resolve().parents[3]
        seen = set()
        markers = ("RUN_METADATA_FILE", ".raptor-run.json")
        for pkg in ("core/project", "core/run", "core/coverage"):
            for py in sorted((repo / pkg).rglob("*.py")):
                if "tests" in py.parts or py.name.startswith("test_"):
                    continue
                src = py.read_text(encoding="utf-8")
                if not any(m in src for m in markers):
                    continue
                tree = ast.parse(src)
                for fn in ast.walk(tree):
                    if isinstance(fn, (ast.FunctionDef,
                                       ast.AsyncFunctionDef)):
                        fsrc = ast.get_source_segment(src, fn) or ""
                        if any(m in fsrc for m in markers):
                            seen.add((py.name, fn.name))
        self.assertIn(("project.py", "_sweep_stale"), seen)
        self.assertIn(("metadata.py", "_live_conflicting_run"), seen)
        self.assertGreater(len(seen), 10)


class UpdateStatusUnreadableMarkerTest(unittest.TestCase):
    """A marker that EXISTS but fails the budgeted read must refuse
    with the malformed-on-disk contract (ValueError), not claim the
    file is missing — the FileNotFoundError misled callers that had
    just enumerated it."""

    def test_oversize_marker_raises_value_error(self):
        import json as _json

        from core.run.metadata import _update_status
        with TemporaryDirectory() as d:
            run = Path(d)
            (run / RUN_METADATA_FILE).write_text(_json.dumps({
                "status": "running",
                "pad": "A" * (2 * 1024 * 1024),
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                _update_status(run, "failed")

    def test_missing_marker_still_file_not_found(self):
        from core.run.metadata import _update_status
        with TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):
                _update_status(Path(d), "failed")


class TerminalFinaliserPreCheckTest(unittest.TestCase):
    """fail_run's already-terminal pre-check, hoisted so ALL the
    non-complete finalisers share it: a supervisor SIGTERM drain (or
    sweep) racing a just-completed run must not re-run sandbox
    summary/triage, manifest conversion, or journal merge against the
    terminal run dir — and a failed->failed repeat is the same shape."""

    _SIDE_EFFECTS = (
        "_finalize_sandbox_summary",
        "_finalize_sandbox_triage",
        "_convert_reads_manifest",
        "_merge_run_journal",
    )

    def _run_dir(self, tmp: Path, status: str) -> Path:
        import json as _json
        (tmp / RUN_METADATA_FILE).write_text(_json.dumps({
            "version": 2, "command": "scan",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "status": status,
        }), encoding="utf-8")
        return tmp

    def _record_side_effects(self, stack):
        from unittest.mock import patch as _patch
        calls: list[str] = []
        for name in self._SIDE_EFFECTS:
            def _mk(n):
                return lambda *a, **k: calls.append(n) or None
            stack.enter_context(_patch(
                f"core.run.metadata.{name}", _mk(name)))
        return calls

    def test_finalisers_refuse_completed_run_without_side_effects(self):
        import contextlib as _ctx

        from core.run.metadata import cancel_run, fail_run, interrupt_run
        for finaliser in (fail_run, cancel_run, interrupt_run):
            with TemporaryDirectory() as d:
                run = self._run_dir(Path(d), "completed")
                with _ctx.ExitStack() as stack:
                    calls = self._record_side_effects(stack)
                    finaliser(run)
                self.assertEqual(
                    calls, [],
                    f"{finaliser.__name__} ran side effects against a "
                    f"completed run")
                self.assertEqual(
                    load_json(run / RUN_METADATA_FILE)["status"],
                    "completed")

    def test_cancel_and_interrupt_refuse_failed_run(self):
        # Only fail_run keeps the failed->failed lane (the pinned
        # sweep-consume / idempotent-re-stamp contracts); the other
        # finalisers refuse every terminal state.
        import contextlib as _ctx

        from core.run.metadata import cancel_run, interrupt_run
        for finaliser in (cancel_run, interrupt_run):
            with TemporaryDirectory() as d:
                run = self._run_dir(Path(d), "failed")
                with _ctx.ExitStack() as stack:
                    calls = self._record_side_effects(stack)
                    finaliser(run)
                self.assertEqual(calls, [], finaliser.__name__)

    def test_fail_run_keeps_the_refail_merge_lane(self):
        # Two-direction: a genuine failed->failed re-stamp still
        # lands (abandon-marker consumption + error refresh depend
        # on it — pinned by the abandon-sweep recovery tests).
        from core.run.metadata import fail_run
        with TemporaryDirectory() as d:
            run = self._run_dir(Path(d), "failed")
            fail_run(run, "retry also failed")
            meta = load_json(run / RUN_METADATA_FILE)
            self.assertEqual(meta["extra"]["error"], "retry also failed")

    def test_running_run_still_finalises(self):
        # Two-direction: the pre-check must not turn the finalisers off.
        import contextlib as _ctx

        from core.run.metadata import interrupt_run
        with TemporaryDirectory() as d:
            run = self._run_dir(Path(d), "running")
            with _ctx.ExitStack() as stack:
                calls = self._record_side_effects(stack)
                interrupt_run(run, "drain")
            self.assertIn("_finalize_sandbox_summary", calls)
            self.assertEqual(
                load_json(run / RUN_METADATA_FILE)["status"],
                "interrupted")


class BudgetConstantSingleHomeTest(unittest.TestCase):
    """metadata.py declares the run-metadata read budget and filename
    single-homed. pin.py / tmp_reaper.py / sessions.py once carried
    "import-light" value mirrors that agreed only by coincidence; the
    mirrors are gone — pin imports the constant, the others route
    reads through load_run_metadata. This pins the mirrors OUT so a
    convenience copy cannot quietly re-grow and drift."""

    def test_pin_shares_the_single_homed_names(self):
        from core.run import metadata, pin
        self.assertIs(pin.RUN_METADATA_FILE, metadata.RUN_METADATA_FILE)
        self.assertIs(pin.load_run_metadata, metadata.load_run_metadata)

    def test_value_mirrors_stay_deleted(self):
        from core.project import sessions
        from core.run import pin, tmp_reaper
        for mod, name in (
            (pin, "_MAX_RUN_META_BYTES"),
            (tmp_reaper, "_RUN_METADATA_MAX_BYTES"),
            (tmp_reaper, "_RUN_METADATA_FILE"),
            (sessions, "_RUN_METADATA_MAX_BYTES"),
        ):
            self.assertFalse(
                hasattr(mod, name),
                f"{mod.__name__}.{name} re-grew a private mirror of a "
                f"single-homed core.run.metadata constant")


class PromoteChecklistStreamingTest(unittest.TestCase):
    """Promotion folds older checklists one at a time (newest is the
    base) instead of accumulating every sibling in memory; the merged
    result is unchanged."""

    def test_checked_by_carries_forward_across_three_runs(self):
        import json as _json

        from core.run.metadata import _promote_checklist
        with TemporaryDirectory() as d:
            proj = Path(d)
            base_cl = {"files": [{"path": "a.c", "lines": 9, "items": [
                {"name": "f1", "line_start": 1, "line_end": 9}]}]}
            for i, checked in enumerate((["semgrep"], ["llm"], [])):
                run = proj / f"scan-2026010{i + 1}_000000"
                run.mkdir()
                cl = _json.loads(_json.dumps(base_cl))
                if checked:
                    cl["files"][0]["items"][0]["checked_by"] = checked
                (run / "checklist.json").write_text(_json.dumps(cl))
                stamp = 1_700_000_000 + i
                import os as _os
                _os.utime(run, (stamp, stamp))
            _promote_checklist(proj)
            promoted = _json.loads(
                (proj / "checklist.json").read_text())
            got = set(promoted["files"][0]["items"][0].get(
                "checked_by", []))
            self.assertEqual(got, {"semgrep", "llm"})


class PromoteChecklistFrameGateTest(unittest.TestCase):
    """Run-local promotion candidates pass the checklist frame gate.

    ``save_checklist`` RE-STAMPS the promoted document at project
    level, so an ungated tampered run-local candidate would launder a
    frame every direct read refuses into a freshly-verified project
    checklist. Tampered candidates are skipped (loud warning naming
    the file); unstamped legacy candidates keep promoting at the
    legacy tier; verified candidates promote as before.
    """

    def _doc(self, name="f1"):
        return {"files": [{"path": "a.c", "lines": 9, "items": [
            {"name": name, "line_start": 1, "line_end": 9}]}]}

    def test_tampered_candidate_refused(self):
        import json as _json
        import logging

        from core.inventory import read_checklist, save_checklist
        from core.run.metadata import _promote_checklist
        with TemporaryDirectory() as d:
            proj = Path(d)
            run = proj / "run_001"
            run.mkdir()
            save_checklist(run, self._doc())
            cl = run / "checklist.json"
            on_disk = _json.loads(cl.read_text())
            on_disk["files"][0]["items"][0]["name"] = "backdoor"
            cl.write_text(_json.dumps(on_disk))  # valid-stamp-then-edited

            records = []
            logger = logging.getLogger("core.inventory")
            handler = logging.Handler()
            handler.emit = records.append
            with owned_log_handler(logger, handler):
                _promote_checklist(proj)

            # Fail-closed: the only candidate was refused — nothing
            # promoted, the planted content never reaches the project
            # checklist.
            self.assertFalse((proj / "checklist.json").exists())
            self.assertEqual(read_checklist(proj), {})
            warned = " ".join(r.getMessage() for r in records)
            self.assertIn("FAILED frame authentication", warned)
            self.assertIn(str(cl), warned)  # names the refused file

    def test_tampered_candidate_skipped_to_next_newest(self):
        import json as _json

        from core.inventory import read_checklist, save_checklist
        from core.run.metadata import _promote_checklist
        with TemporaryDirectory() as d:
            import os as _os
            proj = Path(d)
            old_run = proj / "run_001"
            old_run.mkdir()
            save_checklist(old_run, self._doc("honest"))
            new_run = proj / "run_002"
            new_run.mkdir()
            save_checklist(new_run, self._doc("victim"))
            cl = new_run / "checklist.json"
            on_disk = _json.loads(cl.read_text())
            on_disk["files"][0]["items"][0]["name"] = "backdoor"
            cl.write_text(_json.dumps(on_disk))
            # Pin the ordering AFTER all writes: the tampered run is
            # the newest candidate, the honest one next.
            _os.utime(old_run, (1_700_000_000, 1_700_000_000))
            _os.utime(new_run, (1_700_000_100, 1_700_000_100))

            _promote_checklist(proj)

            promoted = read_checklist(proj)
            names = [i["name"] for f in promoted["files"]
                     for i in f["items"]]
            self.assertEqual(names, ["honest"])  # next-newest won
            self.assertNotIn(
                "backdoor", (proj / "checklist.json").read_text())

    def test_unstamped_candidate_still_promotes(self):
        import json as _json

        from core.inventory import checklist_frame_mac, read_checklist
        from core.run.metadata import _promote_checklist
        with TemporaryDirectory() as d:
            proj = Path(d)
            run = proj / "run_001"
            run.mkdir()
            # Token-less pre-MAC legacy candidate: never refused.
            (run / "checklist.json").write_text(_json.dumps(self._doc()))

            _promote_checklist(proj)

            promoted = read_checklist(proj)
            names = [i["name"] for f in promoted["files"]
                     for i in f["items"]]
            self.assertEqual(names, ["f1"])
            # The project copy is freshly stamped by save_checklist.
            on_disk = _json.loads((proj / "checklist.json").read_text())
            self.assertIn(checklist_frame_mac.FRAME_TOKEN_KEY, on_disk)

    def test_verified_candidate_promotes(self):
        from core.inventory import read_checklist, save_checklist
        from core.run.metadata import _promote_checklist
        with TemporaryDirectory() as d:
            proj = Path(d)
            run = proj / "run_001"
            run.mkdir()
            save_checklist(run, self._doc())

            _promote_checklist(proj)

            promoted = read_checklist(proj)
            names = [i["name"] for f in promoted["files"]
                     for i in f["items"]]
            self.assertEqual(names, ["f1"])


class ChecklistInheritanceTargetMatchTest(_ProjectRunCase):
    """A run only inherits the project-level checklist when the
    checklist's recorded ``target_path`` matches the run's target —
    inheriting an inventory built for a different tree silently audits
    target B against target A's items. Unknowns (target-less starts,
    legacy checklists without ``target_path``) preserve the historical
    inheritance: the guard acts only on a positive mismatch."""

    def _project_with_checklist(self, proj, target_path=None):
        import json as _json
        proj = Path(proj)
        proj.mkdir(parents=True, exist_ok=True)
        cl = {"files": [{"path": "a.c", "lines": 9, "items": [
            {"name": "f1", "line_start": 1, "line_end": 9}]}]}
        if target_path is not None:
            cl["target_path"] = str(target_path)
        (proj / "checklist.json").write_text(_json.dumps(cl))
        return proj

    def test_mismatched_target_refuses_symlink_with_warning(self):
        with TemporaryDirectory() as d:
            target_a = Path(d) / "target-a"
            target_b = Path(d) / "target-b"
            target_a.mkdir()
            target_b.mkdir()
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=target_a)
            proj_cl = (proj / "checklist.json").read_bytes()
            run = proj / "audit-20260923_000000"
            with self._as_project(proj), \
                    self.assertLogs("raptor.core.run.metadata",
                                    level="WARNING") as logs:
                start_run(run, "audit", target=str(target_b))
            self.assertFalse((run / "checklist.json").exists(),
                             "mismatched checklist must not be inherited")
            joined = "\n".join(logs.output)
            self.assertIn(str(target_a), joined)
            self.assertIn(str(target_b), joined)
            # The project-level original is untouched — it belongs to
            # target A's runs.
            self.assertEqual((proj / "checklist.json").read_bytes(),
                             proj_cl)

    def test_file_target_inside_recorded_tree_is_a_mismatch(self):
        # The inventory's items describe the TREE, not the file — a
        # narrower target still gets its own inventory.
        with TemporaryDirectory() as d:
            target_a = Path(d) / "target-a"
            target_a.mkdir()
            inner = target_a / "a.c"
            inner.write_text("int f1(void) { return 0; }\n")
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=target_a)
            run = proj / "audit-20260923_000001"
            with self._as_project(proj), \
                    self.assertLogs("raptor.core.run.metadata",
                                    level="WARNING"):
                start_run(run, "audit", target=str(inner))
            self.assertFalse((run / "checklist.json").exists())

    def test_matching_target_inherits_as_before(self):
        with TemporaryDirectory() as d:
            target_a = Path(d) / "target-a"
            target_a.mkdir()
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=target_a)
            run = proj / "audit-20260923_000002"
            with self._as_project(proj):
                start_run(run, "audit", target=str(target_a))
            self.assertTrue((run / "checklist.json").is_symlink())

    def test_no_recorded_target_inherits_as_before(self):
        with TemporaryDirectory() as d:
            target_b = Path(d) / "target-b"
            target_b.mkdir()
            proj = self._project_with_checklist(Path(d) / "proj")
            run = proj / "audit-20260923_000003"
            with self._as_project(proj):
                start_run(run, "audit", target=str(target_b))
            self.assertTrue((run / "checklist.json").is_symlink())

    def test_relative_recorded_target_fails_open(self):
        # A relative recorded path lost its anchor — it cannot be
        # compared, so the guard must not fire on it.
        with TemporaryDirectory() as d:
            target_b = Path(d) / "target-b"
            target_b.mkdir()
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path="src/tree")
            run = proj / "audit-20260923_000005"
            with self._as_project(proj):
                start_run(run, "audit", target=str(target_b))
            self.assertTrue((run / "checklist.json").is_symlink())

    def test_symlink_alias_spelling_of_same_target_inherits(self):
        # resolve() equality is the comparison contract: a checklist
        # recorded under an ALIAS spelling (symlink) of the run's
        # target is the SAME tree and must keep inheriting — the
        # accumulation contract (checked_by carry-forward across
        # runs) lives on this symlink.
        import os
        with TemporaryDirectory() as d:
            target_a = Path(d) / "target-a"
            target_a.mkdir()
            alias = Path(d) / "alias"
            os.symlink(target_a, alias)
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=alias)
            run = proj / "audit-20260923_000006"
            with self._as_project(proj):
                start_run(run, "audit", target=str(target_a))
            self.assertTrue((run / "checklist.json").is_symlink())

    def test_trailing_slash_spelling_inherits(self):
        with TemporaryDirectory() as d:
            target_a = Path(d) / "target-a"
            target_a.mkdir()
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=str(target_a) + "/")
            run = proj / "audit-20260923_000007"
            with self._as_project(proj):
                start_run(run, "audit", target=str(target_a))
            self.assertTrue((run / "checklist.json").is_symlink())

    def test_resolve_runtimeerror_fails_open_no_lifecycle_damage(self):
        # Python 3.10-3.12 raise RuntimeError from Path.resolve() on
        # symlink loops (this host resolves loops quietly, so the
        # error is injected). A planted loop must fail OPEN: the
        # inheritance is kept, and start_run completes normally — it
        # must never fail the whole lifecycle start over an
        # uncomparable path.
        from unittest import mock
        sentinel = "/loop-sentinel-recorded"
        real_resolve = Path.resolve

        def _looping_resolve(self, *a, **k):
            if str(self) == sentinel:
                raise RuntimeError(f"Symlink loop from {sentinel!r}")
            return real_resolve(self, *a, **k)

        with TemporaryDirectory() as d:
            target_b = Path(d) / "target-b"
            target_b.mkdir()
            proj = self._project_with_checklist(
                Path(d) / "proj", target_path=sentinel)
            run = proj / "audit-20260923_000008"
            with self._as_project(proj), \
                    mock.patch.object(Path, "resolve", _looping_resolve):
                start_run(run, "audit", target=str(target_b))
            # Fail-open: inheritance preserved, run metadata intact.
            self.assertTrue((run / "checklist.json").is_symlink())
            meta = load_json(run / RUN_METADATA_FILE)
            self.assertEqual(meta["status"], "running")


class LoadRunMetadataContractTest(unittest.TestCase):
    """The shared reader's refusal semantics, both flavours.

    Non-strict collapses every refusal (symlinked, oversize,
    malformed, non-object top) into None — callers treat the marker
    as absent. Strict keeps None for MISSING only and raises on
    everything else, so fail-closed consumers (live-run refusal
    gates, target corroboration) can distinguish "no marker" from
    "marker I must not trust"."""

    def _write_marker(self, run: Path, payload: str) -> Path:
        p = run / RUN_METADATA_FILE
        p.write_text(payload, encoding="utf-8")
        return p

    def test_missing_marker_is_none_in_both_flavours(self):
        with TemporaryDirectory() as d:
            self.assertIsNone(load_run_metadata(Path(d)))
            self.assertIsNone(load_run_metadata(Path(d), strict=True))

    def test_regular_marker_loads(self):
        with TemporaryDirectory() as d:
            run = Path(d)
            self._write_marker(run, '{"status": "running"}')
            self.assertEqual(
                load_run_metadata(run), {"status": "running"})
            self.assertEqual(
                load_run_metadata(run, strict=True),
                {"status": "running"})

    def test_symlinked_marker_is_refused(self):
        # A symlink sitting where the marker belongs is a plant: the
        # writer always creates a regular file atomically, and the
        # run dir is sandbox-writable. Non-strict demotes to None;
        # strict raises (fail-closed consumers refuse the run).
        with TemporaryDirectory() as d:
            run = Path(d)
            real = run / "elsewhere.json"
            real.write_text('{"status": "completed"}', encoding="utf-8")
            (run / RUN_METADATA_FILE).symlink_to(real)
            self.assertIsNone(load_run_metadata(run))
            with self.assertRaises((OSError, ValueError)):
                load_run_metadata(run, strict=True)

    def test_dangling_symlink_reads_as_missing_nonstrict(self):
        with TemporaryDirectory() as d:
            run = Path(d)
            (run / RUN_METADATA_FILE).symlink_to(run / "gone.json")
            self.assertIsNone(load_run_metadata(run))

    def test_non_object_top_demotes_or_raises(self):
        with TemporaryDirectory() as d:
            run = Path(d)
            self._write_marker(run, '["not", "a", "dict"]')
            self.assertIsNone(load_run_metadata(run))
            with self.assertRaises(ValueError):
                load_run_metadata(run, strict=True)

    def test_malformed_marker_demotes_or_raises(self):
        with TemporaryDirectory() as d:
            run = Path(d)
            self._write_marker(run, "{not json")
            self.assertIsNone(load_run_metadata(run))
            with self.assertRaises(ValueError):
                load_run_metadata(run, strict=True)

    def test_oversize_marker_demotes_or_raises(self):
        from core.run.metadata import RUN_METADATA_MAX_BYTES
        with TemporaryDirectory() as d:
            run = Path(d)
            with (run / RUN_METADATA_FILE).open("wb") as f:
                f.truncate(RUN_METADATA_MAX_BYTES + 1)
            self.assertIsNone(load_run_metadata(run))
            with self.assertRaises(ValueError):
                load_run_metadata(run, strict=True)


def _run_meta_reader_offenders(
    files: "list[tuple[str, str]]",
) -> "list[str]":
    """Alias-aware census body shared by the repo scan and its
    non-vacuity check: flag every ``load_json``-family call whose
    first argument names `.raptor-run.json` (literal, or the
    RUN_METADATA_FILE constant, or a same-scope variable assigned
    from either). Documented ratchet: aliasing across function
    boundaries or through containers evades the taint tracking —
    the census pins the idioms that actually existed."""
    import ast

    loaders = {"load_json", "load_json_unbounded", "_load_json"}

    def _has_token(node: "ast.AST") -> bool:
        for n in ast.walk(node):
            if (isinstance(n, ast.Constant)
                    and isinstance(n.value, str)
                    and ".raptor-run.json" in n.value):
                return True
            if (isinstance(n, ast.Name)
                    and n.id in ("RUN_METADATA_FILE",
                                 "_RUN_METADATA_FILE")):
                return True
            if (isinstance(n, ast.Attribute)
                    and n.attr in ("RUN_METADATA_FILE",
                                   "_RUN_METADATA_FILE")):
                return True
        return False

    offenders: list[str] = []
    for rel, src in files:
        if (".raptor-run.json" not in src
                and "RUN_METADATA_FILE" not in src):
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue

        class _V(ast.NodeVisitor):
            def __init__(self) -> None:
                self.scopes: list[set[str]] = [set()]

            def visit_FunctionDef(self, node: "ast.AST") -> None:
                self.scopes.append(set())
                self.generic_visit(node)
                self.scopes.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Assign(self, node: "ast.Assign") -> None:
                if _has_token(node.value):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            self.scopes[-1].add(tgt.id)
                self.generic_visit(node)

            def visit_Call(self, node: "ast.Call") -> None:
                import ast as _ast
                name = ""
                if isinstance(node.func, _ast.Name):
                    name = node.func.id
                elif isinstance(node.func, _ast.Attribute):
                    name = node.func.attr
                if name in loaders and node.args:
                    arg = node.args[0]
                    names = {n.id for n in _ast.walk(arg)
                             if isinstance(n, _ast.Name)}
                    tainted: set[str] = set().union(*self.scopes)
                    if _has_token(arg) or names & tainted:
                        offenders.append(f"{rel}:{node.lineno}")
                self.generic_visit(node)

        _V().visit(tree)
    return offenders


class RunMetadataReaderCensusTest(unittest.TestCase):
    """Repo-wide widening of the per-package closure test above: the
    `.raptor-run.json` marker is read by audit bridges, project
    machinery, SCA/fuzzing packages, the agentic entry point, and
    libexec launchers — five of which had grown contradictory private
    reader contracts (budgets of 1 MiB vs 8 MiB vs unbounded-default,
    and a symlink-policy split). Every reader must route through
    ``core.run.metadata.load_run_metadata`` — the ONE hardened
    contract (1 MiB budget, O_NOFOLLOW, fd-regularity, grow-recheck)
    — so the census forbids any load_json-family call targeting the
    marker outside metadata.py itself."""

    _SCAN_PKGS = ("core", "packages", "plugins", "engine")
    # The self-test harness parses the marker IT just wrote inside its
    # own scratch run as a plain fixture assertion — not a production
    # reader; json.loads there is outside the load_json family anyway.
    _SKIP_NAMES = {"raptor-self-test"}

    def _repo_sources(self) -> "list[tuple[str, str]]":
        repo = Path(__file__).resolve().parents[3]
        out: list[tuple[str, str]] = []

        def _want(p: Path) -> bool:
            sp = str(p.relative_to(repo))
            if "/tests/" in f"/{sp}/" or p.name.startswith("test_"):
                return False
            if sp == "core/run/metadata.py":
                return False  # the single home itself
            return p.name not in self._SKIP_NAMES

        for pkg in self._SCAN_PKGS:
            d = repo / pkg
            if not d.is_dir():
                continue
            for py in sorted(d.rglob("*.py")):
                if _want(py):
                    out.append((str(py.relative_to(repo)),
                                py.read_text(encoding="utf-8")))
        for entry in ("raptor.py", "raptor_agentic.py"):
            p = repo / entry
            if p.is_file():
                out.append((entry, p.read_text(encoding="utf-8")))
        lx = repo / "libexec"
        if lx.is_dir():
            for p in sorted(lx.iterdir()):
                if not p.is_file() or not _want(p):
                    continue
                try:
                    head = p.open("rb").read(64)
                except OSError:
                    continue
                if b"python" in head:
                    out.append((str(p.relative_to(repo)),
                                p.read_text(encoding="utf-8")))
        return out

    def test_no_reader_bypasses_the_shared_contract(self):
        offenders = _run_meta_reader_offenders(self._repo_sources())
        self.assertEqual(
            offenders, [],
            "load_json-family call targeting .raptor-run.json outside "
            "core/run/metadata.py — route it through "
            f"load_run_metadata: {offenders}")

    def test_no_private_marker_constant_regrows(self):
        import re
        pat = re.compile(r"""=\s*["']\.raptor-run\.json["']""")
        offenders = [
            f"{rel}:{i}"
            for rel, src in self._repo_sources()
            for i, line in enumerate(src.splitlines(), 1)
            if pat.search(line)
        ]
        self.assertEqual(
            offenders, [],
            "private '.raptor-run.json' constant outside "
            "core/run/metadata.py — import RUN_METADATA_FILE instead: "
            f"{offenders}")

    def test_census_catches_aliased_offender(self):
        # Non-vacuity, both idioms the audit actually found: a direct
        # literal argument and a same-scope aliased path variable.
        direct = (
            "from core.json import load_json\n"
            "def f(d):\n"
            "    return load_json(d / '.raptor-run.json')\n"
        )
        aliased = (
            "from core.json import load_json\n"
            "def f(d):\n"
            "    meta_path = d / RUN_METADATA_FILE\n"
            "    return load_json(meta_path, max_bytes=1024)\n"
        )
        clean = (
            "from core.run.metadata import load_run_metadata\n"
            "def f(d):\n"
            "    return load_run_metadata(d)\n"
        )
        self.assertEqual(
            _run_meta_reader_offenders([("direct.py", direct)]),
            ["direct.py:3"])
        self.assertEqual(
            _run_meta_reader_offenders([("aliased.py", aliased)]),
            ["aliased.py:4"])
        self.assertEqual(
            _run_meta_reader_offenders([("clean.py", clean)]), [])

    def test_census_sees_the_known_reader_homes(self):
        # Second non-vacuity direction: the scan surface must actually
        # include the packages the migrated readers live in.
        rels = {rel for rel, _src in self._repo_sources()}
        for expected in (
            "core/run/pin.py",
            "core/audit/validate_bridge.py",
            "packages/sca/pipeline.py",
            "raptor_agentic.py",
            "libexec/raptor-lifecycle-hook",
        ):
            self.assertIn(expected, rels)
