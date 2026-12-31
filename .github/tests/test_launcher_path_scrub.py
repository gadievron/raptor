"""The launcher's PATH-scrub warnings must not echo the hostile bytes
they classified. Scratch maintenance also has to survive unreadable
entries and preserve managed sessions.

Why this test exists
--------------------
``bin/raptor``'s own threat model names PATH entries
attacker-influenceable (a hostile direnv/.envrc poisons PATH before
the launcher runs), and the scrub correctly DROPS empty/relative/
world-writable entries — but the warning lanes then wrote the flagged
entry verbatim to the operator's TTY at the exact launch moment. A
planted entry carrying ESC/CSI overwrote or forged the very hygiene
warning that reported it. The bash lanes are outside the AST
writer-gate's reach (manual-audit tier), so this behavioural pin is
the lane's oracle: both scrub passes must strip non-printables from
what they echo while still refusing the entry.

``--help`` is the earliest post-scrub exit, so each case runs the real
launcher without launching Claude Code.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_LAUNCHER = _REPO / "bin" / "raptor"

_HOSTILE = "\x1b]0;pwned\x07"


def _help_environment(path_value: str) -> dict[str, str]:
    return {
        "HOME": os.environ.get("HOME", "/tmp"),
        "PATH": path_value,
        "_RAPTOR_DEP_CHECK": "0",
    }


def _run_help(path_value: str, extra_env: dict | None = None):
    env = _help_environment(path_value)
    if extra_env:
        env.update(extra_env)
    with tempfile.TemporaryDirectory() as scratch:
        # Isolated session-scratch base: without it the launcher
        # falls back to the shared per-uid /tmp base, where
        # concurrent launcher instances (parallel test workers,
        # live sessions on the same host) race the ownership/squat
        # checks and a losing racer exits non-zero — an
        # environment flake, not a scrub verdict. Tests probing
        # the scratch lane itself pass their own RAPTOR_WORK_DIR.
        env.setdefault("RAPTOR_WORK_DIR", scratch)
        return subprocess.run(
            ["bash", str(_LAUNCHER), "--help"],
            capture_output=True, text=True, timeout=60, env=env,
        )


class TestPathScrubWarningsEscaped(unittest.TestCase):
    def test_prepass_relative_entry_warning_stripped(self):
        proc = _run_help(f"rel{_HOSTILE}dir:/usr/bin:/bin")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("dropped unsafe PATH entry (relative entry)",
                      proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn("\x07", proc.stderr)

    def test_prepass_keep_with_warning_stripped(self):
        proc = _run_help(
            f"rel{_HOSTILE}dir:/usr/bin:/bin",
            extra_env={"RAPTOR_ALLOW_UNSAFE_PATH": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("keeping unsafe PATH entry", proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn("\x07", proc.stderr)

    def test_tmpdir_control_bytes_are_refused_without_echo(self):
        """Unsafe scratch paths fail before the legacy squat warning."""
        with tempfile.TemporaryDirectory() as d:
            work = Path(d) / f"w{_HOSTILE}k"
            work.mkdir()
            proc = _run_help(
                "/usr/bin:/bin",
                extra_env={"RAPTOR_WORK_DIR": str(work)},
            )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("temporary directory contains control bytes", proc.stderr)
        self.assertNotIn(str(work), proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn("\x07", proc.stderr)

    def test_tmpdir_squat_warning_remains_visible(self):
        """A printable base still exercises the legacy ownership warning."""
        with tempfile.TemporaryDirectory() as d:
            work = Path(d) / "work"
            work.mkdir()
            legacy_base = work / f"raptor-{os.getuid()}"
            legacy_base.symlink_to("/nonexistent")
            proc = _run_help(
                "/usr/bin:/bin",
                extra_env={"RAPTOR_WORK_DIR": str(work)},
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("session TMPDIR disabled", proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn("\x07", proc.stderr)

    def test_full_scrub_world_writable_warning_stripped(self):
        with tempfile.TemporaryDirectory() as d:
            hostile_dir = Path(d) / f"ev{_HOSTILE}il"
            hostile_dir.mkdir()
            hostile_dir.chmod(hostile_dir.stat().st_mode
                              | stat.S_IWOTH | stat.S_IXOTH
                              | stat.S_IROTH)
            proc = _run_help(f"{hostile_dir}:/usr/bin:/bin")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("world-writable dir", proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn("\x07", proc.stderr)


# Scratch maintenance runs before the usage exit. Its callers supply
# RAPTOR_WORK_DIR or TMPDIR so the launcher sees the exact tree under test.
def _run_scratch_help(extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    scratch_env = _help_environment("/usr/bin:/bin")
    scratch_env.update(extra_env)
    return subprocess.run(
        ["bash", str(_LAUNCHER), "--help"],
        capture_output=True, text=True, timeout=60, env=scratch_env,
    )


def _dead_pid() -> int:
    """A pid that ``kill -0`` rejects (ESRCH), so the sweep treats a
    session dir named for it as stale. Values above the kernel's
    pid_max also raise ESRCH, which serves equally."""
    pid = 4194000
    while pid > 2:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return pid
        except PermissionError:
            pass  # alive under another uid — keep looking
        pid -= 1
    raise RuntimeError("no dead pid found")


class TestScratchMaintenanceSurvivesFailure(unittest.TestCase):
    def test_unreadable_scratch_entry_does_not_abort_launch(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores directory mode bits; du cannot fail")
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / f"raptor-{os.getuid()}"
            base.mkdir(mode=0o700)
            unreadable = base / "scratch-junk"
            unreadable.mkdir()
            unreadable.chmod(0)
            try:
                proc = _run_scratch_help({"RAPTOR_WORK_DIR": d})
            finally:
                unreadable.chmod(0o700)
        self.assertEqual(
            proc.returncode, 0,
            f"launcher died on a failing du (advisory lane):\n{proc.stderr}",
        )
        self.assertIn("Usage:", proc.stdout)

    def test_undeletable_stale_session_dir_does_not_abort_launch(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores directory mode bits; rm cannot fail")
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / f"raptor-{os.getuid()}"
            base.mkdir(mode=0o700)
            junk = base / f"session-{_dead_pid()}-1" / "junk"
            junk.mkdir(parents=True)
            (junk / "f").write_text("x")
            junk.chmod(0)
            try:
                proc = _run_scratch_help({"RAPTOR_WORK_DIR": d})
            finally:
                junk.chmod(0o700)
        self.assertEqual(
            proc.returncode, 0,
            f"launcher died on a failing stale-dir rm (sweep lane):\n{proc.stderr}",
        )
        self.assertIn("Usage:", proc.stdout)
        self.assertIn("could not fully remove stale session dir", proc.stderr)


class TestManagedSessionRetention(unittest.TestCase):
    def test_managed_roots_survive_dead_pid_sweeps_with_partial_or_broken_metadata(self):
        for kind in ("directory", "file", "dangling-symlink"):
            with self.subTest(marker=kind), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                family = base / f"raptor-{os.geteuid()}"
                managed = family / f"session-{_dead_pid()}-123"
                managed.mkdir(parents=True)
                (managed / "keep").write_text("a descendant still needs this")
                marker = managed / "metadata"
                if kind == "directory":
                    marker.mkdir()
                elif kind == "file":
                    marker.write_text("invalid metadata must be retained")
                else:
                    marker.symlink_to("missing-metadata")
                result = _run_scratch_help({"TMPDIR": str(base)})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((managed / "keep").read_text(), "a descendant still needs this")


if __name__ == "__main__":
    unittest.main()
