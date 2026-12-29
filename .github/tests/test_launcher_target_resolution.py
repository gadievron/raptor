"""Launcher target resolution and registry selection.

An unresolvable target must refuse loudly, never die silently.

Why this test exists
--------------------
``bin/raptor`` vets an explicit target by resolving it with
``CHECK_TARGET="$(cd "$_target_clean" && pwd)"`` after an ``[ -d ]``
test. ``-d`` passes on a readable directory the user cannot traverse
(no execute bit), and the directory can vanish between test and cd —
either way the substitution fails, and under ``set -euo pipefail``
the statement-level assignment killed the launcher with only cd's
terse stderr. The lane must instead refuse with a launcher-owned,
length-bounded message, and must still refuse (an unresolvable
target cannot be vetted or scanned) — fail-closed, but loud.

Resolution must also ignore the operator's ``CDPATH``: a CDPATH
entry (hostile-direnv env class, not covered by the env strip) makes
a bare ``cd`` prefer the CDPATH base over the shell cwd for a
relative target — the gate would vet a different directory than the
session scans — and print the resolved dir into the substitution.

The target refusal cases plant a fake ``claude`` on PATH so the launcher passes its
presence check without any risk of launching a real session: the
refusal exits before the exec, and the sentinel output proves the
fake was never run. HOME is pointed into the sandbox so no real
session state is touched on any path.

Registry tests supply a traversable target in the same private environment.
An absolute RAPTOR_REGISTRY_HOME relocates the session seed and reaches
the fake executable. A relative override must fail before execution.
Neither path may seed the default registry.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_LAUNCHER = _REPO / "bin" / "raptor"


def _sandbox(d: str, *, create_target: bool = False) -> dict[str, str]:
    """Env + fake-claude scaffolding shared by the cases."""
    fakebin = Path(d) / "bin"
    fakebin.mkdir()
    fakebin.chmod(0o755)  # umask-proof: a 0777 dir would be scrubbed off PATH
    fake_claude = fakebin / "claude"
    fake_claude.write_text("#!/bin/sh\necho FAKE-CLAUDE-RAN\nexit 97\n")
    fake_claude.chmod(0o755)
    work = Path(d) / "work"
    work.mkdir()
    if create_target:
        (Path(d) / "target").mkdir()
    return {
        "HOME": d,
        "PATH": f"{fakebin}:/usr/bin:/bin",
        "RAPTOR_WORK_DIR": str(work),
    }


class TestTargetResolutionRefusesLoudly(unittest.TestCase):
    def test_non_traversable_target_refuses_with_message(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores directory mode bits; cd cannot fail")
        with tempfile.TemporaryDirectory() as d:
            env = _sandbox(d)
            target = Path(d) / "noexec"
            target.mkdir()
            target.chmod(0o644)
            try:
                proc = subprocess.run(
                    ["bash", str(_LAUNCHER), "--allow-degraded-cleanup", str(target)],
                    capture_output=True, text=True, timeout=60, env=env,
                )
            finally:
                target.chmod(0o755)
        combined = proc.stdout + proc.stderr
        self.assertNotIn("FAKE-CLAUDE-RAN", combined,
                         "launcher reached exec despite unresolvable target")
        self.assertEqual(proc.returncode, 1, combined)
        self.assertIn("cannot resolve target directory", proc.stderr)

    def test_cdpath_cannot_redirect_target_resolution(self) -> None:
        """A CDPATH decoy holding a traversable dir of the same name
        must not rescue (and silently redirect) the resolution of a
        relative target the shell cwd cannot traverse: the launch
        must still refuse on the cwd-relative path."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory mode bits; cd cannot fail")
        with tempfile.TemporaryDirectory() as d:
            env = _sandbox(d)
            env["CDPATH"] = str(Path(d) / "decoy")
            (Path(d) / "decoy" / "proj").mkdir(parents=True)
            cwd = Path(d) / "cwd"
            real = cwd / "proj"
            real.mkdir(parents=True)
            real.chmod(0o644)
            try:
                proc = subprocess.run(
                    ["bash", str(_LAUNCHER), "--allow-degraded-cleanup", "proj"],
                    capture_output=True, text=True, timeout=60,
                    env=env, cwd=str(cwd),
                )
            finally:
                real.chmod(0o755)
        combined = proc.stdout + proc.stderr
        self.assertNotIn("FAKE-CLAUDE-RAN", combined,
                         "CDPATH redirected target resolution to the decoy")
        self.assertEqual(proc.returncode, 1, combined)
        self.assertIn("cannot resolve target directory", proc.stderr)


class TestTargetControlStrip(unittest.TestCase):
    def _strip_line(self) -> str:
        for line in _LAUNCHER.read_text(encoding="utf-8").splitlines():
            if line.startswith("_target_clean=$(printf"):
                return line
        raise AssertionError("TARGET strip line not found in bin/raptor")

    def test_strip_covers_full_c0_range_and_del(self):
        line = self._strip_line()
        # Byte-level behavioural pin of the launcher's own line: TAB,
        # DEL, ESC, and newline all stripped; printable text kept.
        script = (
            "TARGET=$'a\\tb\\x7fc\\x1bd\\ne'\n"
            f"{line}\n"
            "printf '%s' \"$_target_clean\"\n"
        )
        out = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True,
            timeout=30, check=True,
        )
        self.assertEqual(out.stdout, "abcde")

    def test_range_spelling_matches_cntrl_class(self):
        line = self._strip_line()
        m = re.search(r"tr -d '([^']+)'", line)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "\\000-\\037\\177")


class TestLauncherRegistryHomeSeam(unittest.TestCase):
    def test_absolute_override_relocates_the_session_seed(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            env = _sandbox(d, create_target=True)
            reg = Path(d) / "reg"
            env["RAPTOR_REGISTRY_HOME"] = str(reg)
            proc = subprocess.run(
                ["bash", str(_LAUNCHER), "--allow-degraded-cleanup", str(Path(d) / "target")],
                capture_output=True, text=True, timeout=120, env=env,
            )
            combined = proc.stdout + proc.stderr
            self.assertIn("FAKE-CLAUDE-RAN", combined,
                          "launch did not reach exec: " + combined)
            seeded = list((reg / "sessions.d").glob("*")) \
                if (reg / "sessions.d").is_dir() else []
            self.assertTrue(
                seeded,
                "no session entry under the override registry: "
                + combined)
            default = Path(d) / ".local" / "share" / "raptor" / "sessions.d"
            self.assertFalse(
                default.exists(),
                "seeder wrote the DEFAULT registry despite the override"
                " — readers and seeder split")

    def test_relative_override_refuses_loudly_before_exec(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            env = _sandbox(d, create_target=True)
            env["RAPTOR_REGISTRY_HOME"] = "relative/reg"
            proc = subprocess.run(
                ["bash", str(_LAUNCHER), "--allow-degraded-cleanup", str(Path(d) / "target")],
                capture_output=True, text=True, timeout=120, env=env,
            )
            combined = proc.stdout + proc.stderr
            self.assertNotIn(
                "FAKE-CLAUDE-RAN", combined,
                "launcher execed a session with an unusable registry"
                " override")
            self.assertEqual(proc.returncode, 1, combined)
            self.assertIn("RAPTOR_REGISTRY_HOME must be an absolute path",
                          proc.stderr)
            default = Path(d) / ".local" / "share" / "raptor" / "sessions.d"
            self.assertFalse(
                default.exists(),
                "refusal path still seeded the default registry")


if __name__ == "__main__":
    unittest.main()
