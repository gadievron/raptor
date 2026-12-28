"""bin/raptor's direct review route (the fp-ceremony production path).

The review CLI is the operator's query/verdict surface, and its
``verdict <id> fp --ceremony`` typed consent must run at the
operator's own terminal — so, like ``wsl-consent`` and ``sage-setup``,
``bin/raptor review …`` resolves WITHOUT launching a Claude session
(before this route existed, a bare-shell ``raptor review …`` treated
``review`` as a scan target). These tests pin the route mechanically
and exercise the refusal end to end: a piped invocation through the
real launcher (the shape every agent tool-call runs as) must stop at
the ceremony's all-fds TTY gate with zero mutation.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_LAUNCHER = _REPO / "bin" / "raptor"


def _run_launcher(args: list, stdin: str = ""):
    env = {
        "PATH": "/usr/bin:/bin",
        "_RAPTOR_DEP_CHECK": "0",
    }
    with tempfile.TemporaryDirectory() as scratch:
        # Pin the supported test interpreter: /usr/bin/python3 on macOS
        # can be the older Xcode Python, unrelated to this test environment.
        interpreter_bin = Path(scratch) / "bin"
        interpreter_bin.mkdir(mode=0o700)
        (interpreter_bin / "python3").symlink_to(sys.executable)
        env["PATH"] = f"{interpreter_bin}:/usr/bin:/bin"
        # RAPTOR makes the default folders of its HOME private: not the real one.
        env["HOME"] = str(Path(scratch) / "home")
        Path(env["HOME"]).mkdir(mode=0o700)
        # Isolated session-scratch base (see test_launcher_path_scrub:
        # the shared per-uid /tmp base races concurrent launchers).
        env.setdefault("RAPTOR_WORK_DIR", scratch)
        return subprocess.run(
            ["bash", str(_LAUNCHER), "--allow-degraded-cleanup", *args],
            capture_output=True, text=True, timeout=60, env=env,
            input=stdin,
        )


def _make_run(base: Path) -> Path:
    """Minimal run fixture the verdict verb can resolve against."""
    target = base / "repo"
    (target / "src").mkdir(parents=True)
    (target / "src" / "a.c").write_text(
        "\n".join(f"int l{i};" for i in range(20)), encoding="utf-8")
    run = base / "run_001"
    run.mkdir()
    (run / ".raptor-run.json").write_text(json.dumps({
        "command": "agentic",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "status": "completed",
        "target_path": str(target),
    }), encoding="utf-8")
    (run / "findings.json").write_text(json.dumps([
        {"id": "find-001", "file": "src/a.c", "function": "parse",
         "line": 3, "rule_id": "cpp/overflow"},
    ]), encoding="utf-8")
    return run


class TestReviewRoutePin(unittest.TestCase):
    """Mechanical pins of the launcher's own route block."""

    def _route_block(self) -> str:
        text = _LAUNCHER.read_text(encoding="utf-8")
        start = text.index('if [[ "${1:-}" == "review" ]]; then')
        return text[start:text.index("fi", start)]

    def test_route_execs_review_cli_with_trust_marker(self):
        block = self._route_block()
        self.assertIn("export _RAPTOR_TRUSTED=1", block)
        self.assertIn("export RAPTOR_DIR", block)
        self.assertIn(
            'exec "$RAPTOR_DIR/libexec/raptor-review" "$@"', block)

    def test_route_resolves_before_the_claude_requirement(self):
        # The ceremony must not depend on a Claude install: the route
        # sits before the claude-presence gate, like the other
        # operator-terminal ceremonies. Anchored on the gate itself
        # (`if ! command -v claude`) rather than a comment, so it is
        # robust to comment rewording.
        text = _LAUNCHER.read_text(encoding="utf-8")
        self.assertLess(
            text.index('if [[ "${1:-}" == "review" ]]; then'),
            text.index("if ! command -v claude >/dev/null 2>&1; then"))


class TestReviewRouteBehaviour(unittest.TestCase):
    def test_review_route_reaches_the_review_cli(self):
        proc = _run_launcher(["review", "--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("raptor-review", proc.stdout)
        self.assertIn("verdict", proc.stdout)

    def test_piped_ceremony_refuses_at_the_fd_gate(self):
        # The end-to-end agent shape: real launcher, real provenance
        # detection, all std fds piped (this test process pipes them),
        # the confirmation phrase already waiting on stdin. The
        # ceremony must refuse before ever reading it, with zero
        # mutation — this is the claim the ceremony's authority model
        # rests on for the stock tool-call route.
        with tempfile.TemporaryDirectory() as base:
            run = _make_run(Path(base))
            proc = _run_launcher(
                ["review", "verdict", "find-001", "fp", "--ceremony",
                 "--out", str(run)],
                stdin="suppress find-001\n",
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("Ceremony refused", proc.stderr)
            self.assertIn("must all be terminals", proc.stderr)
            self.assertIn("Nothing was stored or changed", proc.stderr)
            self.assertFalse((run / "suppressions.jsonl").exists())

    def test_piped_plain_fp_refusal_names_the_ceremony(self):
        with tempfile.TemporaryDirectory() as base:
            run = _make_run(Path(base))
            proc = _run_launcher(
                ["review", "verdict", "find-001", "fp",
                 "--out", str(run)],
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("Refused", proc.stderr)
            self.assertIn("--ceremony", proc.stderr)
            self.assertFalse((run / "suppressions.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
