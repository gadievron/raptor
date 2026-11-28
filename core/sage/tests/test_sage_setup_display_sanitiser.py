#!/usr/bin/env python3
"""Container-derived display text in libexec/raptor-sage-setup.

A compromised SAGE/Ollama container controls printenv values, docker
run output, and volume file listings that the setup script prints in
its install summary. Two pinned defences:

* ``sanitise_container_text`` strips non-printable bytes (ESC/CSI/OSC
  sequences lose their lead byte and render inert) and bounds length
  with an explicit truncation marker.
* The embedding-model presence checks use fixed-string grep
  (``-F --``), so a container value is never evaluated as a BRE
  pattern or an option.

Hermetic: the bash functions are extracted from the script and run
with stub ``docker`` on PATH — no real docker, no network.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP = REPO_ROOT / "libexec" / "raptor-sage-setup"


class TestSanitiseContainerText(unittest.TestCase):
    def _sanitise(self, payload: str) -> str:
        proc = subprocess.run(
            ["bash", "-c",
             'source <(sed -n "/^sanitise_container_text() {/,/^}/p" "$1");'
             ' sanitise_container_text "$2"',
             "_", str(SETUP), payload],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_escape_sequences_render_inert(self):
        out = self._sanitise("\x1b]0;forged title\x07nomic\x1b[2J")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        # Printable remainder survives for operator context.
        self.assertIn("nomic", out)

    def test_plain_model_tag_passes_unchanged(self):
        self.assertEqual(self._sanitise("nomic-embed-text:latest"),
                         "nomic-embed-text:latest")

    def test_newlines_and_tabs_survive(self):
        self.assertEqual(self._sanitise("line1\n\tline2"), "line1\n\tline2")

    def test_at_bound_passes_unchanged(self):
        self.assertEqual(self._sanitise("a" * 400), "a" * 400)

    def test_over_bound_truncates_with_marker(self):
        out = self._sanitise("a" * 401)
        self.assertEqual(out, "a" * 400 + "[...truncated]")


# Dispatch on the trailing argv word of each docker invocation the
# verify_embeddings function makes. The model tag "x.y" deliberately
# contains a BRE metacharacter: `ollama list` output "xAy" would match
# the pattern "x.y" under plain grep but not under grep -F.
DOCKER_STUB = """#!/bin/sh
for last; do :; done
case "$last" in
  SAGE_EMBEDDING_PROVIDER) echo ollama ;;
  SAGE_EMBEDDING_MODEL) echo "x.y" ;;
  list) echo "xAy:latest    0123    100 MB" ;;
  *) exit 1 ;;
esac
exit 0
"""


class TestModelPresenceGrepIsFixedString(unittest.TestCase):
    def test_bre_metacharacter_model_does_not_false_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            stub = bindir / "docker"
            stub.write_text(DOCKER_STUB, encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
            env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}")
            proc = subprocess.run(
                ["bash", "-c",
                 'source <(sed -n "/^sanitise_container_text() {/,/^}/p" "$1");'
                 ' source <(sed -n "/^verify_embeddings() {/,/^}/p" "$1");'
                 ' COMPOSE_FILE=/dev/null; verify_embeddings',
                 "_", str(SETUP)],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            # Fixed-string match: "xAy" must NOT satisfy pattern "x.y".
            self.assertIn("not found in Ollama", proc.stderr)
            self.assertNotIn("SAGE using", proc.stdout)


if __name__ == "__main__":
    unittest.main()
