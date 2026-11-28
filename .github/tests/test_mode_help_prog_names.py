"""Mode ``--help`` usage lines name the command the operator typed.

Pre-fix, mode parsers omitted ``prog=`` so argparse fell back to
``sys.argv[0]``: ``raptor.py scan --help`` and ``raptor.py web --help``
both printed ``usage: scanner.py ...`` (two different files, same wrong
name) and the other modes printed internal module filenames. An
operator copying the usage line got ``can't open file 'scanner.py'``.
The house style (``raptor describe``) names the mode.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

# The web scanner imports its HTTP stack at module level, so its help
# cannot render in a pytest-only venv (the ci-lint lane); every other
# mode parser reaches argparse on stdlib + repo modules alone.
_WEB_HELP_RENDERABLE = importlib.util.find_spec("requests") is not None

MODES = (
    "scan",
    pytest.param("web", marks=pytest.mark.skipif(
        not _WEB_HELP_RENDERABLE,
        reason="web mode help needs the runtime HTTP dependency set")),
    "agentic", "codeql", "fuzz", "analyze", "openant",
)


def _help_output(args: "list[str]", tmp_path: Path) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        # Usage lines are the contract under test; opt out of the
        # startup dependency preflight so the pytest-only ci-lint venv
        # reaches argparse instead of exiting at the dep check.
        "_RAPTOR_DEP_CHECK": "0",
    }
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "raptor.py"), *args, "--help"],
        capture_output=True, text=True, timeout=120, env=env, check=False,
    )
    assert proc.returncode == 0, (
        f"raptor.py {' '.join(args)} --help: exit {proc.returncode}\n"
        f"stderr: {proc.stderr[:500]}"
    )
    return proc.stdout


@pytest.mark.parametrize("mode", MODES)
def test_mode_help_names_the_mode(mode: str, tmp_path: Path) -> None:
    out = _help_output([mode], tmp_path)
    first = next(line for line in out.splitlines() if line.strip())
    assert first.startswith(f"usage: raptor {mode}"), (
        f"usage line does not name the mode: {first!r}"
    )
    # No internal module filename standing in for the command name.
    assert ".py [" not in first, f"module filename leaked as prog: {first!r}"


def test_top_level_help_names_the_mode_argument(tmp_path: Path) -> None:
    out = _help_output([], tmp_path)
    first = next(line for line in out.splitlines() if line.strip())
    assert "<mode>" in first, (
        f"top-level usage line hides the mode argument: {first!r}"
    )
