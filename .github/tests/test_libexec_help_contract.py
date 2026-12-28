"""Operator-facing libexec scripts answer ``--help`` with help, exit 0.

The dispatch doctrine tells both operators and the agent to run a
dispatch target with ``--help`` when unsure of its surface. A census
found scripts that answered with an error exit — three even consumed
``--help`` as a path/directory argument — so an explicit help request
produced a nonsense failure. This contract pins the repaired set: help
request → usage text on stdout → exit 0.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LIBEXEC = REPO_ROOT / "libexec"

# Scripts repaired to answer -h/--help. Extend as further scripts gain
# the contract; removal requires removing the script itself.
PYTHON_SCRIPTS = (
    "raptor-render-diagrams",
    "raptor-normalize-context-map",
    "raptor-enrich-context-map-taint",
    "raptor-run-lifecycle",
    "raptor-fetch-anchor",
    "raptor-run-feasibility",
    "raptor-clone-repo",
    "raptor-fetch-attachment",
    "raptor-teach-recall",
    "raptor-teach-store",
    "raptor-lifecycle-hook",
    "raptor-validate-schema",
    "raptor-validation-helper",
    "raptor-may-ask",
    "raptor-session-init",
    "raptor-sage-mcp-guard",
)
SHELL_SCRIPTS = ("raptor-cc-trust-check",)


def _run_help(script: str, flag: str, tmp_path: Path) -> "subprocess.CompletedProcess[str]":
    path = LIBEXEC / script
    if script in SHELL_SCRIPTS:
        cmd = ["bash", str(path), flag]
    else:
        cmd = [sys.executable, str(path), flag]
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "_RAPTOR_TRUSTED": "1",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        # The contract under test is help answering, not dependency
        # provisioning: the ci-lint lane runs in a pytest-only venv
        # where the startup dependency preflight would exit 1 before
        # argparse ever sees --help.
        "_RAPTOR_DEP_CHECK": "0",
    }
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=60, env=env, check=False,
    )


@pytest.mark.parametrize("flag", ["-h", "--help"])
@pytest.mark.parametrize("script", PYTHON_SCRIPTS + SHELL_SCRIPTS)
def test_help_request_prints_help_and_exits_zero(
    script: str, flag: str, tmp_path: Path,
) -> None:
    proc = _run_help(script, flag, tmp_path)
    assert proc.returncode == 0, (
        f"{script} {flag}: exit {proc.returncode}\n"
        f"stdout: {proc.stdout[:500]}\nstderr: {proc.stderr[:500]}"
    )
    out = proc.stdout.strip()
    assert out, f"{script} {flag}: no help text on stdout"
    # Help goes to stdout; the scripts' error paths print to stderr —
    # a clean stderr distinguishes an answered help request from an
    # error that happened to exit 0.
    assert proc.stderr.strip() == "", (
        f"{script} {flag}: stderr not empty:\n{proc.stderr[:500]}"
    )
    # Multi-word prose, not a bare data token (raptor-may-ask used to
    # ignore argv and print its one-word gate verdict here).
    assert len(out.split()) > 3, (
        f"{script} {flag}: output does not look like help:\n{out[:500]}"
    )


# Mode entry-point help contracts
# Mode ``--help`` usage lines name the command the operator typed.
#
# Pre-fix, mode parsers omitted ``prog=`` so argparse fell back to
# ``sys.argv[0]``: ``raptor.py scan --help`` and ``raptor.py web --help``
# both printed ``usage: scanner.py ...`` (two different files, same wrong
# name) and the other modes printed internal module filenames. An
# operator copying the usage line got ``can't open file 'scanner.py'``.
# The house style (``raptor describe``) names the mode.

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
