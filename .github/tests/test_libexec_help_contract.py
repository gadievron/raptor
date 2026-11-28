"""Operator-facing libexec scripts answer ``--help`` with help, exit 0.

The dispatch doctrine tells both operators and the agent to run a
dispatch target with ``--help`` when unsure of its surface. A census
found scripts that answered with an error exit — three even consumed
``--help`` as a path/directory argument — so an explicit help request
produced a nonsense failure. This contract pins the repaired set: help
request → usage text on stdout → exit 0.
"""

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
