"""The weekly refit step must fail on any out-of-contract exit code.

The refit tool's contract is 0 (applied) / 1 (rejected) / 2
(insufficient samples) / 3 (error). The workflow step once failed only
on exactly 3, so a renamed or crashing script (127, 126, 137, 139)
stayed green forever and the calibration never refitted. This executes
the real step shell against a stub tool across the code space.
"""
from pathlib import Path
import os
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/refit-sca-calibration.yml"


def refit_step_script() -> str:
    text = WORKFLOW.read_text()
    step = text.split("      - name: Refit + apply\n", 1)[1].split(
        "      - name: ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


def run_step(tmp_path: Path, tool_exit: int) -> subprocess.CompletedProcess:
    tool = tmp_path / "packages/sca/scripts/refit-calibration"
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_text(f"#!{sys.executable}\nraise SystemExit({tool_exit})\n")
    tool.chmod(0o700)
    return subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         refit_step_script()],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ), timeout=10,
    )


@pytest.mark.parametrize("code", [0, 1, 2])
def test_documented_outcomes_keep_the_run_green(tmp_path, code):
    result = run_step(tmp_path, code)
    assert result.returncode == 0, result.stderr
    assert f"refit exit: {code}" in result.stdout


@pytest.mark.parametrize("code", [3, 126, 127, 137, 139])
def test_out_of_contract_exit_codes_fail_the_run(tmp_path, code):
    result = run_step(tmp_path, code)
    assert result.returncode != 0


def test_missing_tool_fails_the_run(tmp_path):
    # 127 for real: no stub at all.
    (tmp_path / "packages/sca/scripts").mkdir(parents=True)
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         refit_step_script()],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ), timeout=10,
    )
    assert result.returncode != 0
