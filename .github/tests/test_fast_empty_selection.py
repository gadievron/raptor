"""An affected-file batch may legitimately contain no default-tier cases.

Legitimately — meaning the batch still COLLECTS cases once the default
marker filter is cleared (they all belong to the slow/integration
tiers). rc=5 with zero cases even under no marker filter is a
collection regression or dead test files and must fail the step, not
green the tier.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]

_STUB = """#!{python}
import json, os, pathlib, sys
record = pathlib.Path(os.environ['ARGV_RECORD'])
calls = json.loads(record.read_text()) if record.exists() else []
calls.append(sys.argv[1:])
record.write_text(json.dumps(calls))
if '--collect-only' in sys.argv:
    raise SystemExit(int(os.environ['COLLECT_STATUS']))
raise SystemExit(int(os.environ['PYTEST_STATUS']))
"""


def _run_fast_batch(tmp_path, status: int, collect_status: int):
    workflow = (ROOT / ".github/workflows/tests.yml").read_text()
    step = re.search(
        r"^      - name: Run unit tests \(batch .*?\n(.*?)(?=^      - name:|\Z)",
        workflow, re.M | re.S,
    )
    assert step is not None
    script = textwrap.dedent(step[1].split("        run: |\n", 1)[1])
    tools = tmp_path / "tools"
    tools.mkdir()
    record = tmp_path / "argv.json"
    python = tools / "python"
    python.write_text(_STUB.format(python=sys.executable))
    python.chmod(0o755)
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/activate").write_text("# owned activation fixture\n")
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
               VENV_PATH=str(venv), RUNNER_TEMP=str(tmp_path),
               TEST_FILES="core/x/tests/test_only_slow.py",
               ARGV_RECORD=str(record),
               PYTEST_STATUS=str(status), COLLECT_STATUS=str(collect_status))
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=env, capture_output=True, text=True, timeout=10)
    calls = json.loads(record.read_text())
    return result, calls, env


@pytest.mark.parametrize("status", [0, 1, 2, 3, 4])
def test_fast_batch_passes_pytest_status_through(tmp_path, status):
    result, calls, env = _run_fast_batch(tmp_path, status, collect_status=0)
    assert result.returncode == status, result.stderr
    # Non-empty selection: exactly one pytest invocation, no probe.
    assert len(calls) == 1
    args = calls[0]
    assert args[:4] == ["-m", "pytest", "-p", "core.testing.llm_tripwire"]
    assert args[-1] == env["TEST_FILES"]
    assert "No default-tier cases" not in result.stdout


def test_empty_selection_is_green_when_batch_still_collects(tmp_path):
    result, calls, env = _run_fast_batch(tmp_path, status=5, collect_status=0)
    assert result.returncode == 0, result.stderr
    assert "No default-tier cases" in result.stdout
    # The green path is earned by a vacuity probe: collection re-run
    # with the ini marker filter cleared must find cases.
    assert len(calls) == 2
    assert calls[1] == ["-m", "pytest", "--collect-only", "-q", "-m", "",
                        env["TEST_FILES"]]


def test_empty_selection_with_zero_collectable_cases_fails(tmp_path):
    result, calls, _ = _run_fast_batch(tmp_path, status=5, collect_status=5)
    assert result.returncode == 1, result.stdout
    assert "collected zero cases" in result.stderr
    assert "No default-tier cases" not in result.stdout
    assert len(calls) == 2
