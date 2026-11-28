"""rc=5 vacuity floors on the SCA split and emulated-darwin arms.

Both arms treat pytest exit 5 ("no tests collected") as a legitimate
green: an SCA split group may draw nothing when path filtering narrows
the selection below the group count, and the darwin-emulation pass may
deselect every case when the sandbox files are entirely
``*_native``-marked. Each green must be EARNED by a vacuity probe —
re-collecting with the ini marker filter cleared (and, on the darwin
arm, the emulation env lifted) and failing loudly when even that finds
zero cases, because an empty selection then means dead files or a
collection regression, not a legitimately narrowed tier.

These tests run the real workflow shell (template expressions
substituted) against a recording python stub.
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
if sys.argv[1:] and sys.argv[1].endswith('pytest_workers.py'):
    print(2)
    raise SystemExit(0)
record = pathlib.Path(os.environ['ARGV_RECORD'])
calls = json.loads(record.read_text()) if record.exists() else []
calls.append([sys.argv[1:],
              os.environ.get('RAPTOR_TEST_EMULATE_PLATFORM')])
record.write_text(json.dumps(calls))
if '--collect-only' in sys.argv:
    raise SystemExit(int(os.environ['COLLECT_STATUS']))
raise SystemExit(int(os.environ['PYTEST_STATUS']))
"""


def _step_script(step_name: str) -> str:
    workflow = (ROOT / ".github/workflows/tests.yml").read_text()
    step = re.search(
        r"^      - name: " + re.escape(step_name)
        + r"\n(.*?)(?=^      - name:|^  \S|\Z)",
        workflow, re.M | re.S,
    )
    assert step is not None, f"tests.yml lost step {step_name!r}"
    script = textwrap.dedent(step[1].split("        run: |\n", 1)[1])
    # Matrix template expressions are expanded by GitHub before the
    # shell sees them; substitute concrete values for the real-shell run.
    return (script
            .replace("${{ matrix.groups }}", "3")
            .replace("${{ matrix.group }}", "2"))


def _run_arm(tmp_path, script: str, files_env: dict,
             status: int, collect_status: int):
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
               ARGV_RECORD=str(record),
               PYTEST_STATUS=str(status), COLLECT_STATUS=str(collect_status),
               **files_env)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=env, capture_output=True, text=True, timeout=10)
    calls = json.loads(record.read_text()) if record.exists() else []
    return result, calls


class TestScaSplitArm:
    SCA_FILES = "packages/sca/tests/test_a.py packages/sca/tests/test_b.py"

    def _run(self, tmp_path, status, collect_status):
        script = _step_script(
            "Run SCA tests "
            "(group ${{ matrix.group }} of ${{ matrix.groups }})")
        return _run_arm(tmp_path, script, {"SCA_FILES": self.SCA_FILES},
                        status, collect_status)

    @pytest.mark.parametrize("status", [0, 1, 2])
    def test_non_empty_statuses_pass_through(self, tmp_path, status):
        result, calls = self._run(tmp_path, status, collect_status=0)
        assert result.returncode == status, result.stderr
        assert len(calls) == 1  # no probe when the group ran cases
        args = calls[0][0]
        assert args[:2] == ["-m", "pytest"]
        assert "--splits" in args and "--group" in args

    def test_empty_group_green_requires_collectable_selection(self, tmp_path):
        result, calls = self._run(tmp_path, status=5, collect_status=0)
        assert result.returncode == 0, result.stderr
        assert "No cases in this split group" in result.stdout
        assert len(calls) == 2
        probe = calls[1][0]
        assert probe[:6] == ["-m", "pytest", "--collect-only", "-q",
                             "-m", ""]
        # The probe must cover the WHOLE selection, not the split group.
        assert probe[6:] == self.SCA_FILES.split()

    def test_empty_group_with_empty_selection_fails(self, tmp_path):
        result, calls = self._run(tmp_path, status=5, collect_status=5)
        assert result.returncode == 1, result.stdout
        assert "collected zero cases" in result.stderr
        assert len(calls) == 2


class TestDarwinEmulationArm:
    SANDBOX_FILES = "core/sandbox/tests/test_native_only.py"

    def _run(self, tmp_path, status, collect_status):
        script = _step_script("Run sandbox tests (emulated darwin platform)")
        return _run_arm(
            tmp_path, script,
            {"SANDBOX_FILES": self.SANDBOX_FILES,
             "RAPTOR_TEST_EMULATE_PLATFORM": "darwin"},
            status, collect_status)

    def test_failures_pass_through_without_probe(self, tmp_path):
        result, calls = self._run(tmp_path, status=1, collect_status=0)
        assert result.returncode == 1, result.stderr
        assert len(calls) == 1
        assert calls[0][1] == "darwin"  # the run itself is emulated

    def test_all_deselected_green_requires_cases_outside_emulation(
            self, tmp_path):
        result, calls = self._run(tmp_path, status=5, collect_status=0)
        assert result.returncode == 0, result.stderr
        assert "native-marked" in result.stdout
        assert len(calls) == 2
        probe_args, probe_emulate = calls[1]
        assert probe_args == ["-m", "pytest", "--collect-only", "-q",
                              "-m", "", self.SANDBOX_FILES]
        # The probe must escape the emulation filter, or native-marked
        # files would count as empty and every selection would fail.
        assert probe_emulate is None

    def test_dead_selection_fails_even_when_emulation_explains_rc5(
            self, tmp_path):
        result, calls = self._run(tmp_path, status=5, collect_status=5)
        assert result.returncode == 1, result.stdout
        assert "zero cases even outside emulation" in result.stderr
        assert len(calls) == 2
