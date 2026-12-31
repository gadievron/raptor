"""Check pytest progress reports, process exit status and empty workflow selections."""

import importlib
import json
import re
import textwrap
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.module_registry import fresh_module_tree

from core.testing import pytest_progress as progress

ROOT = Path(__file__).resolve().parents[2]
assert Path(progress.__file__).resolve() == ROOT / "core/testing/pytest_progress.py"




















@pytest.mark.parametrize("workers", [0, 1], ids=["serial", "xdist-controller"])
def test_genuine_pytest_failures_keep_metadata_and_original_exit(tmp_path, workers):
    project = tmp_path / "project"
    tests = project / "core/tests"
    tests.mkdir(parents=True)
    (project / "pytest.ini").write_text("[pytest]\n")
    (tests / "test_owned.py").write_text('''import pytest
def test_assertion():
    assert 1 == 2, "CANARY_NOT_FOR_PROGRESS"
@pytest.fixture
def broken():
    raise ValueError("CANARY_NOT_FOR_PROGRESS")
def test_setup_error(broken):
    pass
def test_healthy():
    pass
''')
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    command = [sys.executable, "-B", "-m", "pytest", "-p", "core.testing.pytest_progress",
               "-p", "no:cacheprovider", "--confcutdir=" + str(project),
               "--rootdir=" + str(project), "-c", str(project / "pytest.ini"), "-q"]
    if workers:
        command.extend(["-p", "xdist.plugin", "-n", str(workers), "--max-worker-restart=0"])
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1",
               PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", RAPTOR_PYTEST_PROGRESS=str(path))
    # This child project contains only the three self-authored inert cases
    # above. The outer qualification retains the repository's real guards.
    result = subprocess.run(command, cwd=project, env=env,
                            capture_output=True, text=True, timeout=7)
    assert result.returncode == 1, result.stdout + result.stderr
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    failures = [r for r in rows if r.get("outcome") == "failed"]
    assert len(failures) == 2
    assert {r["failure_kind"] for r in failures} == {"AssertionError", "ValueError"}
    assert {r["when"] for r in failures} == {"call", "setup"}
    assert all(r["failure_file"] == "core/tests/test_owned.py" and r["failure_line"] > 0 for r in failures)
    assert "CANARY_NOT_FOR_PROGRESS" not in path.read_text()
    assert all("failure_kind" not in r for r in rows if r.get("outcome") == "passed")
    assert sum(r["event"] == "configure" for r in rows) == 1
    assert next(r for r in rows if r["event"] == "sessionfinish")["exitstatus"] == 1


WORKFLOW = ROOT / ".github/workflows/tests.yml"
PHASES = [
    ("python-unit-tests-sca", "Run SCA tests (group ${{ matrix.group }} of ${{ matrix.groups }})", "sca",
     '-n auto --splits ${{ matrix.groups }} --group ${{ matrix.group }} '
     '--durations-path packages/sca/test-durations.json $SCA_FILES || rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox tests", "sandbox",
     '-n "$workers" --dist loadfile $SANDBOX_FILES --deselect=$disabled_node ${fd_deselect[@]+"${fd_deselect[@]}"} ${stdin_deselect[@]+"${stdin_deselect[@]}"} || bulk_rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox tests (emulated darwin platform)", "sandbox-emulated",
     '-n "$workers" --dist loadfile $SANDBOX_FILES || rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox slow/integration tier", "sandbox-native",
     '-n 2 --dist loadfile -m "slow or integration" core/sandbox packages/exploit_feasibility'),
    ("python-unit-tests-exploit-feasibility", "Run exploit_feasibility integration tests", "exploit",
     '-n "$workers" --dist loadfile $EXPLOIT_FILES'),
    ("python-unit-tests-exploit-feasibility", "Run exploit_feasibility slow/integration tier", "exploit-native",
     '-n 2 --dist loadfile -m "slow or integration" packages/exploit_feasibility'),
    ("python-prompt-audit", "Run prompt-envelope audit", "prompt-audit",
     'core/security/tests/test_prompt_envelope_audit.py -q'),
]



def job_body(name):
    body = WORKFLOW.read_text().split(f"  {name}:\n", 1)[1]
    return re.split(r"^  [a-z][a-z0-9_-]*:\n", body, maxsplit=1, flags=re.M)[0]



def step_body(job, name):
    body = job_body(job).split(f"      - name: {name}\n", 1)[1]
    return re.split(r"^      - ", body, maxsplit=1, flags=re.M)[0]



@pytest.mark.parametrize("job,name,phase,original", PHASES, ids=[p[2] for p in PHASES])
@pytest.mark.parametrize("pytest_exit", [0, 1, 5])
def test_shell_preserves_pytest_status(tmp_path, job, name, phase, original, pytest_exit):
    step = step_body(job, name)
    run = re.search(r"^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", step, re.M)
    assert run
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "activate").write_text(":\n")
    python = tools / "python"
    python.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''
        import os, sys
        if sys.argv[1:3] == ["-m", "pytest"]:
            # A collection backstop succeeds: rc5 is accepted only for an
            # empty split/emulation partition, not an empty whole selection.
            sys.exit(0 if "--collect-only" in sys.argv else int(os.environ["OWNED_PYTEST_EXIT"]))
        assert sys.argv[1] == ".github/scripts/pytest_workers.py"
        print("2")
    '''))
    python.chmod(0o700)
    command = textwrap.dedent(run[1]).replace("${{ matrix.groups }}", "4")
    command = command.replace("${{ matrix.group }}", "1")
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
               VENV_PATH=str(tmp_path), RUNNER_TEMP=str(tmp_path),
               SANDBOX_FILES="owned.py", EXPLOIT_FILES="owned.py", SCA_FILES="owned.py",
               OWNED_PYTEST_EXIT=str(pytest_exit))
    # Execute only the workflow shell and the owned CLI stub above; no
    # sandbox/product tests, toolchains or target code are invoked.
    result = subprocess.run(["bash", "-e", "-c", command], env=env,
                            capture_output=True, text=True, timeout=5)
    accepted_empty_partition = pytest_exit == 5 and phase in {"sca", "sandbox-emulated"}
    assert result.returncode == (0 if accepted_empty_partition else pytest_exit), result.stderr



@pytest.mark.slow
@pytest.mark.parametrize('explicit', [False, True], ids=['runtime-import', 'explicit-conftest-import'])
def test_importing_dependencies_does_not_inherit_their_autouse_fixtures(tmp_path, explicit):
    library = tmp_path / 'library'
    checks = tmp_path / 'checks'
    library.mkdir()
    checks.mkdir()
    (library / '__init__.py').write_text('')
    (library / 'helper.py').write_text('VALUE = 7\n')
    (library / 'conftest.py').write_text(
        'import pytest\nfrom pathlib import Path\nTOKEN = 7\n'
        'Path(__file__).with_name("fixture-imported").write_text("loaded")\n'
        '@pytest.fixture(autouse=True)\n'
        'def dependency_fixture():\n'
        '    raise AssertionError("imported dependency fixtures must not run")\n'
    )
    (checks / 'conftest.py').write_text(
        'import pytest\n'
        '@pytest.fixture\n'
        'def collected_fixture():\n'
        '    return "collected"\n'
    )
    source = 'from library import helper\n'
    if explicit:
        source += 'from library.conftest import TOKEN\n'
    source += ('def test_consumer(collected_fixture):\n'
               '    assert collected_fixture == "collected"\n'
               '    assert helper.VALUE == 7\n')
    if explicit:
        source += '    assert TOKEN == 7\n'
    (checks / 'test_consumer.py').write_text(source)
    config = tmp_path / 'pytest.ini'
    config.write_text('[pytest]\n')
    env = dict(os.environ)
    for key in ('PYTEST_ADDOPTS', 'PYTEST_PLUGINS', 'PYTHONPATH', 'RAPTOR_TEST_LIVE_LLM'):
        env.pop(key, None)
    for name in ('home', 'registry', 'out', 'scratch'):
        (tmp_path / name).mkdir()
    env.update(HOME=str(tmp_path / 'home'), RAPTOR_REGISTRY_HOME=str(tmp_path / 'registry'),
               RAPTOR_OUT_DIR=str(tmp_path / 'out'), TMPDIR=str(tmp_path / 'scratch'),
               PYTHONPATH=os.pathsep.join([str(tmp_path), str(ROOT)]),
               PYTEST_DISABLE_PLUGIN_AUTOLOAD='1')
    result = subprocess.run(
        [sys.executable, '-m', 'pytest', '-c', str(config), '--confcutdir', str(tmp_path),
         '-o', 'addopts=--import-mode=importlib', '-p', 'core.testing.llm_tripwire',
         '-q', 'checks/test_consumer.py'],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert '1 passed' in result.stdout
    assert (library / 'fixture-imported').exists() == explicit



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



_SCRIPT = ROOT / ".github/scripts/hide_modules.py"


@pytest.fixture(scope="module")
def hm():
    with fresh_module_tree("hide_modules"):
        _original_sys_path = sys.path
        try:
            sys.path = [str(_SCRIPT.parent), *_original_sys_path]
            mod = importlib.import_module("hide_modules")
            if not isinstance(mod.__file__, str) or Path(mod.__file__).resolve() != _SCRIPT:
                raise ImportError("hidden-dependency helper resolved outside script directory")
            if (mod.__spec__ is None or not isinstance(mod.__spec__.origin, str)
                    or Path(mod.__spec__.origin).resolve() != _SCRIPT):
                raise ImportError("hidden-dependency helper has an unexpected source origin")
        finally:
            sys.path = _original_sys_path
    return mod



def _run_py(code: 'str', pythonpath: 'str') -> 'subprocess.CompletedProcess':
    env = {**os.environ, "PYTHONPATH": pythonpath}
    return subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )



class TestShadowing:
    """The stub must win over a really-installed package on sys.path."""

    def test_stub_shadows_installed_package(self, hm, tmp_path):
        # pytest is installed in every environment that runs this test,
        # so hiding it proves PYTHONPATH-stub-over-site-packages.
        dest = hm.write_stubs(tmp_path / "stubs", ["pytest"])
        proc = _run_py("import pytest", str(dest))
        assert proc.returncode != 0
        assert "ModuleNotFoundError" in proc.stderr
        assert "hidden by the CI preflight" in proc.stderr

    def test_importorskip_turns_stub_into_skip(self, hm, tmp_path):
        # A real module later on PYTHONPATH imports fine; once the stub
        # dir is prepended, pytest.importorskip must SKIP, not error.
        real = tmp_path / "real"
        real.mkdir()
        (real / "preflight_demo_mod.py").write_text(
            "VALUE = 1\n", encoding="utf-8"
        )
        dest = hm.write_stubs(tmp_path / "stubs", ["preflight_demo_mod"])
        code = textwrap.dedent(
            """
            import pytest
            from _pytest.outcomes import Skipped
            try:
                pytest.importorskip("preflight_demo_mod")
            except Skipped:
                print("SKIPPED_OK")
            else:
                print("IMPORTED")
            """
        )
        without_stub = _run_py(code, str(real))
        assert without_stub.returncode == 0, without_stub.stderr
        assert "IMPORTED" in without_stub.stdout
        with_stub = _run_py(code, f"{dest}{os.pathsep}{real}")
        assert with_stub.returncode == 0, with_stub.stderr
        assert "SKIPPED_OK" in with_stub.stdout

    def test_submodule_import_also_raises(self, hm, tmp_path):
        dest = hm.write_stubs(tmp_path / "stubs", ["preflight_demo_mod"])
        proc = _run_py("import preflight_demo_mod.sub", str(dest))
        assert proc.returncode != 0
        assert "ModuleNotFoundError" in proc.stderr


# After pytest exits with status 5, SCA retries collection across all groups
# and Darwin retries without emulation. Both probes clear the marker filter
# and reject an empty collection. Record the platform for each invocation.
_SELECTION_STUB = """#!{python}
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
    arm_step = re.search(
        r"^      - name: " + re.escape(step_name)
        + r"\n(.*?)(?=^      - name:|^  \S|\Z)",
        workflow, re.M | re.S,
    )
    assert arm_step is not None, f"tests.yml lost step {step_name!r}"
    arm_script = textwrap.dedent(arm_step[1].split("        run: |\n", 1)[1])
    # Matrix template expressions are expanded by GitHub before the
    # shell sees them; substitute concrete values for the real-shell run.
    return (arm_script
            .replace("${{ matrix.groups }}", "3")
            .replace("${{ matrix.group }}", "2"))


def _run_arm(tmp_path, arm_script: str, files_env: dict,
             status: int, collect_status: int):
    arm_tools = tmp_path / "tools"
    arm_tools.mkdir()
    record = tmp_path / "argv.json"
    python = arm_tools / "python"
    python.write_text(_SELECTION_STUB.format(python=sys.executable))
    python.chmod(0o755)
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/activate").write_text("# owned activation fixture\n")
    arm_env = dict(os.environ, PATH=str(arm_tools) + os.pathsep + os.environ["PATH"],
                   VENV_PATH=str(venv), RUNNER_TEMP=str(tmp_path),
                   ARGV_RECORD=str(record),
                   PYTEST_STATUS=str(status), COLLECT_STATUS=str(collect_status),
                   **files_env)
    arm_result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", arm_script],
        env=arm_env, capture_output=True, text=True, timeout=10)
    calls = json.loads(record.read_text()) if record.exists() else []
    return arm_result, calls


class TestScaSplitArm:
    SCA_FILES = "packages/sca/tests/test_a.py packages/sca/tests/test_b.py"

    def _run(self, tmp_path, status, collect_status):
        arm_script = _step_script(
            "Run SCA tests "
            "(group ${{ matrix.group }} of ${{ matrix.groups }})")
        return _run_arm(tmp_path, arm_script, {"SCA_FILES": self.SCA_FILES},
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
        arm_script = _step_script("Run sandbox tests (emulated darwin platform)")
        return _run_arm(
            tmp_path, arm_script,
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
