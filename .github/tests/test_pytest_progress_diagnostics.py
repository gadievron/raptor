"""Bounded failure metadata survives genuine serial and xdist reporting."""

import json
import re
import textwrap
import os
from pathlib import Path
import subprocess
import sys

from _pytest._code.code import ExceptionChainRepr, ReprExceptionInfo, ReprFileLocation, ReprTraceback
from _pytest.reports import TestReport as Report
import pytest

from core.testing import pytest_progress as progress

ROOT = Path(__file__).resolve().parents[2]
assert Path(progress.__file__).resolve() == ROOT / "core/testing/pytest_progress.py"


def representation(message, path="core/tests/test_owned.py", line=73, *, chain=False):
    crash = ReprFileLocation(path, line, message)
    trace = ReprTraceback([], None, "short")
    return ExceptionChainRepr([(trace, crash, None)]) if chain else ReprExceptionInfo(trace, crash)


@pytest.mark.parametrize("message,kind", [
    ("assert private_value == 'canary'", "AssertionError"),
    ("AssertionError: private_value", "AssertionError"),
    ("Failed: private_value", "Failed"),
    ("ValueError: private_value", "ValueError"),
    ("RuntimeError: private_value", "RuntimeError"),
    ("UnknownSecretError: private_value", "UNKNOWN"),
])
@pytest.mark.parametrize("chain", [False, True])
def test_only_fixed_kind_and_source_location_are_retained(message, kind, chain):
    details = progress._failure_details(representation(message, chain=chain), Path("/owned"))
    assert details == {"failure_kind": kind, "failure_file": "core/tests/test_owned.py", "failure_line": 73}
    assert "private_value" not in json.dumps(details)


@pytest.mark.parametrize("path,line", [
    ("/other/private.py", 73), ("../private.py", 73), ("core/../private.py", 73),
    ("core/tests/bad\nname.py", 73), ("core/tests/" + "x" * 1024 + ".py", 73),
    ("core/tests/test_owned.py", True), ("core/tests/test_owned.py", 0),
    ("core/tests/test_owned.py", 10_000_001), ("private/config.json", 73),
])
def test_foreign_malformed_and_non_source_locations_are_not_emitted(path, line):
    assert progress._failure_details(representation("ValueError: canary", path, line), Path("/owned")) == {
        "failure_kind": "ValueError",
    }


def test_absolute_in_repo_location_is_made_relative():
    assert progress._failure_details(
        representation("ValueError: canary", "/owned/core/tests/test_owned.py"), Path("/owned"),
    )["failure_file"] == "core/tests/test_owned.py"


def test_missing_structured_crash_stays_unknown():
    value = representation("ValueError: canary")
    del value.reprcrash
    assert progress._failure_details(value, Path("/owned")) == {"failure_kind": "UNKNOWN"}


def test_unknown_or_hostile_representation_is_never_rendered_or_inspected():
    calls = []

    class Hostile:
        def __getattribute__(self, name):
            calls.append(name)
            raise KeyboardInterrupt

        def __str__(self):
            calls.append("str")
            raise SystemExit

        def __repr__(self):
            calls.append("repr")
            raise RuntimeError

    assert progress._failure_details(Hostile(), Path("/owned")) == {"failure_kind": "UNKNOWN"}
    assert calls == []


def test_string_subclasses_cannot_supply_rendering_callbacks():
    calls = []

    class HostileString(str):
        def __str__(self):
            calls.append("str")
            raise RuntimeError

        def partition(self, separator):
            calls.append("partition")
            raise RuntimeError

    value = representation("canary")
    value.reprcrash.message = HostileString("ValueError: canary")
    value.reprcrash.path = HostileString("core/tests/test_owned.py")
    assert progress._failure_details(value, Path("/owned")) == {"failure_kind": "UNKNOWN"}
    assert calls == []


def test_record_keeps_phase_outcome_duration_and_privacy(tmp_path, capsys):
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    recorder = progress._Progress(path, object(), root=tmp_path)
    report = Report("core/tests/test_owned.py::test_owned", ("core/tests/test_owned.py", 0, "test_owned"),
                    {}, "failed", representation("AssertionError: CANARY_NOT_FOR_PROGRESS"), "call", duration=0.25)
    recorder.pytest_runtest_logreport(report)
    row, = [json.loads(line) for line in path.read_text().splitlines()]
    assert {k: row[k] for k in ("event", "when", "outcome", "duration")} == {
        "event": "report", "when": "call", "outcome": "failed", "duration": 0.25,
    }
    assert row["failure_kind"] == "AssertionError" and row["failure_line"] == 73
    assert "CANARY_NOT_FOR_PROGRESS" not in path.read_text() + capsys.readouterr().err


def test_existing_file_bound_truncates_without_replacing_outcomes(tmp_path, monkeypatch, capsys):
    path = tmp_path / "progress.jsonl"
    path.write_text("")
    recorder = progress._Progress(path, object())
    recorder.record("configure")
    prior = path.read_bytes()
    cap = len(prior)
    with monkeypatch.context() as patch:
        patch.setattr(progress, "_MAX_BYTES", cap)
        assert recorder.record("start", "core/tests/test_owned.py::test_owned") is None
        assert recorder.truncated is True
        assert recorder.dropped_events == 1

        def no_later_io(*args, **kwargs):
            raise AssertionError("truncated optional progress attempted further I/O")

        patch.setattr(progress.os, "open", no_later_io)
        patch.setattr(progress.os, "write", no_later_io)
        assert recorder.record("report", "core/tests/test_owned.py::test_owned", outcome="failed") is None
        assert recorder.record("sessionfinish", exitstatus=1) is None
        assert recorder.dropped_events == 3
    assert path.read_bytes() == prior
    assert path.stat().st_size == cap
    assert capsys.readouterr().err == (
        "[pytest-progress] diagnostics truncated; subsequent node attribution is incomplete\n"
    )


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
    for key in ('PYTEST_ADDOPTS', 'PYTHONPATH', 'RAPTOR_TEST_LIVE_LLM'):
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

