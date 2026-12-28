"""Exercise the timing fetch/placement policy without contacting GitHub."""

from collections import Counter
import json
import os
import textwrap
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "scripts"), *sys.path]):
    import ci_test_timings as timings

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
for _module in ("ci_test_timings", "junit_durations", "test_scope"):
    _module_file = sys.modules[_module].__file__
    assert _module_file is not None
    assert Path(_module_file).resolve() == SCRIPTS / f"{_module}.py"



with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
    import test_scope as scope
assert Path(scope.__file__).resolve() == SCRIPTS / 'test_scope.py'

_RESERVED_FILENAMES = [
    'core/tests/test_owned[case].py',
    'core/tests/[owned]/test_case.py',
    'core/tests/test_base.py::test_other.py',
    'core/tests/dir::case/test_other.py',
]


@pytest.fixture
def selected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / "core/tests"
    directory.mkdir(parents=True)
    files = [Path("core/tests/test_one.py"), Path("core/tests/test_two.py")]
    for path in files:
        path.write_text("")
    return files


def report(directory, module="core.tests.test_one", *, malformed=False):
    (directory / "results.xml").write_text(
        "not XML" if malformed else
        f'<testsuite><testcase classname="{module}" name="test_owned" time="2.5" /></testsuite>'
    )


@pytest.mark.parametrize("main_result", ["valid", "missing", "malformed", "unrelated"])
def test_prefers_current_main_and_falls_back_to_nightly(tmp_path, monkeypatch, selected, main_result):
    calls = []

    def gh(*args, **kwargs):
        calls.append(args)
        if args[0] == "api":
            endpoint = args[-1]
            assert "branch=main&status=success" in endpoint
            if "tests.yml/" in endpoint:
                assert "event=push" in endpoint
                return json.dumps({"workflow_runs": [{"id": 123}]})
            return json.dumps({"workflow_runs": [{"id": 100}]})
        run = args[2]
        directory = Path(args[args.index("--dir") + 1])
        if run == "123" and main_result == "missing":
            raise subprocess.CalledProcessError(1, args)
        if run == "123" and main_result == "unrelated":
            Path("core/tests/test_other.py").write_text("")
            report(directory, "core.tests.test_other")
        else:
            report(directory, malformed=run == "123" and main_result == "malformed")
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected) == {
        "core/tests/test_one.py": 2.5,
    }
    assert len(calls) == (2 if main_result == "valid" else 4)
    assert "pytest-fast-*" in calls[1]
    if main_result != "valid":
        assert "nightly-shuffled-fast-iter-*" in calls[-1]


def test_older_main_run_can_supply_missing_current_artifacts(tmp_path, monkeypatch, selected):
    downloads = []

    def gh(*args, **kwargs):
        if args[0] == "api":
            assert "tests.yml/" in args[-1]
            return json.dumps({"workflow_runs": [{"id": 123}, {"id": 122}]})
        downloads.append(args[2])
        if args[2] == "123":
            raise subprocess.TimeoutExpired(args, 45)
        report(Path(args[args.index("--dir") + 1]))
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected)
    assert downloads == ["123", "122"]


@pytest.mark.parametrize("payload", [[], None, {"workflow_runs": {}},
    {"workflow_runs": [{"id": True}, {"id": -1}, {"id": "123"}]}])
def test_bad_run_metadata_never_becomes_a_download(tmp_path, monkeypatch, selected, payload):
    def gh(*args, **kwargs):
        assert args[0] == "api"
        return json.dumps(payload)

    monkeypatch.setattr(timings, "_gh", gh)
    assert timings.download_timings("owned/repo", tmp_path / "reports", selected) == {}


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
def test_protected_stops_are_not_optional_timing_failures(tmp_path, monkeypatch, selected, error):
    def gh(*args, **kwargs):
        raise error

    monkeypatch.setattr(timings, "_gh", gh)
    with pytest.raises(error):
        timings.download_timings("owned/repo", tmp_path / "reports", selected)


def configure(tmp_path, monkeypatch, selected):
    matrix = tmp_path / "selected.json"
    matrix.write_text(json.dumps([{"batch": n, "files": str(p)} for n, p in enumerate(selected, 1)]))
    output = tmp_path / "outputs"
    for name, value in {"SELECTED_MATRIX_FILE": matrix, "RUNNER_TEMP": tmp_path,
                        "GITHUB_OUTPUT": output, "REPO": "owned/repo"}.items():
        monkeypatch.setenv(name, str(value))
    return matrix, output


def test_main_keeps_exact_selection_and_input_matrix(tmp_path, monkeypatch, selected):
    matrix, output = configure(tmp_path, monkeypatch, selected)
    before = matrix.read_bytes()
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    assert timings.main() == 0
    placed = json.loads(output.read_text().removeprefix("python_matrix="))
    assert Counter(p for row in placed for p in row["files"].split()) == Counter(map(str, selected))
    assert matrix.read_bytes() == before


def test_no_timings_leaves_scope_output_unmodified(tmp_path, monkeypatch, selected):
    matrix, output = configure(tmp_path, monkeypatch, selected)
    before = matrix.read_bytes()
    monkeypatch.setattr(timings, "download_timings", lambda *args: {})
    assert timings.main() == 0
    assert not output.exists()
    assert matrix.read_bytes() == before


def test_inventory_mismatch_cannot_publish_a_narrowed_matrix(tmp_path, monkeypatch, selected):
    _, output = configure(tmp_path, monkeypatch, selected)
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    monkeypatch.setattr(timings, "batch_matrix", lambda files, *, durations: [{"batch": 1, "files": str(files[0])}])
    with pytest.raises(ValueError, match="selected test-file inventory"):
        timings.main()
    assert not output.exists()


@pytest.mark.parametrize("files", ["", None, 12])
def test_invalid_matrix_files_do_not_trigger_network(tmp_path, monkeypatch, files):
    matrix = tmp_path / "selected.json"
    matrix.write_text(json.dumps([{"files": files}, {"files": "core/tests/test_other.py"}]))
    monkeypatch.setenv("SELECTED_MATRIX_FILE", str(matrix))
    monkeypatch.setattr(timings, "download_timings", lambda *args: pytest.fail("unexpected download"))
    assert timings.main() == 0


@pytest.mark.parametrize("previous", [None, "owned borrowed timing input"])
@pytest.mark.parametrize("failure_kind", ["none", "ordinary", "protected"])
def test_placement_preserves_callers_duration_setting(tmp_path, monkeypatch, selected, previous, failure_kind):
    import os

    configure(tmp_path, monkeypatch, selected)
    hints = {str(selected[0]): 2.5}
    monkeypatch.setattr(timings, "download_timings", lambda *args: hints)
    # Record the prior key even when absent, so a failed legacy call is rescued.
    monkeypatch.setenv("RAPTOR_TEST_DURATIONS", "owned setup marker")
    if previous is None:
        monkeypatch.delenv("RAPTOR_TEST_DURATIONS")
    else:
        monkeypatch.setenv("RAPTOR_TEST_DURATIONS", previous)
    original_batch = timings.batch_matrix
    failure = (RuntimeError("owned placement refusal") if failure_kind == "ordinary"
               else KeyboardInterrupt("owned placement stop") if failure_kind == "protected" else None)

    def place(files, **kwargs):
        if failure is not None:
            raise failure
        return original_batch(files, **kwargs)

    monkeypatch.setattr(timings, "batch_matrix", place)
    if failure is None:
        assert timings.main() == 0
    else:
        with pytest.raises(type(failure)) as caught:
            timings.main()
        assert caught.value is failure
    assert os.environ.get("RAPTOR_TEST_DURATIONS") == previous
    assert hints == {str(selected[0]): 2.5}


def test_placement_passes_existing_map_without_reloading_environment_file(tmp_path, monkeypatch, selected):
    configure(tmp_path, monkeypatch, selected)
    monkeypatch.setattr(timings, "download_timings", lambda *args: {str(selected[0]): 2.5})
    monkeypatch.setattr(sys.modules["test_scope"], "_load_duration_map",
                        lambda: pytest.fail("downloaded timing map reloaded through environment"))
    assert timings.main() == 0


ROOT = Path(__file__).resolve().parents[2]


_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as _SOURCE

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_SOURCE.__file__ is None
            or Path(_SOURCE.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_SOURCE.__spec__ is None or _SOURCE.__spec__.origin is None
            or Path(_SOURCE.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


@pytest.mark.parametrize("selection", [
    "empty", "single", "multiple", "large", "missing", "malformed", "object",
])
def test_real_duration_step_fetches_only_for_multiple_batches(tmp_path, selection):
    workflow = _SOURCE.load_mapping((ROOT / ".github/workflows/tests.yml").read_text())
    job = workflow['jobs']['changes']
    assert job['outputs']['python_matrix'] == (
        "${{ steps.durations.outcome == 'success' && steps.durations.outputs.python_matrix || steps.scope.outputs.python_matrix }}"
    )
    steps = job['steps']
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    owners = [step for step in steps if step.get('id') == 'durations']
    assert len(owners) == 1, 'unique duration step required'
    step = owners[0]
    assert step.get('if') == "steps.scope.outputs.python == 'true'"
    assert step.get('continue-on-error') == 'true'
    source_env = step.get('env', {})
    assert isinstance(source_env, dict)
    assert source_env.get('GH_TOKEN') == '${{ github.token }}'
    assert source_env.get('REPO') == '${{ github.repository }}'
    assert source_env.get('SELECTED_MATRIX_FILE') == '${{ steps.scope.outputs.python_matrix_file }}'
    assert 'SELECTED_MATRIX' not in source_env
    assert step.get('run') == (
        'timeout --signal=TERM --kill-after=5 60 python3 .github/scripts/ci_test_timings.py'
    )
    # The source guard checks timeout wiring; the fixture exercises the helper.
    command = "python3 .github/scripts/ci_test_timings.py"
    matrix = tmp_path / "selected.json"
    selected = [{"batch": 1, "files": "core/testing/tests/test_llm_tripwire.py"}]
    if selection in {"multiple", "large"}:
        selected.append({"batch": 2, "files": "core/testing/tests/test_llm_hosts_tripwire.py"})
    if selection == "large":
        selected[0]["files"] = " ".join(f"core/tests/test_owned_{i}.py" for i in range(10000))
    if selection != "missing":
        matrix.write_text("{" if selection == "malformed" else json.dumps(
            [] if selection == "empty" else {} if selection == "object" else selected))
    original = matrix.read_bytes() if matrix.exists() else None
    if selection == "large":
        # Exercise the real workflow call above Linux's per-env-value limit,
        # rather than maintaining a second test of embedded workflow Python.
        assert matrix.stat().st_size > 131072
    tools = tmp_path / "bin"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''
        import json, os, sys
        from pathlib import Path
        with Path(os.environ["API_CALLS"]).open("a") as output:
            output.write(json.dumps(sys.argv[1:]) + "\\n")
        if sys.argv[1] == "api":
            print(json.dumps({"workflow_runs": [{"id": 123}]}))
        else:
            assert sys.argv[1:4] == ["run", "download", "123"]
            directory = Path(sys.argv[sys.argv.index("--dir") + 1])
            (directory / "results.xml").write_text(
                '<testsuite><testcase classname="core.testing.tests.test_llm_hosts_tripwire" '
                'name="test_owned" time="2.5" /></testsuite>')
    '''))
    gh.chmod(0o700)
    calls = tmp_path / "calls.jsonl"
    output = tmp_path / "outputs"
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
               API_CALLS=str(calls), GITHUB_OUTPUT=str(output),
               SELECTED_MATRIX_FILE=str(matrix), RUNNER_TEMP=str(tmp_path),
               REPO="owned/repo", GH_TOKEN="owned-test-token")
    env.pop("SELECTED_MATRIX", None)
    result = subprocess.run(["bash", "-c", command], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (matrix.read_bytes() if matrix.exists() else None) == original
    if selection in {"multiple", "large"}:
        requests = [json.loads(line) for line in calls.read_text().splitlines()]
        assert len(requests) == 2
        assert requests[0][0] == "api"
        assert "tests.yml/runs?branch=main&status=success&event=push" in requests[0][-1]
        assert requests[1][:3] == ["run", "download", "123"]
        durations = tmp_path / "test_durations.json"
        placed = json.loads(output.read_text().removeprefix("python_matrix="))
        assert sorted(name for row in placed for name in row["files"].split()) == sorted(
            name for row in selected for name in row["files"].split())
        assert all(row["files"] for row in placed)
        assert "duration-aware LPT" in result.stdout
        assert json.loads(durations.read_text())["core/testing/tests/test_llm_hosts_tripwire.py"] == 2.5
    else:
        assert not calls.exists()
        assert not output.exists()



@pytest.mark.parametrize('separator', [' ', '\n'])
def test_original_scope_cli_refuses_ambiguous_full_dispatch(tmp_path, separator):
    target = tmp_path / 'core/tests' / f'test_{separator}owned.py'
    target.parent.mkdir(parents=True)
    target.write_text('def test_owned(): pass\n')
    output = tmp_path / 'outputs'
    env = dict(os.environ, GITHUB_OUTPUT=str(output), PYTHONDONTWRITEBYTECODE='1')
    process = subprocess.run([sys.executable, '-B', str(SCRIPTS / 'test_scope.py'),
                              '--repo', str(tmp_path)],
                             cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert process.returncode == 2, process.stdout + process.stderr
    assert 'whitespace' in process.stderr
    assert not output.exists() or 'python=' not in output.read_text()



@pytest.fixture(scope='module')
def filename_preflight():
    import importlib.util

    script = SCRIPTS / 'preflight_scope.py'
    spec = importlib.util.spec_from_file_location('filename_preflight', script)
    module = importlib.util.module_from_spec(spec)
    borrowed = sys.path
    contents = list(sys.path)
    spec.loader.exec_module(module)
    assert Path(module.__file__).resolve() == script
    assert sys.path is borrowed and sys.path == contents
    return module



@pytest.mark.parametrize('name', _RESERVED_FILENAMES[:2])
def test_preflight_refuses_reserved_physical_filenames(filename_preflight, tmp_path, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source; never imported.\n')
    with pytest.raises(ValueError, match='pytest selection'):
        filename_preflight.changed_test_files([name], tmp_path)



@pytest.mark.parametrize('name', _RESERVED_FILENAMES[:2])
def test_preflight_reports_selection_refusal_before_outputs_or_run(filename_preflight, tmp_path, monkeypatch, capsys, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source; never imported.\n')
    output = tmp_path / 'output'
    output.write_text('previous=value\n')
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda *args: calls.append(args) or 0)
    assert filename_preflight.main(['--base', 'a' * 40, '--repo', str(tmp_path), '--run']) == 2
    assert calls == []
    assert output.read_text() == 'previous=value\n'
    assert 'pytest selection' in capsys.readouterr().err



@pytest.mark.parametrize('name', ['core/tests/test_λ.py', 'core/tests/test_closing].py'])
def test_valid_filename_punctuation_and_unicode_still_round_trip(filename_preflight, tmp_path, monkeypatch, name):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]
    assert scope.batch_matrix([Path(name)])[0]['files'] == name



def test_preflight_keeps_its_direct_whitespace_filename_support(filename_preflight, tmp_path):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]



def test_preflight_direct_api_preserves_intentional_node_selectors(filename_preflight, tmp_path):
    from types import ModuleType
    from core.testing.module_registry import mock_module_registry

    fake = ModuleType('pytest')
    calls = []
    fake.main = lambda args: calls.append(args) or 0
    selector = 'test_base.py::test_example[owned]'
    with mock_module_registry({'pytest': fake}):
        assert filename_preflight.run_tests([selector], tmp_path) == 0
    assert calls == [[selector]]



@pytest.mark.parametrize('mode', ['base', 'line-list'])
@pytest.mark.parametrize('name', ['@owned_test.py', '--owned_test.py'])
def test_preflight_formats_only_generated_file_arguments(filename_preflight, tmp_path, monkeypatch, mode, name):
    (tmp_path / name).write_text('# Inert source; never imported.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda args, repo: calls.append(args) or 0)
    args = ['--repo', str(tmp_path), '--run']
    if mode == 'base':
        monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
        args += ['--base', 'a' * 40]
    else:
        changed = tmp_path / 'changed'
        changed.write_text(name + '\n')
        args += ['--changed-files', str(changed)]
    assert filename_preflight.main(args) == 0
    assert calls == [['./' + name]]
    fields = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert fields['run'] == 'true'
    if mode == 'line-list':
        assert fields['test_files'] == './' + name
    else:
        assert 'test_files' not in fields



def test_legacy_space_list_refuses_whitespace_before_publish_or_run(filename_preflight, tmp_path, monkeypatch):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    changed = tmp_path / 'changed'
    changed.write_text(name + '\n')
    output = tmp_path / 'output'
    output.write_text('previous=value\n')
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda *args: calls.append(args) or 0)
    assert filename_preflight.main(['--repo', str(tmp_path), '--changed-files', str(changed), '--run']) == 2
    assert calls == []
    assert output.read_text() == 'previous=value\n'



def test_modern_direct_preflight_keeps_whitespace_arguments(filename_preflight, tmp_path, monkeypatch):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda args, repo: calls.append(args) or 0)
    assert filename_preflight.main(['--repo', str(tmp_path), '--base', 'a' * 40, '--run']) == 0
    assert calls == [[name]]
    assert output.read_text() == 'run=true\n'



@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
@pytest.mark.parametrize("failure_kind", ["none", "ordinary", "protected"])
def test_scoper_import_restores_callers_path(tmp_path, script, failure_kind):
    import builtins
    import importlib.util

    borrowed = [str(tmp_path / "owned-first"), *sys.path]
    contents = list(borrowed)
    spec = importlib.util.spec_from_file_location("owned_" + script + "_path", SCRIPTS / (script + ".py"))
    module = importlib.util.module_from_spec(spec)
    original_import = builtins.__import__
    failure = (ImportError("owned helper import refusal") if failure_kind == "ordinary"
               else KeyboardInterrupt("owned helper import stop") if failure_kind == "protected" else None)
    seen = []

    def importing(name, *args, **kwargs):
        if name == "codeql_scope":
            seen.append(sys.path[0])
            if failure is not None:
                raise failure
        return original_import(name, *args, **kwargs)

    with patch.object(sys, "path", borrowed), patch.object(builtins, "__import__", importing):
        if failure is None:
            spec.loader.exec_module(module)
            assert Path(module.build_graph.__code__.co_filename).resolve() == SCRIPTS / "codeql_scope.py"
        else:
            with pytest.raises(type(failure)) as caught:
                spec.loader.exec_module(module)
            assert caught.value is failure
        assert seen == [str(SCRIPTS)]
        assert sys.path is borrowed
        assert sys.path == contents



@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
def test_scoper_cli_help_keeps_cold_start_imports_working(tmp_path, script):
    result = subprocess.run([sys.executable, "-B", str(SCRIPTS / (script + ".py")), "--help"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "usage:" in result.stdout.lower()

