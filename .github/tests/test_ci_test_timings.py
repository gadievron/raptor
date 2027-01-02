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

from core.testing.module_registry import fresh_module_tree, module_registry_scope

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
with (
    module_registry_scope("ci_test_timings", "junit_durations", "test_scope", "codeql_scope"),
    patch.object(sys, "path", [str(SCRIPTS), *sys.path]),
):
    import ci_test_timings as timings

    for _module in ("ci_test_timings", "junit_durations", "test_scope"):
        _module_file = sys.modules[_module].__file__
        assert _module_file is not None
        assert Path(_module_file).resolve() == SCRIPTS / f"{_module}.py"

    import test_scope as scope

assert Path(scope.__file__).resolve() == SCRIPTS / 'test_scope.py'
assert timings.batch_matrix is scope.batch_matrix


@pytest.fixture(autouse=True)
def _default_timing_sources(monkeypatch):
    # Only tests exercising scheduled backfill should opt into it.
    monkeypatch.delenv("FULL_TIMING_EVENT", raising=False)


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


@pytest.mark.parametrize("empty_downloads", [False, True], ids=["no-timings", "empty-downloads"])
def test_no_timings_leaves_scope_output_unmodified(tmp_path, monkeypatch, selected, empty_downloads):
    matrix, output = configure(tmp_path, monkeypatch, selected)
    before = matrix.read_bytes()
    sources = []
    downloads = []

    def gh(*args, **kwargs):
        if args[0] == "api":
            sources.append(args[-1])
            return json.dumps({"workflow_runs": [{"id": len(sources)}]})
        assert args[:2] == ("run", "download")
        downloads.append(args[2])
        return ""

    if empty_downloads:
        monkeypatch.setenv("FULL_TIMING_EVENT", "schedule")
        monkeypatch.setattr(timings, "_gh", gh)
    else:
        monkeypatch.setattr(timings, "download_timings", lambda *args: {})
    assert timings.main() == 0
    assert not output.exists()
    assert matrix.read_bytes() == before
    assert not (tmp_path / "test_durations.json").exists()
    if empty_downloads:
        assert len(sources) == 3
        assert "tests.yml/runs" in sources[0] and "event=push" in sources[0]
        assert "tests.yml/runs" in sources[1] and "event=schedule" in sources[1]
        assert "nightly_shuffled.yml/runs" in sources[2]
        assert downloads == ["1", "2", "3"]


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
    monkeypatch.setattr(scope, "_load_duration_map",
                        lambda: pytest.fail("downloaded timing map reloaded through environment"))
    assert timings.main() == 0


ROOT = Path(__file__).resolve().parents[2]


with (
    module_registry_scope("ci_workflow_yaml"),
    patch.object(sys, "path", [str(ROOT / ".github/scripts"), *sys.path]),
):
    import ci_workflow_yaml as _SOURCE

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_SOURCE.__file__ is None
            or Path(_SOURCE.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_SOURCE.__spec__ is None or _SOURCE.__spec__.origin is None
            or Path(_SOURCE.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")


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
    assert source_env.get("FULL_TIMING_EVENT") == "schedule"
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
    script = SCRIPTS / 'preflight_scope.py'
    borrowed = sys.path
    contents = list(borrowed)
    with (
        fresh_module_tree("preflight_scope"),
        module_registry_scope("ci_change_scope", "test_scope", "codeql_scope") as modules,
        patch.object(sys, "path", [str(SCRIPTS), *borrowed]),
    ):
        modules.setdefault("test_scope", scope)
        search_path = sys.path
        expected = list(search_path)
        import preflight_scope

        if (preflight_scope.__spec__ is None or preflight_scope.__spec__.loader is None
                or preflight_scope.__spec__.origin is None
                or Path(preflight_scope.__spec__.origin).resolve() != script):
            raise ImportError(f'Cannot load filename preflight helper: {script}')
        assert preflight_scope.__file__ is not None
        assert Path(preflight_scope.__file__).resolve() == script
        assert sys.path is search_path and sys.path == expected
    assert sys.path is borrowed and sys.path == contents
    return preflight_scope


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

    with (
        module_registry_scope("test_scope", "codeql_scope") as modules,
        patch.object(sys, "path", borrowed),
        patch.object(builtins, "__import__", importing),
    ):
        # test_impact imports this dispatch module after its own graph import.
        modules.setdefault("test_scope", scope)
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



def _session(directory, wall, costs):
    directory.mkdir(parents=True, exist_ok=True)
    cases = "".join(
        f'<testcase classname="core.tests.{module}" name="test_case" time="{seconds}"/>'
        for module, seconds in costs.items()
    )
    (directory / "results.xml").write_text(f'<testsuite time="{wall}">{cases}</testsuite>')


def test_read_run_averages_directory_totals_for_the_same_group(tmp_path, selected):
    one = str(selected[0])
    first = tmp_path / "pytest-key-fresh-1"
    _session(first, 2, {"test_one": 1})
    (first / "results.xml").rename(first / "earlier.xml")
    _session(first, 4, {"test_one": 1})
    _session(tmp_path / "pytest-key-fresh-2", 10, {"test_one": 1})

    costs = timings._read_run(tmp_path, {one}, main=True)
    assert costs.groups == {(one,): ((2 + 4) + 10) / 2}


@pytest.mark.parametrize("main", [True, False])
def test_read_run_parses_each_report_once(tmp_path, selected, main):
    one, two = map(str, selected)
    _session(tmp_path / "pytest-fast-1", 6, {"test_one": 8, "test_two": 4})
    _session(tmp_path / "pytest-pristine-entry-1", 7, {"test_two": 2})
    with patch.object(timings.ET, "iterparse", wraps=timings.ET.iterparse) as parse:
        costs = timings._read_run(tmp_path, {one, two}, main)
    assert parse.call_count == 2
    assert costs == {one: 8, two: 4 if main else 3}
    assert costs.parallel == ({one: 4, two: 2} if main else {})
    assert costs.groups == ({(two,): 7} if main else {})


@pytest.mark.parametrize("wall", [None, "bad", "nan", "inf", "0", "-1", "3"])
def test_read_run_uses_only_first_suite_wall_time(tmp_path, selected, wall):
    one = str(selected[0])
    attribute = "" if wall is None else f' time="{wall}"'
    (tmp_path / "results.xml").write_text(
        f'<testsuites><testsuite{attribute}/><testsuite time="9">'
        '<testcase classname="core.tests.test_one" time="4"/></testsuite></testsuites>'
    )
    costs = timings._read_run(tmp_path, {one}, main=True)
    assert costs == {one: 4}
    assert costs.parallel == ({one: 3} if wall == "3" else {})


def test_read_run_rejects_malformed_tail_and_keeps_raw_fallback(tmp_path, selected):
    one, two = map(str, selected)
    _session(tmp_path / "pytest-fast-1", 3, {"test_one": 8})
    _session(tmp_path / "pytest-pristine-entry-1", 7, {"test_two": 2})
    (tmp_path / "broken.xml").write_text(
        '<testsuite time="2"><testcase classname="core.tests.test_two" time="1"/>'
    )
    costs = timings._read_run(tmp_path, {one, two}, main=True)
    assert costs == {one: 8}
    assert costs.parallel == {}
    assert costs.groups == {}


def test_backfill_keeps_newest_observation_and_stops_when_covered(tmp_path, monkeypatch, selected):
    downloads = []
    monkeypatch.setenv("FULL_TIMING_EVENT", "schedule")

    def gh(*args, **kwargs):
        if args[0] == "api":
            assert "branch=main&status=success" in args[-1]
            if "event=push" in args[-1]:
                return json.dumps({"workflow_runs": [{"id": 3}]})
            assert "event=schedule" in args[-1]
            return json.dumps({"workflow_runs": [{"id": 2}, {"id": 1}]})
        downloads.append(args[2])
        directory = Path(args[args.index("--dir") + 1])
        if args[2] == "3":
            _session(directory, 3, {"test_one": 12})
        else:
            _session(directory, 10, {"test_one": 24, "test_two": 16})
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    costs = timings.download_timings("owned/repo", tmp_path, selected)
    assert costs == {str(selected[0]): 12, str(selected[1]): 16}
    assert costs.parallel == {str(selected[0]): 3, str(selected[1]): 4}
    assert downloads == ["3", "2"]


def test_budget_preserves_partial_observations(tmp_path, monkeypatch, selected):
    clock = [0]

    def gh(*args, timeout):
        if args[0] == "api":
            clock[0] += 14
            return json.dumps({"workflow_runs": [{"id": n} for n in (3, 2, 1)]})
        assert clock[0] + timeout < 60
        clock[0] += timeout
        if args[2] == "3":
            report(Path(args[args.index("--dir") + 1]))
            return ""
        assert args[2] == "2"
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(timings, "_gh", gh)
    with patch.object(timings, "time") as timer:
        timer.monotonic.side_effect = lambda: clock[0]
        assert timings.download_timings("owned/repo", tmp_path, selected) == {str(selected[0]): 2.5}


@pytest.mark.parametrize("coverage", [200, 80])
def test_eight_batches_charge_shared_session_once(tmp_path, monkeypatch, selected, coverage):
    files = [Path(f"core/tests/test_{i:03}.py") for i in range(200)]
    for path in files:
        path.touch()
    _, output = configure(tmp_path, monkeypatch, files)
    pair = tuple(map(str, files[:2]))

    def gh(*args, **kwargs):
        if args[0] == "api":
            return json.dumps({"workflow_runs": [{"id": 123}]})
        directory = Path(args[args.index("--dir") + 1])
        assert all(pattern in args for pattern in timings.ISOLATED)
        _session(directory / "pytest-fast-1", coverage, {p.stem: 4 for p in files[:coverage]})
        for batch in (1, 2):
            _session(directory / f"pytest-pristine-entry-{batch}", 20, {p.stem: 1 for p in files[:2]})
        fresh = directory / "pytest-key-fresh-2"
        for index in range(2):
            _session(fresh, 5, {files[2].stem: 0.1})
            (fresh / "results.xml").rename(fresh / f"pytest-key-fresh-{index}.xml")
        return ""

    monkeypatch.setattr(timings, "_gh", gh)
    with patch.object(timings, "batch_matrix", wraps=scope.batch_matrix) as place:
        assert timings.main() == 0
    weights = place.call_args.kwargs["durations"]
    rows = json.loads(output.read_text().removeprefix("python_matrix="))
    assert len(rows) == 8 and all(row["files"] for row in rows)
    assert Counter(f for row in rows for f in row["files"].split()) == Counter(map(str, files))
    if coverage == len(files):
        assert weights[pair[0]] == 22
        assert pair[1] not in weights
        assert weights[str(files[2])] == 11
        assert sum(bool(set(row["files"].split()).intersection(pair)) for row in rows) == 1
    else:
        raw = {str(path): 4 for path in files[:coverage]}
        assert weights == raw
        assert rows == scope.batch_matrix(files, durations=raw)


def test_overlapping_trigger_observations_keep_original_placement():
    files = [Path(f"core/tests/test_{i}.py") for i in range(200)]
    costs = timings.Timings()
    costs.update({str(f): 4.0 for f in files})
    costs.parallel.update({str(f): 1.0 for f in files})
    costs.groups[tuple(map(str, files[:2]))] = 60
    costs.groups[tuple(map(str, files[1:3]))] = 50
    assert timings._place(files, costs) == scope.batch_matrix(files, durations=dict(costs))
