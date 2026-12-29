"""Check selector rosters, bulk exclusions and reports from the Fast, Nightly and sandbox workflows."""

import ast
import os
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_here = Path(__file__).resolve().parent
with (
    fresh_module_tree('ci_workflow_yaml'),
    fresh_module_tree('test_frame_preparation_process_isolation'),
    fresh_module_tree('test_key_metadata_process_isolation'),
    fresh_module_tree('test_orchestration_tier_process_isolation'),
    fresh_module_tree('test_witness_process_isolation'),
    fresh_module_tree('test_sandbox_disabled_process_isolation'),
    patch.object(sys, 'path', [str(_here), *sys.path]),
):
    import test_frame_preparation_process_isolation as _frame
    import test_key_metadata_process_isolation as _metadata
    import test_orchestration_tier_process_isolation as _orchestration
    import test_witness_process_isolation as _witness
    import test_sandbox_disabled_process_isolation as _sandbox

for _suite, _filename in (
    (_frame, 'test_frame_preparation_process_isolation.py'),
    (_metadata, 'test_key_metadata_process_isolation.py'),
    (_orchestration, 'test_orchestration_tier_process_isolation.py'),
    (_witness, 'test_witness_process_isolation.py'),
    (_sandbox, 'test_sandbox_disabled_process_isolation.py'),
):
    _expected = _here / _filename
    if (_suite.__file__ is None or Path(_suite.__file__).resolve() != _expected
            or _suite.__spec__ is None or _suite.__spec__.loader is None
            or _suite.__spec__.origin is None
            or Path(_suite.__spec__.origin).resolve() != _expected):
        raise ImportError(f'Expected the workflow controls in {_expected}')


@pytest.mark.parametrize('filename,job', _frame.WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _frame._steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in _frame.NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + _frame.MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated frame preparation results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-frame-preparation-fresh-*.xml','${{ runner.temp }}/pytest-frame-preparation-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..18}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-frame-preparation-fresh-${index}.xml")\ndone' in census


def test_preparation_selector_contract_matches_original_source():
    cases = []
    for node in ast.parse((_frame.ROOT / _frame.MODULE).read_bytes()).body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith('test_'):
            continue
        if not node.decorator_list:
            cases.append(_frame.MODULE + '::' + node.name)
            continue
        assert len(node.decorator_list) == 1
        decorator = node.decorator_list[0]
        assert isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
        assert decorator.func.attr == 'parametrize' and len(decorator.args) == 2
        values = ast.literal_eval(decorator.args[1])
        ids = next((ast.literal_eval(k.value) for k in decorator.keywords if k.arg == 'ids'), values)
        assert all(isinstance(value, str) for value in ids)
        cases.extend(_frame.MODULE + '::' + node.name + '[' + value + ']' for value in ids)
    assert cases == _frame.NODES and len(_frame.NODES) == 19


@pytest.mark.parametrize('filename,job', _metadata.WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports_for_metadata(filename, job):
    steps = _metadata._steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in _metadata.NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + _metadata.MODULES[0] + '"' not in bulk['run']
    for module in _metadata.MODULES:
        assert '"--deselect=' + module + '"' not in bulk['run']
    assert ('|| rc=$?' in bulk['run'] and 'exit "$rc"' in bulk['run']) if filename == 'tests.yml' else ('|| status=$?' in bulk['run'] and 'exit "$status"' in bulk['run'])
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated key metadata fixture results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-key-metadata-fresh-*.xml','${{ runner.temp }}/pytest-key-metadata-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..41}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-key-metadata-fresh-${index}.xml")\ndone' in census


def _literal_parameter_ids(marker: ast.Call) -> list[str]:
    assert len(marker.args) == 2
    argument = marker.args[0]
    assert isinstance(argument, ast.Constant) and isinstance(argument.value, str) and ',' not in argument.value
    values = marker.args[1]
    assert isinstance(values, (ast.List, ast.Tuple))
    ids = next((kw.value for kw in marker.keywords if kw.arg == 'ids'), None)
    if ids is not None:
        assert isinstance(ids, (ast.List, ast.Tuple)) and len(ids.elts) == len(values.elts)
        assert all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in ids.elts)
        return [ast.literal_eval(item) for item in ids.elts]
    result: list[str] = []
    for value in values.elts:
        if isinstance(value, ast.Name):
            assert value.id in {'RuntimeError', 'KeyboardInterrupt'}
            result.append(value.id)
        else:
            literal = ast.literal_eval(value)
            assert literal is None or isinstance(literal, (str, int, bool))
            result.append(str(literal))
    return result


@pytest.mark.parametrize('module', _metadata.MODULES)
def test_metadata_selectors_match_source_without_import(module):
    from itertools import product

    tree = ast.parse((_metadata.ROOT / module).read_bytes())
    cases: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not any(isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name.startswith('test_') for member in node.body)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith('test_'):
            continue
        parameters = [marker for marker in reversed(node.decorator_list)
                      if isinstance(marker, ast.Call) and ast.unparse(marker.func) == 'pytest.mark.parametrize']
        if parameters:
            for combination in product(*(_literal_parameter_ids(marker) for marker in parameters)):
                cases.append(module + '::' + node.name + '[' + '-'.join(combination) + ']')
        else:
            cases.append(module + '::' + node.name)
    assert cases == _metadata.MODULE_NODES[module]
    assert len(_metadata.NODES) == len(set(_metadata.NODES)) == 42


def test_module_without_bulk_remains_exactly_three_plain_controls():
    source = Path(os.environ.get('OWNED_ORCHESTRATION_MODULE_SOURCE', str(_orchestration.ROOT / _orchestration.MODULE)))
    tree = ast.parse(source.read_bytes())
    cases = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_')]
    assert [_orchestration.MODULE + '::' + node.name for node in cases] == _orchestration.OWNERS[:3]
    assert not any(isinstance(node, ast.ClassDef) and node.name.startswith('Test') for node in tree.body)
    assert not any('parametrize' in ast.unparse(decorator) for case in cases for decorator in case.decorator_list)


def test_shared_worker_routes_exclude_witness_module_and_retain_reports():
    for workflow in ("tests.yml", "nightly_shuffled.yml"):
        steps = _witness._steps(workflow)
        bulk, = (step for step in steps if step.get("id") == "fast_tests" or
                 step["name"].startswith("Shuffled default-tier tests"))
        assert "--deselect=" + _witness.MODULE in bulk["run"]
        if workflow == "nightly_shuffled.yml":
            assert bulk["run"].count("--deselect=" + _witness.FUZZ_NODE) == 1
        if workflow == "tests.yml":
            assert '"${witness_deselect[@]}" $TEST_FILES' in bulk["run"]
        upload, = (step for step in steps if step["name"] == "Upload process-isolated witness reader results")
        assert upload["with"]["if-no-files-found"] == "error"
        assert "pytest-witness-fresh-*.xml" in upload["with"]["path"]
        assert "pytest-witness-fresh-pids.txt" in upload["with"]["path"]
    nightly = _witness._steps("nightly_shuffled.yml")
    census, = (step for step in nightly if step["name"].startswith("Check default-tier skip count"))
    assert 'for index in {0..9}' in census["run"]
    assert 'pytest-witness-fresh-${index}.xml' in census["run"]


def test_provider_precedes_python_and_reports_are_retained() -> None:
    steps = _sandbox._steps()
    provider = [index for index, step in enumerate(steps) if step.get("uses") == "./.github/actions/ci-safe-temp"]
    assert provider == [1]
    assert steps[1]["if"] == "runner.os == 'Linux'"
    assert "env" not in steps[1]
    upload = next(step for step in steps if step.get("name") == "Upload specialty test results")
    paths = upload["with"]["path"].splitlines()
    for name in ("pytest-sandbox-disabled.xml", "pytest-sandbox-disabled.pid", "guards-sandbox-disabled.json",
                 "pytest-sandbox-fd.xml", "pytest-sandbox-fd.pid", "guards-sandbox-fd.json"):
        assert paths.count("${{ runner.temp }}/" + name) == 1
    assert upload["if"] == "always()"


def test_fd_source_roster_and_original_skip_remain_literal() -> None:
    module = _sandbox.FD_CLASS.split("::")[0]
    tree = ast.parse((_sandbox.ROOT / module).read_bytes())
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "TestFdIsolation")
    methods = [node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    assert [_sandbox.FD_CLASS + "::" + node.name for node in methods] == _sandbox.FD_NODES
    assert len(_sandbox.FD_NODES) == len(set(_sandbox.FD_NODES)) == 9
    assert not any(isinstance(marker, ast.Call) and ast.unparse(marker.func) == "pytest.mark.parametrize"
                   for method in methods for marker in method.decorator_list)
    socketpair = next(node for node in methods if node.name == "test_pass_fds_own_socketpair_half_accepted")
    conditions = [node for node in ast.walk(socketpair) if isinstance(node, ast.If)
                  and ast.unparse(node.test) == "not hasattr(_socket, 'SO_PEERCRED')"]
    assert len(conditions) == 1
    assert ast.unparse(conditions[0].body[0]) == "self.skipTest('SO_PEERCRED unavailable on this platform')"
