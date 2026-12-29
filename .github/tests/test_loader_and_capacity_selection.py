"""Check the selection, upload and original test contracts for two workflow partitions."""

import ast
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

# Read the exact rosters used by the simulations without borrowing or
# replacing the test module that pytest may already have collected.
_here = Path(__file__).resolve().parent
with (
    fresh_module_tree('test_metadata_capacity_process_isolation'),
    patch.object(sys, 'path', [str(_here), *sys.path]),
):
    import test_metadata_capacity_process_isolation as _controls

_expected = _here / 'test_metadata_capacity_process_isolation.py'
if (_controls.__file__ is None or Path(_controls.__file__).resolve() != _expected
        or _controls.__spec__ is None or _controls.__spec__.loader is None
        or _controls.__spec__.origin is None
        or Path(_controls.__spec__.origin).resolve() != _expected):
    raise ImportError('Partition controls belong to a different source tree')

ROOT = _controls.ROOT
WORKFLOWS = _controls.WORKFLOWS
CAPACITY_MODULE = _controls.CAPACITY_MODULE
CAPACITY_NODES = _controls.CAPACITY_NODES
LOADER_MODULE = _controls.LOADER_MODULE
LOADER_NODES = _controls.LOADER_NODES
_steps = _controls._steps


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in CAPACITY_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + CAPACITY_MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated metadata capacity results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-metadata-capacity-fresh-*.xml','${{ runner.temp }}/pytest-metadata-capacity-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..5}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-metadata-capacity-fresh-${index}.xml")\ndone' in census


def test_capacity_selector_contract_matches_original_source():
    source = ROOT / CAPACITY_MODULE
    cases = []
    for node in ast.parse(source.read_bytes()).body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith('test_'):
            continue
        if not node.decorator_list:
            cases.append(CAPACITY_MODULE + '::' + node.name)
            continue
        assert len(node.decorator_list) == 1
        decorator = node.decorator_list[0]
        assert isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
        assert decorator.func.attr == 'parametrize' and len(decorator.args) == 2
        assert ast.literal_eval(decorator.args[0]) == 'error_type'
        values = decorator.args[1]
        assert isinstance(values, ast.List) and all(isinstance(value, ast.Name) for value in values.elts)
        ids = [value.id for value in values.elts if isinstance(value, ast.Name)]
        assert ids == ['OSError', 'KeyboardInterrupt']
        cases.extend(CAPACITY_MODULE + '::' + node.name + '[' + value + ']' for value in ids)
    assert cases == CAPACITY_NODES and len(CAPACITY_NODES) == 6


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports_for_loader(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in LOADER_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + LOADER_MODULE + '"' not in bulk['run']
    assert LOADER_MODULE + '::test_direct_loader_private_file_loads_silently' not in bulk['run']
    assert LOADER_MODULE + '::test_direct_loader_private_file_loads_silently' not in LOADER_NODES
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated direct loader results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-direct-loader-fresh-*.xml','${{ runner.temp }}/pytest-direct-loader-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..6}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-direct-loader-fresh-${index}.xml")\ndone' in census


def test_loader_selector_contract_matches_original_source():
    tree = ast.parse((ROOT / LOADER_MODULE).read_bytes())
    cases = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith('test_'):
            continue
        if node.name == 'test_direct_loader_private_file_loads_silently':
            continue
        assert sorted(ast.unparse(marker) for marker in node.decorator_list) == [
            '_perm_bits', 'pytest.mark.fresh_process']
        cases.append(LOADER_MODULE + '::' + node.name)
    marker_values = [node.value for node in tree.body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == '_perm_bits'
                             for target in node.targets)]
    assert len(marker_values) == 1
    marker = marker_values[0]
    assert isinstance(marker, ast.Call) and ast.unparse(marker.func) == 'pytest.mark.skipif'
    assert len(marker.args) == 1
    assert ast.dump(marker.args[0]) == ast.dump(ast.parse('sys.platform == "win32"', mode='eval').body)
    assert cases == LOADER_NODES and len(LOADER_NODES) == 7
