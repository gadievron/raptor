"""Check Fast and Nightly bulk selection, uploaded reports and workflow input refresh."""

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_here = Path(__file__).resolve().parent
with (
    fresh_module_tree('test_original_route_process_isolation'),
    patch.object(sys, 'path', [str(_here), *sys.path]),
):
    import test_original_route_process_isolation as _controls

_expected = _here / 'test_original_route_process_isolation.py'
if (_controls.__file__ is None or Path(_controls.__file__).resolve() != _expected
        or _controls.__spec__ is None or _controls.__spec__.loader is None
        or _controls.__spec__.origin is None
        or Path(_controls.__spec__.origin).resolve() != _expected):
    raise ImportError('Partition process controls belong to a different source tree')

WORKFLOWS = _controls.WORKFLOWS
MODULE = _controls.MODULE
NODES = _controls.NODES
MODELS_MODULE = _controls.MODELS_MODULE
MODELS_NODES = _controls.MODELS_NODES
AUDIT_MODULE = _controls.AUDIT_MODULE
AUDIT_NODES = _controls.AUDIT_NODES
SOURCE = _controls.SOURCE
_steps = _controls._steps


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_module_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    assert bulk['run'].count('"--deselect=' + MODULE + '"') == 1
    assert not any('--deselect=' + node in bulk['run'] for node in NODES)
    uploads = [s for s in steps if s.get('name') == 'Upload isolated original-route control results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-native-route-controls.xml','${{ runner.temp }}/pytest-native-route-controls-pid.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert census.count('junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-native-route-controls.xml")') == 1


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in MODELS_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + MODELS_MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated models configuration results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-models-config-fresh-*.xml','${{ runner.temp }}/pytest-models-config-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..1}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-models-config-fresh-${index}.xml")\ndone' in census


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports_for_audit(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in AUDIT_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + AUDIT_MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated audit verification results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-dark-verify-fresh-*.xml','${{ runner.temp }}/pytest-dark-verify-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..20}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-dark-verify-fresh-${index}.xml")\ndone' in census


def test_steps_refresh_checkout_inputs_without_sharing_mutations(tmp_path, monkeypatch):
    monkeypatch.setitem(vars(_controls), 'ROOT', tmp_path)
    workflow = tmp_path / '.github/workflows/owned.yml'
    include = tmp_path / '.github/scripts/fast_unit_deselections.sh'
    workflow.parent.mkdir(parents=True)
    include.parent.mkdir(parents=True)
    text = (
        'jobs:\n  owned:\n    steps:\n      - env: {LABEL: first}\n'
        '        run: |\n          source .github/scripts/fast_unit_deselections.sh\n'
    )
    workflow.write_text(text)
    include.write_text('first_deselect=()\n')
    step, = _steps('owned.yml', 'owned')
    assert step['run'] == 'first_deselect=()\n'
    step['env']['LABEL'] = 'mutated'

    include.write_text('next_deselect=()\n')
    refreshed, = _steps('owned.yml', 'owned')
    assert refreshed['env']['LABEL'] == 'first'
    assert refreshed['run'] == 'next_deselect=()\n'
    workflow.write_text(text.replace('first', 'second'))
    assert _steps('owned.yml', 'owned')[0]['env']['LABEL'] == 'second'

    include.write_text('invalid declaration\n')
    with pytest.raises(SOURCE.SourceError):
        _steps('owned.yml', 'owned')
