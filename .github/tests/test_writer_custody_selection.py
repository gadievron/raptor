"""Check the workflow selection and reports for orchestration and witness writers."""

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_here = Path(__file__).resolve().parent
with (
    fresh_module_tree('test_orchestration_owner_process_isolation'),
    patch.object(sys, 'path', [str(_here), *sys.path]),
):
    import test_orchestration_owner_process_isolation as _controls

_expected = _here / 'test_orchestration_owner_process_isolation.py'
if (_controls.__file__ is None or Path(_controls.__file__).resolve() != _expected
        or _controls.__spec__ is None or _controls.__spec__.loader is None
        or _controls.__spec__.origin is None
        or Path(_controls.__spec__.origin).resolve() != _expected):
    raise ImportError('Writer process controls belong to a different source tree')

ROOT = _controls.ROOT
WORKFLOWS = _controls.WORKFLOWS
ORCHESTRATION_MODULE = _controls.ORCHESTRATION_MODULE
ORCHESTRATION_NODES = _controls.ORCHESTRATION_NODES
WRITER_MODULE = _controls.WRITER_MODULE
WRITER_NODES = _controls.WRITER_NODES
SOURCE = _controls.SOURCE
_steps = _controls._steps


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in ORCHESTRATION_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + ORCHESTRATION_MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated orchestration metadata ownership results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-orchestration-owner-fresh-*.xml','${{ runner.temp }}/pytest-orchestration-owner-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..3}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-orchestration-owner-fresh-${index}.xml")\ndone' in census


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports_for_writer(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in WRITER_NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + WRITER_MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated witness writer custody results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-witness-writer-fresh-*.xml','${{ runner.temp }}/pytest-witness-writer-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..3}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-witness-writer-fresh-${index}.xml")\ndone' in census


def test_reusable_tier_routes_exact_worker_without_empty_bulk():
    jobs = SOURCE.load_mapping((ROOT / '.github/workflows/_tier.yml').read_text())['jobs']
    for branch in ('image', 'runner'):
        steps = jobs[branch]['steps']
        body = next(step['run'] for step in steps if step.get('id') == 'test_profiles')
        roster = body.split('orchestration_owner_nodes="', 1)[1].split('"', 1)[0].splitlines()
        assert [node.strip() for node in roster] == ORCHESTRATION_NODES
        nonbulk = next(line for line in body.splitlines() if 'test_owned_frame_metadata_refuses_incoming_registration_failure"|' in line)
        assert '"' + ORCHESTRATION_NODES[-1] + '"' in nonbulk
        assert '"core/orchestration/tests/test_reachability_prepass.py"' not in nonbulk
        assert '\n'.join(str(step.get('run', '')) for step in steps).count('pytest-orchestration-owner-fresh-4.xml') == 4
        uploads = '\n'.join(str(step.get('with', {}).get('path', '')) for step in steps)
        assert 'pytest-orchestration-owner-fresh-4.xml' in uploads
