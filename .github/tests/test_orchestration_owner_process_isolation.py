"""Owned fake-child controls for the four-case orchestration metadata ownership workflow partition."""

import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github/scripts"
with fresh_module_tree("ci_workflow_yaml"), patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import ci_workflow_yaml as SOURCE

SPEC = SOURCE.__spec__
assert SPEC is not None and SPEC.loader is not None
EXPECTED_READER = (SCRIPTS / "ci_workflow_yaml.py").resolve()
if SOURCE.__file__ is None or Path(SOURCE.__file__).resolve() != EXPECTED_READER:
    raise ImportError("Workflow reader belongs to a different checkout")
if SPEC.origin is None or Path(SPEC.origin).resolve() != EXPECTED_READER:
    raise ImportError("Workflow reader has a foreign import origin")

MODULE = 'core/orchestration/tests/test_inventory_key_metadata_owner.py'
NODES = ['core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_refuses_incoming_registration_failure', 'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_leaves_prior_owner_untouched', 'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_retires_own_scope_and_preserves_interrupt']
NODES.append('core/orchestration/tests/test_reachability_prepass.py::test_mark_unreachable_concurrent_writer_markers_survive')
WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_ORCHESTRATION_NODES'])
node = next(n for n in nodes if n in args)
mode = os.environ['OWNED_MODE'] if node == nodes[0] else 'success'
with open(os.environ['OWNED_LOG'], 'a') as log:
    log.write(json.dumps({'node':node,'pid':os.getpid(),'ppid':os.getppid(),'args':args,'guard':os.environ.get('RAPTOR_MAX_TEST_SECONDS'),'session':os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),'seed':os.environ.get('RAPTOR_RANDOMISE_TESTS')}) + '\n')
report = next(a.split('=',1)[1] for a in args if a.startswith('--junitxml='))
if mode != 'missing':
    root = ET.Element('testsuite')
    if mode != 'zero':
        module, name = node.split('::')
        case = ET.SubElement(root,'testcase',{'classname':module.removesuffix('.py').replace('/','.'),'name':'wrong' if mode=='wrong' else name})
        if mode in {'skipped','failure','error'}:
            ET.SubElement(case,mode)
        if mode == 'duplicate':
            ET.SubElement(root,'testcase',dict(case.attrib))
    ET.ElementTree(root).write(report,encoding='unicode')
raise SystemExit(7 if mode=='nonzero' else 5 if mode=='status5' else 1 if mode in {'failure','error'} else 0)
'''


def _steps(filename, job):
    items = SOURCE.load_mapping((ROOT / '.github/workflows' / filename).read_text())['jobs'][job]['steps']
    for item in items:
        if 'run' in item:
            item['run'] = SOURCE.bulk_selection_source(ROOT, item['run'])
    return items


def _run(tmp_path, filename, job, mode='success', selected=True):
    steps = _steps(filename, job)
    owners = [s for s in steps if s.get('id') == 'orchestration_owner_fresh_tests']
    assert len(owners) == 1
    body = owners[0]['run'].replace('${{ github.run_id }}', '101').replace('${{ matrix.iteration }}', '2')
    script = tmp_path / 'actual.sh'
    script.write_text(body)
    venv = tmp_path / 'venv'
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin/activate').write_text('')
    binary = venv / 'bin/python'
    binary.write_text('#!' + sys.executable + '\n' + FAKE)
    binary.chmod(0o700)
    reports = tmp_path / 'reports'
    reports.mkdir()
    log = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    files = (MODULE + ' core/orchestration/tests/test_reachability_prepass.py') if selected is True else selected if isinstance(selected, str) else 'core/owned_unrelated.py'
    expected_nodes = NODES if filename.startswith('nightly') else [node for node in NODES if node.split('::')[0] in files.split()]
    env = dict(os.environ)
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':files, 'GITHUB_OUTPUT':str(output), 'OWNED_ORCHESTRATION_NODES':json.dumps(expected_nodes), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_ORCHESTRATION_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'selected':selected,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-orchestration-owner-fresh-pids.txt').read_text() if (reports / 'pytest-orchestration-owner-fresh-pids.txt').exists() else None},indent=2))
    return result, calls, reports, output


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
@pytest.mark.parametrize('selection', [True, MODULE, 'core/orchestration/tests/test_reachability_prepass.py', MODULE + ' ' + MODULE + ' core/orchestration/tests/test_reachability_prepass.py'])
def test_three_fresh_children_attempt_all_and_validate_reports(tmp_path, filename, job, mode, selection):
    result, calls, reports, _ = _run(tmp_path, filename, job, mode, selected=selection)
    files = (MODULE + ' core/orchestration/tests/test_reachability_prepass.py') if selection is True else selection
    expected_nodes = NODES if filename.startswith('nightly') else [node for node in NODES if node.split('::')[0] in files.split()]
    assert (result.returncode == 0) == (mode == 'success'), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert [c['node'] for c in calls] == expected_nodes
    pids = [str(c['pid']) for c in calls]
    assert len(set(pids)) == len(expected_nodes)
    assert (reports / 'pytest-orchestration-owner-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default markers'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/orchestration-owner-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-orchestration-owner-fresh-{index}.xml')
    if mode == 'success':
        for index, node in enumerate(expected_nodes):
            cases = list(ET.parse(reports / f'pytest-orchestration-owner-fresh-{index}.xml').getroot().iter('testcase'))
            assert len(cases) == 1 and cases[0].get('name') == node.split('::')[1]


def test_unaffected_fast_batch_does_not_launch_orchestration(tmp_path):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], selected=False)
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + MODULE + '"' not in bulk['run']
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated orchestration metadata ownership results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-orchestration-owner-fresh-*.xml','${{ runner.temp }}/pytest-orchestration-owner-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..3}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-orchestration-owner-fresh-${index}.xml")\ndone' in census


def test_reusable_tier_routes_exact_worker_without_empty_bulk():
    jobs = SOURCE.load_mapping((ROOT / '.github/workflows/_tier.yml').read_text())['jobs']
    for branch in ('image', 'runner'):
        steps = jobs[branch]['steps']
        body = next(step['run'] for step in steps if step.get('id') == 'test_profiles')
        roster = body.split('orchestration_owner_nodes="', 1)[1].split('"', 1)[0].splitlines()
        assert [node.strip() for node in roster] == NODES
        nonbulk = next(line for line in body.splitlines() if 'test_owned_frame_metadata_refuses_incoming_registration_failure"|' in line)
        assert '"' + NODES[-1] + '"' in nonbulk
        assert '"core/orchestration/tests/test_reachability_prepass.py"' not in nonbulk
        assert '\n'.join(str(step.get('run', '')) for step in steps).count('pytest-orchestration-owner-fresh-4.xml') == 4
        uploads = '\n'.join(str(step.get('with', {}).get('path', '')) for step in steps)
        assert 'pytest-orchestration-owner-fresh-4.xml' in uploads
