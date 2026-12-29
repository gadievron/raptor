"""Exercise the Fast and Nightly subprocesses for metadata capacity and direct loaders."""

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch as _import_path_patch
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
with _import_path_patch.object(sys, "path", [str(ROOT / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as SOURCE
if SOURCE.__file__ is None or Path(SOURCE.__file__).resolve() != (ROOT / '.github/scripts/ci_workflow_yaml.py').resolve():
    raise ImportError('workflow source reader belongs to a different checkout')

WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
CAPACITY_MODULE = 'core/security/tests/test_process_metadata_live_capacity.py'
CAPACITY_NODES = [
    CAPACITY_MODULE + '::test_repeated_closed_metadata_does_not_exhaust_process_capacity',
    CAPACITY_MODULE + '::test_token_remains_owned_until_successful_original_close_finishes',
    CAPACITY_MODULE + '::test_foreign_thread_cannot_reclaim_original_consumer_token',
    CAPACITY_MODULE + '::test_lexical_material_scope_keeps_existing_record_history',
    CAPACITY_MODULE + '::test_uncertain_close_is_never_reclaimed_or_reopened[OSError]',
    CAPACITY_MODULE + '::test_uncertain_close_is_never_reclaimed_or_reopened[KeyboardInterrupt]',
]
LOADER_MODULE = 'core/llm/tests/test_direct_loader_perm_gate.py'
LOADER_NODES = [
    LOADER_MODULE + '::test_direct_loader_refuses_world_readable_keyed',
    LOADER_MODULE + '::test_direct_loader_group_readable_also_refuses',
    LOADER_MODULE + '::test_direct_loader_override_env_loads_with_warning',
    LOADER_MODULE + '::test_direct_loader_override_requires_exact_one',
    LOADER_MODULE + '::test_direct_loader_keyless_loose_only_warns',
    LOADER_MODULE + '::test_direct_loader_symlink_to_loose_target_refuses',
    LOADER_MODULE + '::test_compose_hole_closed_both_loaders_refuse',
]

FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['__NODE_VARIABLE__'])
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


def _step_body(filename, job, step_id):
    steps = _steps(filename, job)
    owners = [s for s in steps if s.get('id') == step_id]
    assert len(owners) == 1
    return owners[0]['run'].replace('${{ github.run_id }}', '101').replace('${{ matrix.iteration }}', '2')


def _write_interpreter(venv, nodes_key):
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin/activate').write_text('')
    binary = venv / 'bin/python'
    binary.write_text('#!' + sys.executable + '\n' + FAKE.replace('__NODE_VARIABLE__', nodes_key))
    binary.chmod(0o700)
    return binary


def _save_evidence(evidence, ledger, reports, filename, mode, selected, result, calls):
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({
        'workflow': filename,
        'mode': mode,
        'selected': selected,
        'exit': result.returncode,
        'calls': calls,
        'stdout': result.stdout,
        'stderr': result.stderr,
        'reports': {p.name: p.read_text() for p in reports.glob('*.xml')},
        'ledger': ledger.read_text() if ledger.exists() else None,
    }, indent=2))


def _run(tmp_path, filename, job, mode='success', selected=True):
    body = _step_body(filename, job, 'metadata_capacity_fresh_tests')
    script = tmp_path / 'actual.sh'
    script.write_text(body)
    venv = tmp_path / 'venv'
    binary = _write_interpreter(venv, 'OWNED_CAPACITY_NODES')
    reports = tmp_path / 'reports'
    reports.mkdir()
    log = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    env = dict(os.environ)
    env.update({
        'PATH': str(binary.parent) + os.pathsep + env['PATH'],
        'VENV_PATH': str(venv),
        'RUNNER_TEMP': str(reports),
        'TEST_FILES': CAPACITY_MODULE if selected else 'core/owned_unrelated.py',
        'GITHUB_OUTPUT': str(output),
        'OWNED_CAPACITY_NODES': json.dumps(CAPACITY_NODES),
        'OWNED_MODE': mode,
        'OWNED_LOG': str(log),
    })
    result = subprocess.run(
        ['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)],
        cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10,
    )
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_CAPACITY_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    _save_evidence(evidence, reports / 'pytest-metadata-capacity-fresh-pids.txt', reports,
                   filename, mode, selected, result, calls)
    return result, calls, reports, output


def _run_loader(tmp_path, filename, job, mode='success', selected=True):
    body = _step_body(filename, job, 'direct_loader_fresh_tests')
    script = tmp_path / 'actual.sh'
    script.write_text(body)
    venv = tmp_path / 'venv'
    binary = _write_interpreter(venv, 'OWNED_LOADER_NODES')
    reports = tmp_path / 'reports'
    reports.mkdir()
    log = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    env = dict(os.environ)
    env.update({
        'PATH': str(binary.parent) + os.pathsep + env['PATH'],
        'VENV_PATH': str(venv),
        'RUNNER_TEMP': str(reports),
        'TEST_FILES': LOADER_MODULE if selected else 'core/owned_unrelated.py',
        'GITHUB_OUTPUT': str(output),
        'OWNED_LOADER_NODES': json.dumps(LOADER_NODES),
        'OWNED_MODE': mode,
        'OWNED_LOG': str(log),
    })
    result = subprocess.run(
        ['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)],
        cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10,
    )
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_LOADER_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    _save_evidence(evidence, reports / 'pytest-direct-loader-fresh-pids.txt', reports,
                   filename, mode, selected, result, calls)
    return result, calls, reports, output


def _assert_reports(result, calls, reports, filename, mode, nodes, partition):
    assert (result.returncode == 0) == (mode == 'success'), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert [c['node'] for c in calls] == nodes
    pids = [str(c['pid']) for c in calls]
    assert len(set(pids)) == len(nodes)
    assert (reports / f'pytest-{partition}-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default markers'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/{partition}-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-{partition}-fresh-{index}.xml')
    if mode == 'success':
        for index, node in enumerate(nodes):
            cases = list(ET.parse(reports / f'pytest-{partition}-fresh-{index}.xml').getroot().iter('testcase'))
            assert len(cases) == 1 and cases[0].get('name') == node.split('::')[1]


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
def test_fresh_children_attempt_all_and_validate_reports(tmp_path, filename, job, mode):
    result, calls, reports, _ = _run(tmp_path, filename, job, mode)
    _assert_reports(result, calls, reports, filename, mode, CAPACITY_NODES, 'metadata-capacity')


def test_unaffected_fast_batch_does_not_launch_capacity(tmp_path):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], selected=False)
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
def test_fresh_children_attempt_all_and_validate_reports_for_loader(tmp_path, filename, job, mode):
    result, calls, reports, _ = _run_loader(tmp_path, filename, job, mode)
    _assert_reports(result, calls, reports, filename, mode, LOADER_NODES, 'direct-loader')


def test_unaffected_fast_batch_does_not_launch_loader(tmp_path):
    result, calls, reports, output = _run_loader(tmp_path, *WORKFLOWS[0], selected=False)
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []
