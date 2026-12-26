"""Owned fake-child controls for the direct loader workflow partition."""

from unittest.mock import patch as _import_path_patch
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
with _import_path_patch.object(sys, "path", [str(ROOT / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as SOURCE
if SOURCE.__file__ is None or Path(SOURCE.__file__).resolve() != (ROOT / '.github/scripts/ci_workflow_yaml.py').resolve():
    raise ImportError('workflow source reader belongs to a different checkout')
MODULE = 'core/llm/tests/test_direct_loader_perm_gate.py'
NODES = ['core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_refuses_world_readable_keyed', 'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_group_readable_also_refuses', 'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_env_loads_with_warning', 'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_requires_exact_one', 'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_keyless_loose_only_warns', 'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_symlink_to_loose_target_refuses', 'core/llm/tests/test_direct_loader_perm_gate.py::test_compose_hole_closed_both_loaders_refuse']
WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_LOADER_NODES'])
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
    owners = [s for s in steps if s.get('id') == 'direct_loader_fresh_tests']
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
    env = dict(os.environ)
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':MODULE if selected else 'core/owned_unrelated.py', 'GITHUB_OUTPUT':str(output), 'OWNED_LOADER_NODES':json.dumps(NODES), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_LOADER_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'selected':selected,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-direct-loader-fresh-pids.txt').read_text() if (reports / 'pytest-direct-loader-fresh-pids.txt').exists() else None},indent=2))
    return result, calls, reports, output


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
def test_fresh_children_attempt_all_and_validate_reports(tmp_path, filename, job, mode):
    result, calls, reports, _ = _run(tmp_path, filename, job, mode)
    assert (result.returncode == 0) == (mode == 'success'), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert [c['node'] for c in calls] == NODES
    pids = [str(c['pid']) for c in calls]
    assert len(set(pids)) == len(NODES)
    assert (reports / 'pytest-direct-loader-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default markers'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/direct-loader-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-direct-loader-fresh-{index}.xml')
    if mode == 'success':
        for index, node in enumerate(NODES):
            cases = list(ET.parse(reports / f'pytest-direct-loader-fresh-{index}.xml').getroot().iter('testcase'))
            assert len(cases) == 1 and cases[0].get('name') == node.split('::')[1]


def test_unaffected_fast_batch_does_not_launch_loader(tmp_path):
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
    assert MODULE + '::test_direct_loader_private_file_loads_silently' not in bulk['run']
    assert MODULE + '::test_direct_loader_private_file_loads_silently' not in NODES
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated direct loader results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-direct-loader-fresh-*.xml','${{ runner.temp }}/pytest-direct-loader-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..6}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-direct-loader-fresh-${index}.xml")\ndone' in census


def test_loader_selector_contract_matches_original_source():
    tree = ast.parse((ROOT / MODULE).read_bytes())
    cases = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith('test_'):
            continue
        if node.name == 'test_direct_loader_private_file_loads_silently':
            continue
        assert len(node.decorator_list) == 1
        marker = node.decorator_list[0]
        assert isinstance(marker, ast.Name) and marker.id == '_perm_bits'
        cases.append(MODULE + '::' + node.name)
    marker_values = [node.value for node in tree.body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == '_perm_bits'
                             for target in node.targets)]
    assert len(marker_values) == 1
    marker = marker_values[0]
    assert isinstance(marker, ast.Call) and ast.unparse(marker.func) == 'pytest.mark.skipif'
    assert len(marker.args) == 1
    assert ast.dump(marker.args[0]) == ast.dump(ast.parse('sys.platform == "win32"', mode='eval').body)
    assert cases == NODES and len(NODES) == 7
