"""Simulate per-case and whole-module process isolation in Fast and Nightly CI."""

from copy import deepcopy
from functools import lru_cache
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

MODULE = 'core/security/tests/test_original_native_route_controls.py'
NODES = ['core/security/tests/test_original_native_route_controls.py::test_alias_globals_do_not_consume_binding_and_incomplete_selection_refuses', 'core/security/tests/test_original_native_route_controls.py::test_unowned_captured_native_reference_keeps_original_input_path', 'core/security/tests/test_original_native_route_controls.py::test_original_origin_predicate_fault_is_terminal_before_inputs[ordinary]', 'core/security/tests/test_original_native_route_controls.py::test_original_origin_predicate_fault_is_terminal_before_inputs[budget]', 'core/security/tests/test_original_native_route_controls.py::test_original_origin_predicate_fault_is_terminal_before_inputs[interrupt]', 'core/security/tests/test_original_native_route_controls.py::test_error_selection_never_truth_tests_original_exception[none]', 'core/security/tests/test_original_native_route_controls.py::test_error_selection_never_truth_tests_original_exception[ordinary]', 'core/security/tests/test_original_native_route_controls.py::test_error_selection_never_truth_tests_original_exception[budget]', 'core/security/tests/test_original_native_route_controls.py::test_error_selection_never_truth_tests_original_exception[interrupt]', 'core/security/tests/test_original_native_route_controls.py::test_error_selection_preserves_protected_primary_and_first_cleanup']
WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_ROUTE_NODES'])
assert nodes[0].split('::')[0] in args
mode = os.environ['OWNED_MODE']
with open(os.environ['OWNED_LOG'], 'a') as log:
    log.write(json.dumps({'pid':os.getpid(),'ppid':os.getppid(),'args':args,'guard':os.environ.get('RAPTOR_MAX_TEST_SECONDS'),'session':os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),'seed':os.environ.get('RAPTOR_RANDOMISE_TESTS')}) + '\n')
if mode == 'reused-pid':
    (Path(os.environ['RUNNER_TEMP']) / 'pytest-pristine-entry-pid.txt').write_text(str(os.getpid()) + '\n')
report = next(a.split('=',1)[1] for a in args if a.startswith('--junitxml='))
if mode != 'missing':
    root = ET.Element('testsuite')
    if mode != 'zero':
        for index,node in enumerate(nodes):
            module,name = node.split('::')
            case = ET.SubElement(root,'testcase',{'classname':module.removesuffix('.py').replace('/','.'),'name':'wrong' if mode=='wrong' and index==0 else name})
            if index==0 and mode in {'skipped','failure','error'}:
                ET.SubElement(case,mode)
        if mode == 'duplicate':
            ET.SubElement(root,'testcase',dict(case.attrib))
        if mode == 'extra':
            ET.SubElement(root,'testcase',{'classname':'owned.unrelated','name':'test_extra'})
    ET.ElementTree(root).write(report,encoding='unicode')
raise SystemExit(7 if mode=='nonzero' else 5 if mode=='status5' else 1 if mode in {'failure','error'} else 0)
'''


MODELS_MODULE = 'core/security/tests/test_normal_models_configuration_input.py'
MODELS_NODES = ['core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[missing]', 'core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[present]']
MODELS_FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_MODELS_NODES'])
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


@lru_cache(maxsize=2)
def _decoded_steps(text, job):
    return SOURCE.load_mapping(text)['jobs'][job]['steps']


def _steps(filename, job):
    # Re-read checkout inputs on every call. Only decoded YAML is shared.
    text = (ROOT / '.github/workflows' / filename).read_text()
    items = deepcopy(_decoded_steps(text, job))
    for item in items:
        if 'run' in item:
            item['run'] = SOURCE.bulk_selection_source(ROOT, item['run'])
    return items


def _step_body(filename, job, step_id):
    steps = _steps(filename, job)
    owners = [s for s in steps if s.get('id') == step_id]
    assert len(owners) == 1
    return owners[0]['run'].replace('${{ github.run_id }}', '101').replace('${{ matrix.iteration }}', '2')


def _write_interpreter(venv, program):
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin/activate').write_text('')
    binary = venv / 'bin/python'
    binary.write_text('#!' + sys.executable + '\n' + program)
    binary.chmod(0o700)
    return binary


def _run(tmp_path, filename, job, mode='success', selected=True):
    body = _step_body(filename, job, 'native_route_controls')
    script = tmp_path / 'actual.sh'
    script.write_text(body)
    venv = tmp_path / 'venv'
    binary = _write_interpreter(venv, FAKE)
    reports = tmp_path / 'reports'
    reports.mkdir()
    log = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    env = dict(os.environ)
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':MODULE if selected else 'core/owned_unrelated.py', 'GITHUB_OUTPUT':str(output), 'OWNED_ROUTE_NODES':json.dumps(NODES), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_ROUTE_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'selected':selected,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-native-route-controls-pid.txt').read_text() if (reports / 'pytest-native-route-controls-pid.txt').exists() else None},indent=2))
    return result, calls, reports, output


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','extra','nonzero','status5','reused-pid'])
def test_original_module_one_child_and_report_contract(tmp_path, filename, job, mode):
    result, calls, reports, output = _run(tmp_path, filename, job, mode)
    assert (result.returncode == 0) == (mode == 'success'), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert len(calls) == 1
    call = calls[0]
    assert call['pid'] > 0 and call['pid'] != call['ppid']
    assert (reports / 'pytest-native-route-controls-pid.txt').read_text().splitlines() == [str(call['pid'])]
    assert call['guard'] == '10' and call['session'] == '300'
    assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
    args = call['args']
    assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
    assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
    assert '-m' not in args[2:]
    assert args.count(MODULE) == 1 and not any('::' in arg for arg in args)
    assert args[args.index('--llm-tripwire-dir')+1] == str(reports / 'llm-tripwire/native-route-controls')
    assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
    assert args[-1] == '--junitxml=' + str(reports / 'pytest-native-route-controls.xml')
    assert output.read_text() == 'selected=true\n'
    if mode == 'success':
        cases = list(ET.parse(reports / 'pytest-native-route-controls.xml').getroot().iter('testcase'))
        assert [(case.get('classname'),case.get('name')) for case in cases] == [(node.split('::')[0].removesuffix('.py').replace('/','.'),node.split('::')[1]) for node in NODES]
    if mode == 'reused-pid':
        assert (reports / 'pytest-pristine-entry-pid.txt').read_text() == str(call['pid']) + '\n'


def test_unaffected_fast_batch_does_not_launch_original_module(tmp_path):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], selected=False)
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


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


def _run_models(tmp_path, filename, job, mode='success', selected=True):
    body = _step_body(filename, job, 'models_config_fresh_tests')
    script = tmp_path / 'actual.sh'
    script.write_text(body)
    venv = tmp_path / 'venv'
    binary = _write_interpreter(venv, MODELS_FAKE)
    reports = tmp_path / 'reports'
    reports.mkdir()
    log = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    env = dict(os.environ)
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':MODELS_MODULE if selected else 'core/owned_unrelated.py', 'GITHUB_OUTPUT':str(output), 'OWNED_MODELS_NODES':json.dumps(MODELS_NODES), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_MODELS_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'selected':selected,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-models-config-fresh-pids.txt').read_text() if (reports / 'pytest-models-config-fresh-pids.txt').exists() else None},indent=2))
    return result, calls, reports, output


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
def test_two_fresh_children_attempt_all_and_validate_reports(tmp_path, filename, job, mode):
    result, calls, reports, _ = _run_models(tmp_path, filename, job, mode)
    assert (result.returncode == 0) == (mode == 'success'), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert [c['node'] for c in calls] == MODELS_NODES
    pids = [str(c['pid']) for c in calls]
    assert len(set(pids)) == 2
    assert (reports / 'pytest-models-config-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default markers'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/models-config-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-models-config-fresh-{index}.xml')
    if mode == 'success':
        for index, node in enumerate(MODELS_NODES):
            cases = list(ET.parse(reports / f'pytest-models-config-fresh-{index}.xml').getroot().iter('testcase'))
            assert len(cases) == 1 and cases[0].get('name') == node.split('::')[1]


def test_unaffected_fast_batch_does_not_launch_models(tmp_path):
    result, calls, reports, output = _run_models(tmp_path, *WORKFLOWS[0], selected=False)
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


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


def test_steps_refresh_checkout_inputs_without_sharing_mutations(tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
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
