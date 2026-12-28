"""Execute owned workflow shell with fake pytest DATA, never product cases."""

import ast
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
NODE = 'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_refuses_incoming_registration_failure'
MODULE = NODE.split('::')[0]
OTHER = 'core/orchestration/tests/test_owned_other.py'
OWNERS = ['core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_refuses_incoming_registration_failure', 'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_leaves_prior_owner_untouched', 'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_retires_own_scope_and_preserves_interrupt']
OWNERS.append('core/orchestration/tests/test_reachability_prepass.py::test_mark_unreachable_concurrent_writer_markers_survive')
PRIOR_SAGE_NODES = ['core/sage/tests/test_rowmac.py::TestKeyLifecycle::test_key_replacement_fails_old_tokens', 'core/sage/tests/test_rowmac_key_guard.py::TestHealthyKey::test_0600_key_mints_and_verifies', 'core/sage/tests/test_rowmac_key_guard.py::TestHealthyKey::test_absent_key_is_created_and_usable', 'core/sage/tests/test_rowmac_key_guard.py::TestShortReadDelivery::test_truncated_key_reads_exact_length', 'core/sage/tests/test_rowmac_key_guard.py::TestShortReadDelivery::test_chunked_read_loads_full_key', 'core/sage/tests/test_rowmac.py::TestKeyLifecycle::test_concurrent_first_create_converges_on_one_key', 'core/sage/tests/test_rowmac.py::TestKeyLifecycle::test_key_deletion_demotes_without_error', 'core/sage/tests/test_rowmac.py::TestKeyLifecycle::test_verify_never_raises_when_key_dir_unusable', 'core/sage/tests/test_sage_hooks.py::TestRecallConceptsForStudy::test_handles_partial_errors', 'core/sage/tests/test_sage_hooks.py::TestRecallConceptsForStudy::test_returns_per_identifier']
FLOOR = 'packages/codeql/tests/test_traced_build_floor.py::test_real_denied_kernel_refuses_before_buildless_retry'
WITNESS = 'packages/llm_analysis/tests/test_witness_adapter.py::test_round_trip_through_witness_store'
FUZZ_WITNESS = 'packages/fuzzing/tests/test_witness_adapter.py::test_round_trip_through_witness_store'
SCRIPTS = ROOT / ".github/scripts"
with fresh_module_tree("ci_workflow_yaml"), patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import ci_workflow_yaml as YAML_SOURCE

SPEC = YAML_SOURCE.__spec__
assert SPEC is not None and SPEC.loader is not None
EXPECTED_READER = (SCRIPTS / "ci_workflow_yaml.py").resolve()
if YAML_SOURCE.__file__ is None or Path(YAML_SOURCE.__file__).resolve() != EXPECTED_READER:
    raise ImportError("Workflow reader belongs to a different checkout")
if SPEC.origin is None or Path(SPEC.origin).resolve() != EXPECTED_READER:
    raise ImportError("Workflow reader has a foreign import origin")

FAKE_PYTHON = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
if args[:2] != ['-m', 'pytest']:
    raise SystemExit('unexpected owned command')
owners = json.loads(os.environ['OWNED_ORCHESTRATION_NODES'])
known = owners + json.loads(os.environ['OWNED_PRIOR_SAGE_NODES']) + [os.environ['OWNED_SECOND_NODE'], os.environ['OWNED_FUZZ_NODE'], os.environ['OWNED_FLOOR_NODE']]
node = next((n for n in known if n in args and '--deselect=' + n not in args), None)
kind = 'orchestration' if node in owners else 'other-fresh' if node else 'bulk'
with open(os.environ['OWNED_CALL_LOG'], 'a') as log:
    log.write(json.dumps({'kind':kind,'node':node,'pid':os.getpid(),'ppid':os.getppid(),'args':args,'guard':os.environ.get('RAPTOR_MAX_TEST_SECONDS'),'addopts':os.environ.get('PYTEST_ADDOPTS'),'session':os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),'seed':os.environ.get('RAPTOR_RANDOMISE_TESTS')}) + '\n')
mode = os.environ['OWNED_FRESH_MODE'] if node == os.environ['OWNED_FAULT_NODE'] else 'success'
status = 1 if mode in {'failure','error'} else 5 if mode == 'status5' else 7 if mode == 'nonzero' else 0
if kind == 'bulk':
    status = int(os.environ['OWNED_BULK_STATUS'])
report = next(x.split('=',1)[1] for x in args if x.startswith('--junitxml='))
if mode != 'missing':
    root = ET.Element('testsuite')
    if mode not in {'zero','status5'}:
        if node:
            module,*classes,name = node.split('::')
            classname = '.'.join([module.removesuffix('.py').replace('/','.'),*classes])
        else:
            classname,name = 'owned_bulk','test_other'
        case = ET.SubElement(root,'testcase',{'classname':'packages.llm_analysis.tests.test_witness_adapter' if mode=='wrong-class' else classname,'name':'wrong_case' if mode=='wrong' else name})
        if mode in {'failure','error','skipped'}:
            ET.SubElement(case,mode)
        if mode == 'duplicate':
            ET.SubElement(root,'testcase',dict(case.attrib))
        if mode == 'extra':
            ET.SubElement(root,'testcase',{'classname':'owned.unrelated','name':'test_extra'})
    ET.ElementTree(root).write(report,encoding='unicode')
raise SystemExit(status)
'''


def _owned_run(tmp_path, job, selection, mode='success', bulk_status=0, fault_node=NODE, inherited_session=None):
    workflow = YAML_SOURCE.load_mapping(Path(os.environ.get('OWNED_ORCHESTRATION_CANDIDATE', str(ROOT / '.github/workflows/_tier.yml'))).read_text())
    step = next(s for s in workflow['jobs'][job]['steps'] if s.get('id') == 'test_profiles')
    assert step['env']['RAPTOR_MAX_TEST_SECONDS'] == '10'
    assert step['env']['PYTEST_ADDOPTS'] == '-o faulthandler_timeout=120'
    script = tmp_path / 'actual-route.sh'
    script.write_text(step['run'], encoding='utf-8')
    tools = tmp_path / 'owned-bin'
    tools.mkdir()
    python = tools / 'python'
    python.write_text('#!' + sys.executable + '\n' + FAKE_PYTHON, encoding='utf-8')
    python.chmod(0o700)
    reports = tmp_path / 'reports'
    reports.mkdir()
    calls = tmp_path / 'calls.jsonl'
    env = dict(os.environ)
    # The owned shell must supply its budget instead of borrowing the author environment.
    env.pop("RAPTOR_MAX_SESSION_SECONDS", None)
    if inherited_session is not None:
        env["RAPTOR_MAX_SESSION_SECONDS"] = inherited_session
    env.update({
        'PATH': str(tools) + os.pathsep + env['PATH'],
        'RUNNER_TEMP': str(reports), 'TEST_PATH': selection,
        'PYTEST_EXTRA': '-n auto', 'NATIVE_PYTEST_MARKERS': '',
        'PYTEST_ADDOPTS': step['env']['PYTEST_ADDOPTS'],
        'RAPTOR_MAX_TEST_SECONDS': step['env']['RAPTOR_MAX_TEST_SECONDS'],
        'RAPTOR_RANDOMISE_TESTS': 'owned-route-data-only',
        'OWNED_PRIOR_SAGE_NODES': json.dumps(PRIOR_SAGE_NODES), 'OWNED_ORCHESTRATION_NODES': json.dumps(OWNERS), 'OWNED_FLOOR_NODE': FLOOR, 'OWNED_WITNESS_NODE': NODE, 'OWNED_SECOND_NODE': WITNESS, 'OWNED_FUZZ_NODE': FUZZ_WITNESS, 'OWNED_FAULT_NODE': fault_node, 'OWNED_CALL_LOG': str(calls),
        'OWNED_FRESH_MODE': mode, 'OWNED_BULK_STATUS': str(bulk_status),
    })
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)],
        cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10,
    )
    (tmp_path / 'stdout.log').write_text(result.stdout, encoding='utf-8')
    (tmp_path / 'stderr.log').write_text(result.stderr, encoding='utf-8')
    records = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    evidence = os.environ.get('OWNED_ROUTE_EVIDENCE')
    if evidence:
        retained = Path(evidence) / job / tmp_path.name
        retained.mkdir(parents=True, exist_ok=True)
        (retained / 'RESULT.json').write_text(json.dumps({
            'selection': selection, 'fresh_fixture_mode': mode,
            'bulk_fixture_status': bulk_status, 'actual_shell_exit': result.returncode,
            'calls': records, 'stdout': result.stdout, 'stderr': result.stderr,
            'reports': {p.name: p.read_text() for p in reports.glob('*.xml')},
            'scope': 'Owned fakepytest/report fixtures only; no product or hosted admission proof.',
        }, indent=2) + '\n', encoding='utf-8')
    return result, records, reports



@pytest.mark.parametrize('job', ['image', 'runner'])
@pytest.mark.parametrize('selection,indices,bulk,other_count', [
    (OWNERS[0], [0], False, 0), (MODULE, [0, 1, 2], False, 0),
    ('core/orchestration ' + OTHER, [0, 1, 2, 3], True, 0),
    ('core packages engine', [0, 1, 2, 3], True, len(PRIOR_SAGE_NODES) + 3),
    ('', [0, 1, 2, 3], True, len(PRIOR_SAGE_NODES) + 3),
    (OTHER, [], True, 0),
    (WITNESS + ' ' + FLOOR + ' ' + MODULE + ' ' + OTHER, [0, 1, 2], True, 2),
    (FUZZ_WITNESS, [], False, 1),
    (WITNESS, [], False, 1),
    ('packages/fuzzing/tests/test_witness_adapter.py', [], True, 1),
    ('packages/fuzzing', [], True, 1),
    (FUZZ_WITNESS + ' ' + FUZZ_WITNESS, [], False, 1),
    (WITNESS + ' ' + FUZZ_WITNESS, [], False, 2),
    (FUZZ_WITNESS + ' ' + OWNERS[0] + ' ' + OTHER, [0], True, 1),
])

@pytest.mark.parametrize('inherited_session', [None, '73'])
def test_exact_owner_cells_pid_ledger_and_remaining_bulk(tmp_path, job, selection, indices, bulk, other_count, inherited_session):
    result, calls, reports = _owned_run(tmp_path, job, selection, inherited_session=inherited_session)
    assert result.returncode == 0, result.stderr
    selected = [OWNERS[index] for index in indices]
    owners = [call for call in calls if call['kind'] == 'orchestration']
    others = [call for call in calls if call['kind'] == 'other-fresh']
    assert [call['node'] for call in owners] == selected
    assert len({call['pid'] for call in calls}) == len(calls)
    ledger = reports / 'pytest-orchestration-owner-fresh.pid'
    if selected:
        assert [row.split(' ', 1) for row in ledger.read_text().splitlines()] == [[str(call['pid']), call['node']] for call in owners]
    else:
        assert not ledger.exists()
    for ordinal, call in enumerate(owners):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['addopts'] == '-o faulthandler_timeout=120' and call['seed'] == 'owned-route-data-only'
        assert call['args'][:7] == ['-m', 'pytest', call['node'], '-n', 'auto', '-n', '0']
        assert '-m' not in call['args'][2:]
        report = next(arg.split('=', 1)[1] for arg in call['args'] if arg.startswith('--junitxml='))
        expected = 'pytest-junit.xml' if not bulk and not others and ordinal == 0 else f'pytest-orchestration-owner-fresh-{OWNERS.index(call["node"]) + 1}.xml'
        assert Path(report).name == expected
        cases = list(ET.parse(report).getroot().iter('testcase'))
        assert len(cases) == 1 and cases[0].get('name') == call['node'].split('::')[1]
        assert cases[0].get('classname') == call['node'].split('::')[0].removesuffix('.py').replace('/', '.')
    bulks = [call for call in calls if call['kind'] == 'bulk']
    assert len(bulks) == int(bulk)
    if bulk:
        for node in OWNERS:
            assert bulks[0]['args'].count('--deselect=' + node) == int(node in selected)
    assert len(others) == other_count
    for node in (WITNESS, FUZZ_WITNESS):
        selected_witness = [call for call in others if call['node'] == node]
        assert len(selected_witness) <= 1
        if selected_witness:
            assert selected_witness[0]['guard'] == '10' and selected_witness[0]['session'] == inherited_session
            assert selected_witness[0]['args'][-3:-1] == ['-n', '0']
        if bulk:
            assert bulks[0]['args'].count('--deselect=' + node) == len(selected_witness)
    expected_reports = {Path(next(arg.split('=', 1)[1] for arg in call['args'] if arg.startswith('--junitxml='))).name for call in calls}
    assert {path.name for path in reports.glob('*.xml')} == expected_reports


@pytest.mark.parametrize('job', ['image', 'runner'])
@pytest.mark.parametrize('mode', ['failure', 'error', 'skipped', 'missing', 'zero', 'wrong', 'duplicate', 'extra', 'nonzero', 'status5', 'wrong-class'])
@pytest.mark.parametrize('family', ['orchestration', 'fuzz-witness'])
def test_bad_first_owner_report_refuses_and_attempts_other_cells_and_bulk(tmp_path, job, mode, family):
    selection = MODULE if family == 'orchestration' else FUZZ_WITNESS
    result, calls, reports = _owned_run(tmp_path, job, selection + ' ' + OTHER, mode=mode, fault_node=NODE if family == 'orchestration' else FUZZ_WITNESS)
    assert result.returncode != 0
    assert [call['node'] for call in calls if call['kind'] == 'orchestration'] == (OWNERS[:3] if family == 'orchestration' else [])
    assert [call['kind'] for call in calls] == (['orchestration'] * 3 if family == 'orchestration' else ['other-fresh']) + ['bulk']
    assert (reports / 'pytest-junit.xml').exists()
    if mode in {'nonzero', 'status5'}:
        assert result.returncode == {'nonzero': 7, 'status5': 5}[mode]


@pytest.mark.parametrize('job', ['image', 'runner'])
@pytest.mark.parametrize('bulk_status', [2, 5])
def test_remaining_bulk_failure_cannot_be_hidden(tmp_path, job, bulk_status):
    result, calls, _ = _owned_run(tmp_path, job, MODULE + ' ' + OTHER, bulk_status=bulk_status)
    assert result.returncode == bulk_status
    assert [call['kind'] for call in calls] == ['orchestration'] * 3 + ['bulk']


def test_module_without_bulk_remains_exactly_three_plain_controls():
    source = Path(os.environ.get('OWNED_ORCHESTRATION_MODULE_SOURCE', str(ROOT / MODULE)))
    tree = ast.parse(source.read_bytes())
    cases = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_')]
    assert [MODULE + '::' + node.name for node in cases] == OWNERS[:3]
    assert not any(isinstance(node, ast.ClassDef) and node.name.startswith('Test') for node in tree.body)
    assert not any('parametrize' in ast.unparse(decorator) for case in cases for decorator in case.decorator_list)
