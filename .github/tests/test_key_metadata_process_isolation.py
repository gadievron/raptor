"""Owned fake-child controls for the key metadata workflow partition."""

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
MODULE_NODES: dict[str, list[str]] = {'core/security/tests/test_key_metadata_enrollment.py': ['core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fd_outlives_material', 'core/security/tests/test_key_metadata_enrollment.py::test_first_fstat_fault_retires_allocator_positive', 'core/security/tests/test_key_metadata_enrollment.py::test_consumed_fd_registered_before_read', 'core/security/tests/test_key_metadata_enrollment.py::test_creator_registered_before_write', 'core/security/tests/test_key_metadata_enrollment.py::test_installation_cannot_replace_material_scope', 'core/security/tests/test_key_metadata_enrollment.py::test_retained_actual_fd_checked_before_pread', 'core/security/tests/test_key_metadata_enrollment.py::test_sealed_unknown_retained_fd_never_read', 'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[key]', 'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[parent]', 'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[duplicate]', 'core/security/tests/test_key_metadata_enrollment.py::test_retained_consistency_check_inside_original_epoch', 'core/security/tests/test_key_metadata_enrollment.py::test_original_epoch_distinguishes_unrelated_borrowed_data', 'core/security/tests/test_key_metadata_enrollment.py::test_original_strict_reader_reuses_known_object_after_sealing', 'core/security/tests/test_key_metadata_enrollment.py::test_original_strict_malformed_key_does_not_attempt_creation', 'core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[RuntimeError]', 'core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[KeyboardInterrupt]', 'core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fixture_refuses_prior_sticky_failure'], 'core/security/tests/test_first_launch_current_config.py': ['core/security/tests/test_first_launch_current_config.py::test_unread_existing_current_config_enters_first_actual_epoch_without_payload', 'core/security/tests/test_first_launch_current_config.py::test_genuinely_absent_unowned_config_needs_no_metadata_allocator', 'core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[permission]', 'core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[non-enoent-file-not-found]', 'core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[420]', 'core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[432]'], 'core/security/tests/test_consumed_models_config_custody.py': ['core/security/tests/test_consumed_models_config_custody.py::test_two_actual_consumers_retain_A_after_active_path_switches_to_B', 'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-detection]', 'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-auth]', 'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-detection]', 'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-auth]', 'core/security/tests/test_consumed_models_config_custody.py::test_keyless_loose_config_keeps_read_result_but_cannot_claim_registration', 'core/security/tests/test_consumed_models_config_custody.py::test_generic_jsonc_consumption_does_not_enroll_models_objects'], 'core/security/tests/test_private_key_store.py': ['core/security/tests/test_private_key_store.py::test_unread_inventory_pins_actual_objects_without_content_reads', 'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[public]', 'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[hardlink]', 'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[symlink]', 'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[add]', 'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[remove]', 'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[replace]', 'core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[2]', 'core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[3]', 'core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[1]', 'core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[2]', 'core/security/tests/test_private_key_store.py::test_private_leaf_mode_drift_refuses_without_a_directory_change']}
MODULES = list(MODULE_NODES)
NODES = [node for nodes in MODULE_NODES.values() for node in nodes]
WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_KEY_METADATA_NODES'])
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


def _run(tmp_path, filename, job, mode='success', files=None):
    steps = _steps(filename, job)
    owners = [s for s in steps if s.get('id') == 'key_metadata_fresh_tests']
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
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':' '.join(MODULES if files is None else files), 'GITHUB_OUTPUT':str(output), 'OWNED_KEY_METADATA_NODES':json.dumps(NODES), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_KEY_METADATA_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'files':MODULES if files is None else files,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-key-metadata-fresh-pids.txt').read_text() if (reports / 'pytest-key-metadata-fresh-pids.txt').exists() else None},indent=2))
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
    assert (reports / 'pytest-key-metadata-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default markers'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/key-metadata-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-key-metadata-fresh-{index}.xml')
    if mode == 'success':
        for index, node in enumerate(NODES):
            cases = list(ET.parse(reports / f'pytest-key-metadata-fresh-{index}.xml').getroot().iter('testcase'))
            assert len(cases) == 1 and cases[0].get('name') == node.split('::')[1]


def test_unaffected_fast_batch_does_not_launch_loader(tmp_path):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], files=['core/owned_unrelated.py'])
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


@pytest.mark.parametrize('filename,job', WORKFLOWS)
def test_bulk_exact_deselection_and_retained_reports(filename, job):
    steps = _steps(filename, job)
    bulk = next(s for s in steps if ('Run unit tests (batch' in s.get('name','') if filename=='tests.yml' else s.get('name','').startswith('Shuffled default-tier tests')))
    for node in NODES:
        assert bulk['run'].count('"--deselect=' + node + '"') == 1
    assert '"--deselect=' + MODULES[0] + '"' not in bulk['run']
    for module in MODULES:
        assert '"--deselect=' + module + '"' not in bulk['run']
    assert ('|| rc=$?' in bulk['run'] and 'exit "$rc"' in bulk['run']) if filename == 'tests.yml' else ('|| status=$?' in bulk['run'] and 'exit "$status"' in bulk['run'])
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated key metadata fixture results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-key-metadata-fresh-*.xml','${{ runner.temp }}/pytest-key-metadata-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..41}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-key-metadata-fresh-${index}.xml")\ndone' in census



@pytest.mark.parametrize('files', [[module] for module in MODULES] + [
    [MODULES[0], MODULES[2]],
    ['core/owned_unrelated.py', MODULES[3]],
    [MODULES[1], MODULES[1], 'core/owned_unrelated.py'],
], ids=['enrollment-only','first-launch-only','consumed-config-only','private-store-only','mixed-two','disjoint-batch','duplicate-input-module'])
def test_fast_selects_only_literal_modules(tmp_path, files):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], files=files)
    expected = [node for node in NODES if node.split('::')[0] in files]
    assert result.returncode == 0, result.stderr
    assert expected and len(expected) < 42
    assert [call['node'] for call in calls] == expected
    pids = [str(call['pid']) for call in calls]
    assert len(set(pids)) == len(expected)
    assert (reports / 'pytest-key-metadata-fresh-pids.txt').read_text().splitlines() == pids
    assert output.read_text() == 'selected=true\n'
    for index, call in enumerate(calls):
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['pid'] != call['ppid']
        assert call['args'][-2:] == [expected[index], '--junitxml=' + str(reports / f'pytest-key-metadata-fresh-{index}.xml')]
        module, name = expected[index].split('::')
        cases = list(ET.parse(reports / f'pytest-key-metadata-fresh-{index}.xml').getroot().iter('testcase'))
        assert len(cases) == 1
        assert (cases[0].get('classname'), cases[0].get('name')) == (module.removesuffix('.py').replace('/','.'), name)


def test_fast_node_selector_is_not_a_literal_module(tmp_path):
    result, calls, reports, output = _run(tmp_path, *WORKFLOWS[0], files=[NODES[0]])
    assert result.returncode == 0 and calls == []
    assert output.read_text() == 'selected=false\n'
    assert list(reports.iterdir()) == []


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


@pytest.mark.parametrize('module', MODULES)
def test_metadata_selectors_match_source_without_import(module):
    from itertools import product

    tree = ast.parse((ROOT / module).read_bytes())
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
    assert cases == MODULE_NODES[module]
    assert len(NODES) == len(set(NODES)) == 42
