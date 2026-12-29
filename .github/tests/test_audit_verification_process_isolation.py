"""Owned fake-child controls for the 21-case audit workflow partition."""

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

MODULE = 'core/audit/tests/test_dark_verify.py'
NODES = ['core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_confirms', 'core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_refutes', 'core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_language_auto_detected', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_llm_client_is_noop', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_dark_outcomes_is_noop', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_matched_exception_does_not_establish_a_defect', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_dark', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_refuted_witness_never_demotes_tool_backed_finding', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_llm_claimed_finding', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_clean_outcome_in_expanded_cwe_not_eligible', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unsupported_language_skipped', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unparseable_llm_response_stays_dark', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_persists_results_json', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe_dispatch_eligibility', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe190_eligible', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe134_eligible', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe416_eligible', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe457_eligible', 'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_non_dark_verify_cwe_skipped', 'core/audit/tests/test_dark_verify.py::TestExecuteWitnessSourcePathContainment::test_in_root_symlink_not_rejected', 'core/audit/tests/test_dark_verify.py::TestConfirmReceiptProvenance::test_confirm_preserves_prior_tool_receipt']
WORKFLOWS = [('tests.yml', 'python-unit-tests-fast'), ('nightly_shuffled.yml', 'shuffled-fast')]
FAKE = r'''import json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
args = sys.argv[1:]
if args and args[0] == '-':
    os.execv(sys.executable, [sys.executable, *args])
assert args[:2] == ['-m', 'pytest'], args
nodes = json.loads(os.environ['OWNED_AUDIT_NODES'])
node = next(n for n in nodes if n in args)
mode = os.environ['OWNED_MODE'] if node == nodes[0] else 'success'
with open(os.environ['OWNED_LOG'], 'a') as log:
    log.write(json.dumps({'node':node,'pid':os.getpid(),'ppid':os.getppid(),'args':args,'guard':os.environ.get('RAPTOR_MAX_TEST_SECONDS'),'session':os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),'seed':os.environ.get('RAPTOR_RANDOMISE_TESTS')}) + '\n')
report = next(a.split('=',1)[1] for a in args if a.startswith('--junitxml='))
if mode != 'missing':
    root = ET.Element('testsuite')
    if mode != 'zero':
        module, *classes, name = node.split('::')
        case = ET.SubElement(root,'testcase',{'classname':'.'.join([module.removesuffix('.py').replace('/','.'), *classes]),'name':'wrong' if mode=='wrong' else name})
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
    owners = [s for s in steps if s.get('id') == 'dark_verify_fresh_tests']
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
    env.update({'PATH':str(binary.parent) + os.pathsep + env['PATH'], 'VENV_PATH':str(venv), 'RUNNER_TEMP':str(reports), 'TEST_FILES':MODULE if selected else 'core/owned_unrelated.py', 'GITHUB_OUTPUT':str(output), 'OWNED_AUDIT_NODES':json.dumps(NODES), 'OWNED_MODE':mode, 'OWNED_LOG':str(log)})
    result = subprocess.run(['bash','--noprofile','--norc','-e','-o','pipefail',str(script)], cwd=tmp_path, env=env, text=True, capture_output=True, check=False, timeout=10)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    evidence = Path(os.environ.get('OWNED_AUDIT_EVIDENCE', str(tmp_path / 'evidence'))) / tmp_path.name
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'RESULT.json').write_text(json.dumps({'workflow':filename,'mode':mode,'selected':selected,'exit':result.returncode,'calls':calls,'stdout':result.stdout,'stderr':result.stderr,'reports':{p.name:p.read_text() for p in reports.glob('*.xml')},'ledger':(reports / 'pytest-dark-verify-fresh-pids.txt').read_text() if (reports / 'pytest-dark-verify-fresh-pids.txt').exists() else None},indent=2))
    return result, calls, reports, output


@pytest.mark.parametrize('filename,job', WORKFLOWS)
@pytest.mark.parametrize('mode', ['success','missing','zero','skipped','error','failure','duplicate','wrong','nonzero','status5'])
def test_audit_fresh_children_attempt_all_and_validate_reports(tmp_path, filename, job, mode):
    result, calls, reports, _ = _run(tmp_path, filename, job, mode)
    assert (result.returncode == 0) == (mode in {'success', 'skipped'}), result.stderr
    if mode in {'nonzero','status5'}:
        assert result.returncode == {'nonzero':7,'status5':5}[mode]
    assert [c['node'] for c in calls] == NODES
    pids = [str(c['pid']) for c in calls]
    assert len(set(pids)) == 21
    assert (reports / 'pytest-dark-verify-fresh-pids.txt').read_text().splitlines() == pids
    for index, call in enumerate(calls):
        assert call['pid'] > 0 and call['pid'] != call['ppid']
        assert call['guard'] == '10' and call['session'] == '300'
        assert call['seed'] == ('101-2' if filename.startswith('nightly') else os.environ.get('RAPTOR_RANDOMISE_TESTS'))
        args = call['args']
        assert args[:4] == ['-m','pytest','-p','core.testing.llm_tripwire']
        assert args[args.index('-n'):args.index('-n')+2] == ['-n','0']
        assert '-m' not in args[2:], 'Workflow must retain original default marker selection'
        assert args[args.index('--llm-tripwire-dir')+1] == str(reports / f'llm-tripwire/dark-verify-fresh-{index}')
        assert args[args.index('--llm-tripwire-host-dir')+1] == str(reports / 'llm-hosts')
        assert args[-1] == '--junitxml=' + str(reports / f'pytest-dark-verify-fresh-{index}.xml')
    if mode in {'success', 'skipped'}:
        for index, node in enumerate(NODES):
            cases = list(ET.parse(reports / f'pytest-dark-verify-fresh-{index}.xml').getroot().iter('testcase'))
            module, *classes, name = node.split('::')
            assert len(cases) == 1 and cases[0].get('name') == name
            assert cases[0].get('classname') == '.'.join([module.removesuffix('.py').replace('/', '.'), *classes])
            assert (cases[0].find('skipped') is not None) == (mode == 'skipped' and index == 0)


def test_unaffected_fast_batch_does_not_launch_audit(tmp_path):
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
    uploads = [s for s in steps if s.get('name') == 'Upload process-isolated audit verification results']
    assert len(uploads) == 1 and 'always()' in uploads[0]['if']
    assert uploads[0]['with']['path'].splitlines() == ['${{ runner.temp }}/pytest-dark-verify-fresh-*.xml','${{ runner.temp }}/pytest-dark-verify-fresh-pids.txt']
    assert uploads[0]['with']['if-no-files-found'] == 'error'
    if filename.startswith('nightly'):
        census = next(s['run'] for s in steps if s.get('name') == 'Check default-tier skip count against its recorded budget')
        assert 'for index in {0..20}; do\n  junit_args+=(--junit-xml "$RUNNER_TEMP/pytest-dark-verify-fresh-${index}.xml")\ndone' in census
