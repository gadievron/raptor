"""Inspect direct fast-shard retention without executing a shell or action."""

import sys
from unittest.mock import patch as _import_path_patch
from pathlib import Path
import re
import shlex

import pytest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/tests.yml'
UPLOAD = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'


with _import_path_patch.object(sys, "path", [str(ROOT / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as workflow_source

if (workflow_source.__file__ is None
        or Path(workflow_source.__file__).resolve()
        != (ROOT / '.github/scripts/ci_workflow_yaml.py').resolve()):
    raise ImportError('workflow source reader belongs to a different checkout')


def _fast_job():
    job = workflow_source.load_mapping(WORKFLOW.read_text())['jobs']['python-unit-tests-fast']
    assert isinstance(job, dict), 'literal job required'
    for item in job['steps']:
        if 'run' in item:
            item['run'] = workflow_source.bulk_selection_source(ROOT, item['run'])
    return job


def _steps():
    value = _fast_job().get('steps')
    assert isinstance(value, list) and all(isinstance(step, dict) for step in value)
    return value


def field(step, name):
    value = step.get(name)
    assert isinstance(value, str), name
    return value


def _input_field(step, name):
    inputs = step.get('with')
    assert isinstance(inputs, dict), 'literal action inputs required'
    return field(inputs, name)


def _required_step(identity):
    matches = [step for step in _steps() if step.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def _publication():
    return _required_step('fast_reports')


def test_retention_is_strict_and_eligible_after_test_failure():
    step = _publication()
    assert re.fullmatch(re.escape(UPLOAD) + r'(?:[ \t]+#.*)?[ \t]*', field(step, 'uses'))
    assert field(step, 'if') == 'always()'
    assert _input_field(step, 'if-no-files-found') == 'error'
    assert _input_field(step, 'retention-days') == '7'
    assert 'continue-on-error' not in step
    assert 'overwrite' not in step.get('with', {})
    # Missing XML and upload failures can fail a previously successful job.
    # always() does not promise publication after runner loss or hard cancel.
    assert _steps().index(step) > _steps().index(_required_step('tripwire_reports'))


def test_generated_and_uploaded_report_paths_match_without_changing_pytest_status():
    step = _required_step('fast_tests')
    script = field(step, 'run')
    command = re.search(r'^python -m pytest .*?\|\| rc=\$\?$', script, re.M | re.S)
    assert command is not None
    argv = shlex.split(command[0].replace('\\\n', ' '))
    assert argv == [
        'python', '-m', 'pytest', '-p', 'core.testing.llm_tripwire',
        '--llm-tripwire-dir', '$RUNNER_TEMP/llm-tripwire',
        '--llm-tripwire-host-dir', '$RUNNER_TEMP/llm-hosts',
        '--junitxml=$RUNNER_TEMP/pytest-fast.xml',
        '-n', 'auto', '--dist', 'worksteal', '${key_deselect[@]}', '${detector_deselect[@]}', '${pristine_deselect[@]}', '${findings_deselect[@]}', '${witness_writer_deselect[@]}', '${dark_verify_deselect[@]}', '${models_config_deselect[@]}', '${frame_preparation_deselect[@]}', '${direct_loader_deselect[@]}', '${key_metadata_deselect[@]}', '${journal_append_deselect[@]}', '${journal_append_thread_deselect[@]}', '${journal_checkpoint_deselect[@]}', '${journal_slim_deselect[@]}', '${resume_terminal_deselect[@]}', '${journal_index_outage_deselect[@]}', '${structured_cache_thread_deselect[@]}', '${binary_autodetect_deselect[@]}', '${witness_store_deselect[@]}', '${writer_fifo_deselect[@]}', '${metadata_capacity_deselect[@]}', '${orchestration_owner_deselect[@]}', '${native_route_controls_deselect[@]}', '${witness_deselect[@]}',
        '$TEST_FILES', '||', 'rc=$?',
    ]
    # The bulk batch excludes exactly the cases owned by the serial fresh-key step.
    fresh = _required_step('key_fresh_tests')
    fresh_script = field(fresh, 'run')
    assert field(fresh, 'if') == '${{ !cancelled() }}'
    assert fresh.get('env', {}).get('TEST_FILES') == '${{ matrix.files }}'
    deselect = re.search(
        r'(?m)^    key_deselect=\(\n((?:      "--deselect=[^"\n]+"\n)+)    \)$',
        script,
    )
    selected = re.search(
        r'(?m)^selectors=\(\n((?:  "[^"\n]+"\n)+)\)$', fresh_script,
    )
    assert deselect is not None and selected is not None
    deselected = shlex.split(deselect[1])
    selectors = shlex.split(selected[1])
    assert len(selectors) == len(set(selectors)) == 8
    assert all(value.startswith('core/security/tests/test_mac_key.py::')
               for value in selectors)
    assert deselected == ['--deselect=' + value for value in selectors]
    assert re.search(r'(?m)^    -n 0 "\$selector" \\$', fresh_script)
    assert '--junitxml="$RUNNER_TEMP/pytest-key-fresh-$index.xml" &' in fresh_script
    assert 'wait "$pid" || rc=$?' in fresh_script
    # Both original entry-control modules stay together in one fresh serial phase.
    pristine = _required_step('pristine_entry_tests')
    pristine_script = field(pristine, 'run')
    assert field(pristine, 'if') == '${{ !cancelled() }}'
    assert pristine.get('env', {}).get('TEST_FILES') == '${{ matrix.files }}'
    modules = [
        'core/security/tests/test_original_journal_execution_entry_controls.py',
        'core/security/tests/test_original_policy_wiring.py',
    ]
    pristine_deselect = re.search(
        r'(?m)^      pristine_deselect=\(\n((?:        "--deselect=[^"\n]+"\n)+)      \)$',
        script,
    )
    pristine_modules = re.search(
        r'(?m)^modules=\(\n((?:  "[^"\n]+"\n)+)\)$', pristine_script,
    )
    assert pristine_deselect is not None and pristine_modules is not None
    assert shlex.split(pristine_modules[1]) == modules
    assert shlex.split(pristine_deselect[1]) == ['--deselect=' + value for value in modules]
    pristine_command = re.search(r'^  python -m pytest .*? &$' , pristine_script, re.M | re.S)
    assert pristine_command is not None
    assert shlex.split(pristine_command[0].replace('\\\n', ' ')) == [
        'python', '-m', 'pytest', '-p', 'core.testing.llm_tripwire',
        '--llm-tripwire-dir', '$RUNNER_TEMP/llm-tripwire/pristine-entry',
        '--llm-tripwire-host-dir', '$RUNNER_TEMP/llm-hosts',
        '-n', '0', '${modules[@]}',
        '--junitxml=$RUNNER_TEMP/pytest-pristine-entry.xml', '&',
    ]
    assert re.search(r'(?m)^RAPTOR_MAX_TEST_SECONDS=10 \\$', pristine_script)
    assert re.search(r'(?m)^RAPTOR_MAX_SESSION_SECONDS=300 \\$', pristine_script)
    assert 'pid=$!' in pristine_script
    assert 'wait "$pid" || rc=$?' in pristine_script
    findings_node = (
        'core/security/tests/test_original_findings_descriptor_caller.py::'
        'test_original_findings_payload_joins_explicit_outer_scope'
    )
    findings = _required_step('findings_entry_tests')
    findings_script = field(findings, 'run')
    assert field(findings, 'if') == '${{ !cancelled() }}'
    assert findings.get('env', {}).get('TEST_FILES') == '${{ matrix.files }}'
    assert 'continue-on-error' not in findings
    findings_deselect = re.search(
        r'(?m)^    findings_deselect=\(\n((?:      "--deselect=[^"\n]+"\n)+)    \)$',
        script,
    )
    assert findings_deselect is not None
    assert shlex.split(findings_deselect[1]) == ['--deselect=' + findings_node]
    selected_file = 'if [ "$file" = ' + findings_node.split('::')[0] + ' ]; then'
    assert selected_file in script and selected_file in findings_script
    findings_command = re.search(r'^python -m pytest .*? &$' , findings_script, re.M | re.S)
    assert findings_command is not None
    assert findings_script.count('python -m pytest ') == 1
    assert shlex.split(findings_command[0].replace('\\\n', ' ')) == [
        'python', '-m', 'pytest', '-p', 'core.testing.llm_tripwire',
        '--llm-tripwire-dir', '$RUNNER_TEMP/llm-tripwire',
        '--llm-tripwire-host-dir', '$RUNNER_TEMP/llm-hosts',
        '-n', '0', findings_node,
        '--junitxml=$RUNNER_TEMP/pytest-findings-entry.xml', '&',
    ]
    assert re.search(r'(?m)^pid=\$!$', findings_script)
    assert 'wait "$pid" || rc=$?' in findings_script
    assert findings_script.endswith('exit "$rc"\n')
    findings_report = _required_step('findings_entry_reports')
    assert field(findings_report, 'uses') == UPLOAD
    assert field(findings_report, 'if') == "${{ always() && steps.findings_entry_tests.outputs.selected == 'true' }}"
    assert _input_field(findings_report, 'path') == (
        '${{ runner.temp }}/pytest-findings-entry.xml\n'
        '${{ runner.temp }}/pytest-findings-entry-pid.txt\n'
    )
    assert _input_field(findings_report, 'if-no-files-found') == 'error'
    assert _input_field(findings_report, 'retention-days') == '7'
    assert 'continue-on-error' not in findings_report
    assert _input_field(_publication(), 'path') == '${{ runner.temp }}/pytest-fast.xml'
    assert step.get('env', {}).get('TEST_FILES') == '${{ matrix.files }}'
    assert re.search(r'(?m)^set -f(?:[ \t]+#.*)?$', script)
    assert 'rc=0' in script
    assert 'if [ "$rc" -eq 5 ]; then\n' in script
    assert re.search(r'(?m)^\s*exit 0\n\s*fi\n\s*exit "\$rc"$', script)
    assert 'continue-on-error' not in step


@pytest.mark.parametrize('report_present', [False, True], ids=['missing', 'present'])
def test_only_the_expected_owned_report_is_selected(tmp_path, report_present):
    template = _input_field(_publication(), 'path')
    report = Path(template.replace('${{ runner.temp }}', str(tmp_path)))
    (tmp_path / 'unrelated.xml').write_text('<testsuite/>')
    (tmp_path / 'tripwire.jsonl').write_text('{}\n')
    if report_present:
        report.write_text('<testsuite tests="0"/>')
    selected = [report] if report.is_file() else []
    assert selected == ([tmp_path / 'pytest-fast.xml'] if report_present else [])
    assert _input_field(_publication(), 'if-no-files-found') == 'error'
    # An empty pytest report remains a report (including accepted pytest rc5).
    # Presence is not evidence that every intended test partition executed.


def test_artifact_names_separate_shards_jobs_and_attempts():
    template = _input_field(_publication(), 'name')
    names = []
    for batch in range(1, 9):
        for job in ('python-unit-tests-fast', 'other-fast-job'):
            for attempt in (1, 2):
                name = template.replace('${{ matrix.batch }}', str(batch))
                name = name.replace('${{ github.job }}', job)
                name = name.replace('${{ github.run_attempt }}', str(attempt))
                assert '${{' not in name
                names.append(name)
    assert len(set(names)) == 32


def test_retention_keeps_tripwire_publication_separate():
    step = _required_step('tripwire_reports')
    assert field(step, 'if') == 'always()'
    assert _input_field(step, 'name') == 'llm-tripwire-${{ matrix.batch }}'
    assert _input_field(step, 'if-no-files-found') == 'ignore'
    assert _input_field(step, 'retention-days') == '7'
    path = _input_field(step, 'path')
    assert '${{ runner.temp }}/llm-tripwire/**/*.jsonl' in path
    assert '${{ runner.temp }}/llm-hosts/server.log' in path
    assert 'pytest-fast.xml' not in path


@pytest.mark.parametrize("variant,accepted", [('no-comment', True), ('reworded', True), ('spacing', True), ('wrong-sha', False), ('wrong-action', False), ('trailing-junk', False), ('comment-only', False), ('glued-comment', False)])
def test_upload_pin_ignores_only_optional_comment_spelling(monkeypatch, variant, accepted):
    reference = UPLOAD
    values = {
        'no-comment': reference,
        'reworded': reference + ' # reviewed immutable upload pin',
        'spacing': reference + '\t  # documentation only',
        'wrong-sha': reference.split('@')[0] + '@' + '0' * 40 + ' # ' + reference,
        'wrong-action': reference.replace('actions/upload-artifact', 'owned/upload-artifact'),
        'trailing-junk': reference + ' extra',
        'comment-only': '# ' + reference,
        'glued-comment': reference + '#not-a-YAML-comment',
    }
    original_field = field

    def owned_field(step, name):
        return values[variant] if name == 'uses' else original_field(step, name)

    monkeypatch.setitem(globals(), 'field', owned_field)
    if accepted:
        test_retention_is_strict_and_eligible_after_test_failure()
    else:
        with pytest.raises(AssertionError):
            test_retention_is_strict_and_eligible_after_test_failure()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-labels', True), ('reworded-glob-comment', True),
    ('wrong-report-path', False), ('unguarded-upload', False),
    ('duplicate-owner', False), ('missing-owner', False),
    ('input-env-decoy', False), ('tripwire-report-leak', False),
    ('missing-findings-owner', False), ('wrong-findings-bulk-node', False),
    ('wrong-findings-owned-node', False), ('parallel-findings-exec', False),
    ('wrong-findings-report', False),
])
def test_owned_fast_report_fields_keep_real_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = workflow_source
    original = WORKFLOW.read_text()
    source = reader.load_mapping(original)
    owners = {'Upload fast-tier test results': 'fast_reports',
              'Upload LLM tripwire evidence': 'tripwire_reports'}
    job = source['jobs']['python-unit-tests-fast']
    for step in job['steps']:
        if step.get('name') in owners:
            step['id'] = owners[step['name']]
        if step.get('name', '').startswith('Run unit tests (batch '):
            step['id'] = 'fast_tests'
    upload = next(step for step in job['steps'] if step.get('id') == 'fast_reports')
    tripwire = next(step for step in job['steps'] if step.get('id') == 'tripwire_reports')
    if variant == 'renamed-labels':
        for i, step in enumerate(job['steps']):
            step['name'] = 'Owned display ' + str(i)
    elif variant == 'wrong-report-path':
        upload['with']['path'] = '${{ runner.temp }}/unrelated.xml'
    elif variant == 'unguarded-upload':
        upload['if'] = 'success()'
    elif variant == 'duplicate-owner':
        job['steps'].append(dict(upload))
    elif variant == 'missing-owner':
        upload.pop('id')
    elif variant == 'input-env-decoy':
        upload['with'].pop('if-no-files-found')
        upload['env'] = {'if-no-files-found': 'error'}
    elif variant == 'missing-findings-owner':
        next(step for step in job['steps'] if step.get('id') == 'findings_entry_tests').pop('id')
    elif variant == 'wrong-findings-bulk-node':
        bulk = next(step for step in job['steps'] if step.get('id') == 'fast_tests')
        bulk['run'] = workflow_source.bulk_selection_source(ROOT, bulk['run']).replace(
            '--deselect=core/security/tests/test_original_findings_descriptor_caller.py::test_original_findings_payload_joins_explicit_outer_scope',
            '--deselect=core/security/tests/test_original_findings_descriptor_caller.py::other_case',
        )
    elif variant == 'wrong-findings-owned-node':
        entry = next(step for step in job['steps'] if step.get('id') == 'findings_entry_tests')
        entry['run'] = entry['run'].replace(
            'core/security/tests/test_original_findings_descriptor_caller.py::test_original_findings_payload_joins_explicit_outer_scope',
            'core/security/tests/test_original_findings_descriptor_caller.py::other_case',
        )
    elif variant == 'parallel-findings-exec':
        entry = next(step for step in job['steps'] if step.get('id') == 'findings_entry_tests')
        entry['run'] = entry['run'].replace('-n 0 ', '-n 2 ')
    elif variant == 'wrong-findings-report':
        report = next(step for step in job['steps'] if step.get('id') == 'findings_entry_reports')
        report['with']['path'] = '${{ runner.temp }}/pytest-fast.xml'
    elif variant == 'tripwire-report-leak':
        tripwire['with']['path'] += '\n${{ runner.temp }}/pytest-fast.xml'
    path = tmp_path / 'workflow.yml'
    if variant == 'reworded-glob-comment':
        # Same shipped shell command, only its explanatory comment changes.
        original = original.replace('set -f  # word-split $TEST_FILES without glob expansion',
                                    'set -f  # preserve literal filenames')
        path.write_text(original)
    else:
        path.write_text(json.dumps(source))
    monkeypatch.setitem(globals(), 'WORKFLOW', path)
    def verify():
        test_retention_is_strict_and_eligible_after_test_failure()
        test_generated_and_uploaded_report_paths_match_without_changing_pytest_status()
        test_artifact_names_separate_shards_jobs_and_attempts()
        test_retention_keeps_tripwire_publication_separate()
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()
