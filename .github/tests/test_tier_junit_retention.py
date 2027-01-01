"""Check tier report-publication policy without executing workflows or actions."""

import sys
from unittest.mock import patch as _import_path_patch
from pathlib import Path
import re

import pytest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/_tier.yml'
UPLOAD = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'


with _import_path_patch.object(sys, "path", [str(ROOT / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as workflow_source

if (workflow_source.__file__ is None
        or Path(workflow_source.__file__).resolve()
        != (ROOT / '.github/scripts/ci_workflow_yaml.py').resolve()):
    raise ImportError('workflow source reader belongs to a different checkout')


def _source(path):
    return workflow_source.load_mapping(path.read_text())


def _job_steps(branch):
    steps = _source(WORKFLOW)['jobs'][branch]['steps']
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    return steps


def _required_step(branch, identity):
    matches = [step for step in _job_steps(branch) if step.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def _publication(branch):
    uploads = [step for step in _job_steps(branch)
               if isinstance(step.get('uses'), str) and step['uses'].startswith('actions/upload-artifact@')
               and isinstance(step.get('with'), dict)
               and isinstance(step['with'].get('path'), str)
               and '${{ runner.temp }}/pytest-junit.xml' in step['with']['path'].splitlines()]
    assert len(uploads) == 1, f'{branch} must retain its existing JUnit reports'
    return uploads[0]


def field(step, name):
    value = step.get(name)
    assert isinstance(value, str), name
    return value


def _input_field(step, name):
    inputs = step.get('with')
    assert isinstance(inputs, dict), 'literal action/workflow inputs required'
    return field(inputs, name)


def _report_paths(step, runner_temp):
    """Resolve only declared report and PID evidence inputs, not the upload action."""
    paths = [line.strip() for line in _input_field(step, 'path').splitlines()]
    assert paths == ['${{ runner.temp }}/pytest-junit.xml',
                     '${{ runner.temp }}/pytest-native-junit.xml',
                     '${{ runner.temp }}/pytest-witness-fresh.xml',
                     '${{ runner.temp }}/pytest-witness-fresh.pid',
                     '${{ runner.temp }}/pytest-witness-fuzz-fresh.xml',
                     '${{ runner.temp }}/pytest-witness-fuzz-fresh.pid',
                     '${{ runner.temp }}/pytest-codeql-floor-fresh.xml',
                     '${{ runner.temp }}/pytest-codeql-floor-fresh.pid',
                     '${{ runner.temp }}/pytest-sage-fresh-1.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-2.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-3.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-4.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-5.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-6.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-7.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-8.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-9.xml',
                     '${{ runner.temp }}/pytest-sage-fresh-10.xml',
                     '${{ runner.temp }}/pytest-sage-fresh.pid',
                     '${{ runner.temp }}/pytest-orchestration-owner-fresh-1.xml',
                     '${{ runner.temp }}/pytest-orchestration-owner-fresh-2.xml',
                     '${{ runner.temp }}/pytest-orchestration-owner-fresh-3.xml',
                     '${{ runner.temp }}/pytest-orchestration-owner-fresh-4.xml',
                     '${{ runner.temp }}/pytest-orchestration-owner-fresh.pid']
    return [Path(path.replace('${{ runner.temp }}', str(runner_temp))) for path in paths]


@pytest.mark.parametrize('branch', ['image', 'runner'])
def test_each_path_retains_reports_after_failure(branch):
    step = _publication(branch)
    if branch == 'image':
        assert field(step, 'if') == (
            "${{ always() && (steps.test_profiles.outcome == 'success' || "
            "steps.test_profiles.outcome == 'failure') }}"
        )
    else:
        assert field(step, 'if') == 'always()'
    assert re.fullmatch(re.escape(UPLOAD) + r'(?:[ \t]+#.*)?[ \t]*', field(step, 'uses'))
    assert _input_field(step, 'if-no-files-found') == 'error'
    # Publication is deliberately fallible: missing reports, transport or
    # action timeout can fail an otherwise successful job.
    assert 'continue-on-error' not in step
    assert 'overwrite' not in step.get('with', {})
    steps = _job_steps(branch)
    assert steps.index(step) > steps.index(_required_step(branch, 'skip_budget'))


@pytest.mark.parametrize('branch', ['image', 'runner'])
@pytest.mark.parametrize('present', [
    pytest.param((), id='both-missing'),
    pytest.param(('pytest-junit.xml',), id='default-only'),
    pytest.param(('pytest-native-junit.xml',), id='native-only-not-completeness'),
    pytest.param(('pytest-junit.xml', 'pytest-native-junit.xml'), id='both-present'),
    pytest.param(('pytest-witness-fresh.xml',), id='witness-report-only'),
    pytest.param(('pytest-witness-fresh.pid',), id='witness-pid-only-not-completeness'),
    pytest.param(('pytest-witness-fuzz-fresh.xml',), id='fuzz-witness-report-only'),
    pytest.param(('pytest-witness-fuzz-fresh.pid',), id='fuzz-witness-pid-only'),
    pytest.param(('pytest-witness-fresh.xml', 'pytest-witness-fresh.pid', 'pytest-witness-fuzz-fresh.xml', 'pytest-witness-fuzz-fresh.pid'), id='both-witness-partitions'),
    pytest.param(('pytest-junit.xml', 'pytest-witness-fresh.xml',
                  'pytest-witness-fresh.pid'), id='default-and-witness'),
    pytest.param(('pytest-junit.xml', 'pytest-native-junit.xml',
                  'pytest-witness-fresh.xml', 'pytest-witness-fresh.pid'),
                 id='all-owned-inputs'),
    pytest.param(('pytest-sage-fresh-1.xml',), id='sage-1-only'),
    pytest.param(('pytest-sage-fresh-2.xml',), id='sage-2-only'),
    pytest.param(('pytest-sage-fresh-3.xml',), id='sage-3-only'),
    pytest.param(('pytest-sage-fresh-4.xml',), id='sage-4-only'),
    pytest.param(('pytest-sage-fresh-5.xml',), id='sage-5-only'),
    pytest.param(('pytest-sage-fresh-6.xml',), id='sage-6-only'),
    pytest.param(('pytest-sage-fresh-7.xml',), id='sage-7-only'),
    pytest.param(('pytest-sage-fresh-8.xml',), id='sage-8-only'),
    pytest.param(('pytest-sage-fresh-9.xml',), id='sage-9-only'),
    pytest.param(('pytest-sage-fresh-10.xml',), id='sage-10-only'),
    pytest.param(('pytest-sage-fresh.pid',), id='sage-pids-only'),
    pytest.param(('pytest-orchestration-owner-fresh-1.xml',), id='orchestration-owner-1-only'),
    pytest.param(('pytest-orchestration-owner-fresh-2.xml',), id='orchestration-owner-2-only'),
    pytest.param(('pytest-orchestration-owner-fresh-3.xml',), id='orchestration-owner-3-only'),
    pytest.param(('pytest-orchestration-owner-fresh-4.xml',), id='orchestration-owner-4-only'),
    pytest.param(('pytest-orchestration-owner-fresh.pid',), id='orchestration-owner-pids-only'),
    pytest.param(('pytest-codeql-floor-fresh.xml',), id='floor-report-only'),
    pytest.param(('pytest-codeql-floor-fresh.pid',), id='floor-pid-only-not-completeness'),
    pytest.param(('pytest-junit.xml', 'pytest-native-junit.xml',
                  'pytest-witness-fresh.xml', 'pytest-witness-fresh.pid',
                  'pytest-codeql-floor-fresh.xml', 'pytest-codeql-floor-fresh.pid'),
                 id='all-partition-inputs'),
])
def test_owned_report_inputs_keep_partitions_optional_without_broad_upload(tmp_path, branch, present):
    step = _publication(branch)
    for name in present:
        (tmp_path / name).write_text('<testsuite/>')
    # Unrelated logs and XML must not get swept into the artifact.
    (tmp_path / 'unrelated.xml').write_text('owned non-report sentinel')
    (tmp_path / 'diagnostic.log').write_text('owned log sentinel')
    selected = [path.name for path in _report_paths(step, tmp_path) if path.is_file()]
    assert selected == list(present)
    # This pins input availability and the configured missing-file policy.
    # It does not emulate upload transport or prove all partition coverage.
    assert _input_field(step, 'if-no-files-found') == 'error'
    assert bool(selected) == bool(present)


def test_artifact_names_distinguish_existing_callers_paths_and_attempts():
    callers = []
    for workflow in (ROOT / '.github/workflows').glob('*.y*ml'):
        jobs = _source(workflow).get('jobs', {})
        assert isinstance(jobs, dict) and all(isinstance(job, dict) for job in jobs.values())
        callers.extend(_input_field(job, 'tier') for job in jobs.values()
                       if job.get('uses') == './.github/workflows/_tier.yml')
    assert callers, 'no reusable-tier callers discovered'
    assert len(callers) == len(set(callers)), 'duplicate tier names can collide in report artifacts'
    names = []
    for branch in ('image', 'runner'):
        template = _input_field(_publication(branch), 'name')
        for tier in callers:
            for attempt in ('1', '2'):
                name = template.replace('${{ inputs.tier }}', tier)
                name = name.replace('${{ github.job }}', branch)
                name = name.replace('${{ github.run_attempt }}', attempt)
                assert '${{' not in name
                names.append(name)
    assert len(set(names)) == len(names), 'tier/job/attempt report artifacts must not collide'


@pytest.mark.parametrize('branch', ['image', 'runner'])
def test_publication_keeps_test_failure_precedence_and_profile_guards(branch):
    step = _required_step(branch, 'test_profiles')
    script = field(step, 'run')
    assert step.get('env', {}).get('RAPTOR_MAX_TEST_SECONDS') == '10'
    assert 'exec python -m pytest $TEST_PATH $PYTEST_EXTRA' in script
    assert 'RAPTOR_MAX_TEST_SECONDS="" python -m pytest $TEST_PATH $PYTEST_EXTRA' in script
    assert '-m "$NATIVE_PYTEST_MARKERS"' in script
    assert '--junitxml="$RUNNER_TEMP/pytest-junit.xml"' in script
    assert '--junitxml="$RUNNER_TEMP/pytest-native-junit.xml"' in script
    assert 'exit "$fast_status"' in script and 'exit "$native_status"' in script
    assert 'if [ "$fast_status" -eq 5 ] && [ "$native_status" -eq 5 ]; then' in script
    assert 'exit 5' in script
    assert 'continue-on-error' not in step


def test_publication_keeps_reusable_only_entry_and_read_permissions():
    source = _source(WORKFLOW)
    events = source.get('on')
    assert isinstance(events, dict) and 'workflow_call' in events
    assert not {'push', 'pull_request', 'schedule', 'workflow_dispatch'} & events.keys()
    permissions = source.get('permissions')
    assert isinstance(permissions, dict)
    assert permissions.get('contents') == 'read' and permissions.get('packages') == 'read'
    for owner in [source, *source['jobs'].values()]:
        permissions = owner.get('permissions', {})
        if isinstance(permissions, str):
            assert permissions == 'read-all', 'unsupported or writable permissions'
        else:
            assert isinstance(permissions, dict)
            assert all(permissions.get(name) != 'write' for name in ('contents', 'packages', 'actions'))


@pytest.mark.parametrize('tiers,accepted', [
    (['new_valid_tier'], True),
    (['source_intel', 'engine', 'codeql', 'llm_analysis', 'cve_diff', 'fuzzing', 'sage', 'orchestration', 'new_valid_tier'], True),
    ([], False),
    (['source_intel', 'source_intel'], False),
])
def test_artifact_collision_guard_derives_actual_callers(tmp_path, monkeypatch, tiers, accepted):
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    template = WORKFLOW.read_text()
    reusable = workflows / '_tier.yml'
    reusable.write_text(template)
    for index, tier in enumerate(tiers):
        (workflows / f'caller-{index}.yml').write_text(
            f'jobs:\n  owned:\n    uses: ./.github/workflows/_tier.yml\n    with:\n      tier: {tier}\n')
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    monkeypatch.setitem(globals(), 'WORKFLOW', reusable)
    if accepted:
        test_artifact_names_distinguish_existing_callers_paths_and_attempts()
    else:
        with pytest.raises(AssertionError):
            test_artifact_names_distinguish_existing_callers_paths_and_attempts()


@pytest.mark.parametrize('dimension', ['inputs.tier', 'github.job', 'github.run_attempt'])
def test_artifact_collision_guard_rejects_lost_name_dimensions(tmp_path, monkeypatch, dimension):
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    reusable = workflows / '_tier.yml'
    reusable.write_text(WORKFLOW.read_text().replace('${{ ' + dimension + ' }}', 'same'))
    # Use all existing callers so the predecessor roster check cannot mask
    # whether the artifact-name collision itself is detected.
    for source in (ROOT / '.github/workflows').glob('*.y*ml'):
        if source.name != '_tier.yml':
            (workflows / source.name).write_text(source.read_text())
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    monkeypatch.setitem(globals(), 'WORKFLOW', reusable)
    with pytest.raises(AssertionError):
        test_artifact_names_distinguish_existing_callers_paths_and_attempts()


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
        test_each_path_retains_reports_after_failure('image')
    else:
        with pytest.raises(AssertionError):
            test_each_path_retains_reports_after_failure('image')


@pytest.mark.parametrize('variant,accepted', [
    ('flow-mappings', True), ('renamed-labels', True),
    ('wrong-report-path', False), ('unguarded-upload', False),
    ('upload-before-container-start', False),
    ('duplicate-upload', False), ('missing-budget', False),
    ('caller-decoy', False), ('nested-write-permission', False),
    ('input-env-decoy', False), ('artifact-name-collision', False),
    ('missing-witness-report', False), ('missing-witness-pid', False),
    ('wrong-witness-report', False), ('broad-report-glob', False),
    ('extra-unowned-input', False), ('duplicate-witness-input', False),
    ('missing-floor-report', False), ('missing-floor-pid', False),
    ('wrong-floor-report', False), ('duplicate-floor-input', False),
])
def test_owned_tier_report_fields_and_actual_caller_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = workflow_source
    source = reader.load_mapping(WORKFLOW.read_text())
    for branch in ('image', 'runner'):
        steps = source['jobs'][branch]['steps']
        for step in steps:
            if step.get('name') == 'Run tests':
                step['id'] = 'test_profiles'
            if step.get('name') == "Check skip count against the lane's recorded budget":
                step['id'] = 'skip_budget'
        upload = next(step for step in steps if str(step.get('uses', '')).startswith('actions/upload-artifact@'))
        if variant == 'renamed-labels':
            for i, step in enumerate(steps):
                step['name'] = 'Owned display ' + str(i)
        elif variant == 'wrong-report-path':
            upload['with']['path'] = '${{ runner.temp }}/unrelated.xml'
        elif variant in {'missing-witness-report', 'missing-witness-pid',
                         'wrong-witness-report', 'broad-report-glob',
                         'extra-unowned-input', 'duplicate-witness-input',
                         'missing-floor-report', 'missing-floor-pid',
                         'wrong-floor-report', 'duplicate-floor-input'}:
            paths = upload['with']['path'].splitlines()
            witness = '${{ runner.temp }}/pytest-witness-fresh.xml'
            pid = '${{ runner.temp }}/pytest-witness-fresh.pid'
            floor = '${{ runner.temp }}/pytest-codeql-floor-fresh.xml'
            floor_pid = '${{ runner.temp }}/pytest-codeql-floor-fresh.pid'
            if variant == 'missing-witness-report':
                paths.remove(witness)
            elif variant == 'missing-witness-pid':
                paths.remove(pid)
            elif variant == 'wrong-witness-report':
                paths[paths.index(witness)] = '${{ runner.temp }}/unrelated.xml'
            elif variant == 'broad-report-glob':
                paths = ['${{ runner.temp }}/*.xml']
            elif variant == 'extra-unowned-input':
                paths.append('${{ runner.temp }}/unrelated.xml')
            elif variant == 'missing-floor-report':
                paths.remove(floor)
            elif variant == 'missing-floor-pid':
                paths.remove(floor_pid)
            elif variant == 'wrong-floor-report':
                paths[paths.index(floor)] = '${{ runner.temp }}/unrelated.xml'
            elif variant == 'duplicate-floor-input':
                paths.append(floor)
            else:
                paths.append(witness)
            upload['with']['path'] = '\n'.join(paths) + '\n'
        elif variant == 'unguarded-upload':
            upload['if'] = 'success()'
        elif variant == 'upload-before-container-start' and branch == 'image':
            upload['if'] = 'always()'
        elif variant == 'duplicate-upload':
            steps.append(dict(upload))
        elif variant == 'missing-budget':
            next(step for step in steps if step.get('id') == 'skip_budget').pop('id')
        elif variant == 'input-env-decoy':
            upload['with'].pop('if-no-files-found')
            upload['env'] = {'if-no-files-found': 'error'}
        elif variant == 'artifact-name-collision':
            upload['with']['name'] = 'same-artifact'
    if variant == 'nested-write-permission':
        source['jobs']['image']['permissions'] = {'contents': 'write'}
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    reusable = workflows / '_tier.yml'
    reusable.write_text(json.dumps(source))  # Valid flow YAML; scripts remain literal data.
    caller = {'uses': './.github/workflows/_tier.yml', 'with': {'tier': 'owned-tier'}}
    if variant == 'caller-decoy':
        caller = {'env': {'EXAMPLE': 'uses: ./.github/workflows/_tier.yml'}, 'with': {'tier': 'owned-tier'}}
    (workflows / 'caller.yml').write_text(json.dumps({'jobs': {'owned': caller}}))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    monkeypatch.setitem(globals(), 'WORKFLOW', reusable)
    def verify():
        for branch in ('image', 'runner'):
            test_each_path_retains_reports_after_failure(branch)
            _report_paths(_publication(branch), tmp_path)
        test_artifact_names_distinguish_existing_callers_paths_and_attempts()
        test_publication_keeps_reusable_only_entry_and_read_permissions()
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()
