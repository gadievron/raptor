"""Recover allocation failures without retrying tests or executing source-run code."""
from copy import deepcopy
import ast
import importlib
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
with fresh_module_tree('retry_macos_allocation'), fresh_module_tree('ci_workflow_yaml'):
    _original_sys_path = sys.path
    try:
        sys.path = [str(ROOT / '.github/scripts'), *_original_sys_path]
        recovery = importlib.import_module('retry_macos_allocation')
        workflow_source = importlib.import_module('ci_workflow_yaml')
        for _module, _filename in (
            (recovery, 'retry_macos_allocation.py'),
            (workflow_source, 'ci_workflow_yaml.py'),
        ):
            _expected = ROOT / '.github/scripts' / _filename
            if not isinstance(_module.__file__, str) or Path(_module.__file__).resolve() != _expected:
                raise ImportError('allocation helper resolved outside script directory')
            if (_module.__spec__ is None or not isinstance(_module.__spec__.origin, str)
                    or Path(_module.__spec__.origin).resolve() != _expected):
                raise ImportError('allocation helper has an unexpected source origin')
    finally:
        sys.path = _original_sys_path


def _workflow_source(text):
    try:
        return workflow_source.load_mapping(text)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc


class API:
    repository = 'owner/raptor'

    def __init__(self):
        self.run = dict(id=100, workflow_id=10, path='.github/workflows/tests.yml',
                        repository={'full_name': self.repository},
                        head_repository={'id': 20, 'owner': {'login': 'contributor'}},
                        head_sha='a' * 40, head_branch='feature/topic', event='pull_request',
                        status='completed', conclusion='failure', run_attempt=1)
        self.recent = [deepcopy(self.run)]
        self.pulls = [dict(state='open', head={'sha': self.run['head_sha'], 'repo': {'id': 20}},
                           base={'repo': {'full_name': self.repository}})]
        self.refs = [dict(ref='refs/heads/' + self.run['head_branch'], object={'sha': self.run['head_sha']})]
        self.jobs = [dict(id=200, run_id=100, run_attempt=1, name='python-unit-tests-sandbox-macos',
                         labels=['macos-latest'], status='completed', conclusion='cancelled',
                         steps=[], runner_id=0, runner_name='',
                         check_run_url='https://api.github.com/repos/owner/raptor/check-runs/300')]
        self.annotations = [dict(annotation_level='notice', message='macOS arm64 capacity constraints'),
                            dict(annotation_level='failure', message=recovery.ALLOCATION_FAILURE)]
        self.calls = []
        self.before_final_read = lambda: None
        self.run_reads = 0

    @property
    def posts(self):
        return [path for method, path in self.calls if method == 'POST']

    def request(self, path, *, method='GET'):
        self.calls.append((method, path))
        if method == 'POST':
            assert path == 'actions/jobs/200/rerun'
            return None
        if path == 'actions/runs/100':
            self.run_reads += 1
            if self.run_reads == 2:
                self.before_final_read()
            return deepcopy(self.run)
        if path.startswith('actions/workflows/10/runs?'):
            query = parse_qs(urlsplit(path).query)
            assert query == dict(branch=[self.run['head_branch']], event=[self.run['event']], per_page=['100'])
            return {'workflow_runs': deepcopy(self.recent)}
        if path.startswith('pulls?'):
            query = parse_qs(urlsplit(path).query)
            assert query['state'] == ['open']
            assert query['head'] == ['contributor:' + self.run['head_branch']]
            return deepcopy(self.pulls)
        if path.startswith('git/matching-refs/heads/'):
            return deepcopy(self.refs)
        raise AssertionError('Unexpected API read: ' + path)

    def rows(self, path, key=None):
        self.calls.append(('GET', path))
        if path == 'actions/runs/100/attempts/1/jobs?per_page=100':
            assert key == 'jobs'
            return deepcopy(self.jobs)
        if path == 'check-runs/300/annotations?per_page=100':
            assert key is None
            return deepcopy(self.annotations)
        raise AssertionError('Unexpected paginated read: ' + path)


@pytest.fixture
def api():
    return API()


def decide(api):
    return recovery.recover(api, deepcopy(api.run), apply=True)


@pytest.mark.parametrize('workflow', recovery.MACOS_JOBS)
def test_confirmed_allocation_failure_requeues_only_expected_job(api, workflow):
    api.run['path'] = workflow
    api.jobs[0]['name'] = recovery.MACOS_JOBS[workflow]
    # A separate failed Linux job remains untouched, as do successful jobs.
    api.jobs += [dict(api.jobs[0], id=201, labels=['ubuntu-latest'], name='linux', steps=[{'name': 'tests'}]),
                 dict(api.jobs[0], id=202, conclusion='success')]
    result = decide(api)
    assert result['retried'] is True
    assert result['job_id'] == 200
    assert api.posts == ['actions/jobs/200/rerun']
    assert all('/rerun-failed-jobs' not in path for _, path in api.calls)


@pytest.mark.parametrize(('key', 'value'), [
    ('run_attempt', 2), ('run_attempt', True), ('status', 'in_progress'),
    ('conclusion', 'success'), ('conclusion', 'cancelled'),
    ('path', '.github/workflows/unknown.yml'), ('repository', {'full_name': 'other/repo'}),
    ('repository', None), ('head_repository', None), ('event', 'workflow_run'),
    ('id', '../jobs/200/rerun'), ('workflow_id', False), ('head_sha', 'not-a-sha'),
    ('head_branch', ''),
])
def test_ineligible_sources_do_not_even_read_the_api(api, key, value):
    api.run[key] = value
    assert decide(api)['retried'] is False
    assert api.calls == []


@pytest.mark.parametrize(('key', 'value'), [
    ('run_attempt', 2), ('run_attempt', True), ('run_id', 999), ('id', '200'),
    ('name', 'another-macos-job'), ('labels', ['ubuntu-latest']),
    ('runner_name', 'GitHub Actions 123'), ('runner_id', 123),
    ('status', 'queued'), ('conclusion', 'skipped'),
    ('steps', [{'name': 'Set up job', 'conclusion': 'failure'}]),
    ('steps', [{'name': 'tests', 'conclusion': 'timed_out'}]),
])
def test_executed_or_unexpected_jobs_cannot_be_retried(api, key, value):
    api.jobs[0][key] = value
    assert decide(api)['retried'] is False
    assert not api.posts


@pytest.mark.parametrize('missing', ['steps', 'runner_id', 'runner_name', 'run_attempt'])
def test_missing_allocation_evidence_is_not_assumed(api, missing):
    del api.jobs[0][missing]
    assert decide(api)['retried'] is False
    assert not api.posts


@pytest.mark.parametrize('annotations', [
    [], [{'annotation_level': 'notice', 'message': recovery.ALLOCATION_FAILURE}],
    [{'annotation_level': 'failure', 'message': 'The operation was canceled.'}],
    [{'annotation_level': 'failure', 'message': 'Due to capacity constraints, jobs may queue.'}],
])
def test_cancellation_or_capacity_notice_alone_is_not_enough(api, annotations):
    api.annotations = annotations
    assert decide(api)['reason'] == 'no confirmed runner allocation failure'
    assert not api.posts


def test_ambiguous_duplicate_jobs_are_not_retried(api):
    api.jobs.append(dict(api.jobs[0], id=201))
    assert decide(api)['retried'] is False
    assert not api.posts


@pytest.mark.parametrize('change', ['newer-run', 'missing-run', 'closed-pr', 'updated-pr', 'different-head-repo'])
def test_stale_pull_request_work_is_not_revived(api, change):
    if change == 'newer-run':
        api.recent.append(dict(api.run, id=101))
    elif change == 'missing-run':
        api.recent = []
    elif change == 'closed-pr':
        api.pulls = []
    elif change == 'updated-pr':
        api.pulls[0]['head']['sha'] = 'b' * 40
    else:
        api.pulls[0]['head']['repo']['id'] = 21
    assert decide(api)['reason'] == 'source run is stale'
    assert not api.posts


def test_unrelated_fork_with_same_branch_does_not_supersede_run(api):
    api.recent.append(dict(api.run, id=101, head_repository={'id': 21}))
    assert decide(api)['retried'] is True


@pytest.mark.parametrize('event', ['push', 'merge_group'])
@pytest.mark.parametrize('ref_state', ['current', 'advanced', 'deleted', 'prefix-collision'])
def test_branch_and_queue_refs_must_still_identify_the_tested_commit(api, event, ref_state):
    api.run['event'] = event
    api.recent = [deepcopy(api.run)]
    if ref_state == 'advanced':
        api.refs[0]['object']['sha'] = 'b' * 40
    elif ref_state == 'deleted':
        api.refs = []
    elif ref_state == 'prefix-collision':
        api.refs[0]['ref'] += '-other'
    assert decide(api)['retried'] is (ref_state == 'current')
    assert bool(api.posts) is (ref_state == 'current')


@pytest.mark.parametrize('event', ['schedule', 'workflow_dispatch'])
def test_scheduled_and_manual_snapshots_remain_useful_until_superseded(api, event):
    api.run['event'] = event
    api.recent = [deepcopy(api.run)]
    api.refs = []
    api.pulls = []
    assert decide(api)['retried'] is True


@pytest.mark.parametrize('race', ['manual-retry', 'newer-run', 'pr-update', 'metadata-change'])
def test_recheck_before_write_refuses_races(api, race):
    def mutate():
        if race == 'manual-retry':
            api.run['run_attempt'] = 2
        elif race == 'newer-run':
            api.recent.append(dict(api.run, id=101))
        elif race == 'pr-update':
            api.pulls[0]['head']['sha'] = 'b' * 40
        else:
            api.run['updated_at'] = 'changed'

    api.before_final_read = mutate
    assert decide(api)['retried'] is False
    assert not api.posts


def test_old_event_cannot_retry_a_run_that_someone_already_retried(api):
    event = deepcopy(api.run)
    api.run['run_attempt'] = 2
    assert recovery.recover(api, event)['retried'] is False
    assert not api.posts


def test_api_failure_before_write_cannot_requeue_work(api, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError('owned API outage')

    monkeypatch.setattr(api, 'rows', fail)
    with pytest.raises(RuntimeError, match='owned API outage'):
        decide(api)
    assert not api.posts


def test_gh_uses_argument_vector_bounded_timeout_and_all_pages(monkeypatch):
    calls = []

    def execute(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=json.dumps([{'jobs': [{'id': 1}]}, {'jobs': [{'id': 2}]}]))

    monkeypatch.setattr(recovery, 'subprocess', SimpleNamespace(run=execute))
    client = recovery.GitHub('owner/raptor')
    assert client.rows('actions/runs/100/attempts/1/jobs?per_page=100', 'jobs') == [{'id': 1}, {'id': 2}]
    command, options = calls[0]
    assert command == ['gh', 'api', '--method', 'GET',
                       'repos/owner/raptor/actions/runs/100/attempts/1/jobs?per_page=100', '--paginate', '--slurp']
    assert options == dict(check=True, capture_output=True, text=True, timeout=45)
    assert client.request('check-runs/200/annotations?per_page=100', paginate=True) == [
        {'jobs': [{'id': 1}]}, {'jobs': [{'id': 2}]}]


def test_request_failure_is_not_swallowed(monkeypatch):
    def fail(command, **kwargs):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(recovery, 'subprocess', SimpleNamespace(run=fail))
    with pytest.raises(subprocess.CalledProcessError):
        recovery.GitHub('owner/raptor').request('actions/runs/100')


def test_cli_writes_auditable_summary_without_mutating_existing_content(api, monkeypatch, tmp_path):
    source = tmp_path / 'event.json'
    source.write_text(json.dumps({'workflow_run': api.run}))
    summary = tmp_path / 'summary.md'
    summary.write_text('Earlier summary\n')
    monkeypatch.setenv('GITHUB_EVENT_PATH', str(source))
    monkeypatch.setenv('GITHUB_REPOSITORY', api.repository)
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    monkeypatch.setattr(recovery, 'GitHub', lambda _: api)
    assert recovery.main(['--apply']) == 0
    assert summary.read_text().startswith('Earlier summary\n')
    assert '"job_id": 200' in summary.read_text()
    assert api.posts == ['actions/jobs/200/rerun']


def test_recovery_workflow_matches_sources_and_only_loads_trusted_code():
    workflow = _workflow_source((ROOT / '.github/workflows/macos-runner-recovery.yml').read_text())
    trigger = workflow['on']['workflow_run']
    names = trigger['workflows']
    assert isinstance(names, list) and all(isinstance(name, str) for name in names)
    expected = {_workflow_source((ROOT / source).read_text())['name'] for source in recovery.MACOS_JOBS}
    assert set(names) == expected
    assert trigger.get('types') == ['completed']
    assert workflow.get('permissions') == {}
    jobs = workflow['jobs']
    recover = jobs['recover']
    assert recover.get('runs-on') == 'ubuntu-latest'
    condition = recover.get('if', '')
    assert 'github.event.workflow_run.run_attempt == 1' in condition
    assert "github.event.workflow_run.conclusion == 'failure'" in condition
    assert "github.event.workflow_run.conclusion == 'timed_out'" in condition
    steps = recover['steps']
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    checkouts = [step for step in steps if step.get('uses', '').startswith('actions/checkout@')]
    assert len(checkouts) == 1, 'trusted recovery checkout missing or ambiguous'
    command = 'python3 .github/scripts/retry_macos_allocation.py --apply'
    def invokes_recovery(step):
        run = step.get('run', '')
        assert isinstance(run, str), 'literal recovery script required'
        commands = [line.strip() for line in run.splitlines()
                    if line.strip() and not line.lstrip().startswith('#')]
        return commands == [command]
    assert sum(invokes_recovery(step) for step in steps) == 1, 'recovery command missing or ambiguous'
    for job in jobs.values():
        for step in job.get('steps', []):
            action = step.get('uses', '')
            assert not action.startswith(('actions/cache', 'actions/download-artifact'))
            if action.startswith('actions/checkout@'):
                inputs = step.get('with', {})
                assert inputs.get('ref') == '${{ github.sha }}'
                assert inputs.get('persist-credentials') == 'false'
    # Protect the report-only job directly; do not mirror a workflow-wide
    # run-block count that rejects unrelated harmless reporting steps.
    assert _retry_limit_script((ROOT / '.github/workflows/macos-runner-recovery.yml').read_text()).strip()


def test_inspection_is_read_only_by_default(api):
    result = recovery.recover(api, deepcopy(api.run))
    assert result['retried'] is False
    assert result['would_retry'] is True
    assert not api.posts


@pytest.mark.parametrize('url', [
    '', 'https://other.example/repos/owner/raptor/check-runs/300',
    'https://api.github.com/repos/another/repository/check-runs/300',
    'https://api.github.com/repos/owner/raptor/actions/jobs/200/rerun',
])
def test_check_evidence_must_belong_to_this_repository(api, url):
    api.jobs[0]['check_run_url'] = url
    assert decide(api)['retried'] is False
    assert not api.posts


def test_deleted_unrelated_fork_metadata_does_not_break_freshness_check(api):
    api.recent.append(dict(api.run, id=101, head_repository=None))
    assert decide(api)['retried'] is True



def _retry_limit_script(workflow):
    job = _workflow_source(workflow)['jobs']['retry-limit']
    assert job.get('runs-on') == 'ubuntu-latest'
    assert job.get('permissions') == {}
    assert job.get('timeout-minutes') == '2'
    condition = job.get('if', '')
    assert 'github.event.workflow_run.run_attempt == 2 &&' in condition
    assert "conclusion == 'failure'" in condition
    assert "conclusion == 'timed_out'" in condition
    steps = job.get('steps')
    assert isinstance(steps, list) and len(steps) == 1
    step = steps[0]
    assert isinstance(step, dict) and 'uses' not in step
    assert step.get('shell') == 'bash'
    body = step.get('run')
    assert isinstance(body, str) and body.strip(), 'retry-limit script missing'
    return body


def test_retry_limit_report_runs_without_checkout_or_api_access(tmp_path):
    import os

    # Exercise the actual decoded report script, retaining no-checkout and
    # no-permissions field checks. No recovery/API command is executed here.
    workflow = (ROOT / '.github/workflows/macos-runner-recovery.yml').read_text()
    script = _retry_limit_script(workflow)
    summary = tmp_path / 'summary.md'
    summary.write_text('Earlier summary\n')
    result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', script],
                            cwd=tmp_path, capture_output=True, text=True, check=True,
                            env={**os.environ, 'GITHUB_STEP_SUMMARY': str(summary)})
    assert summary.read_text() == 'Earlier summary\n' + result.stdout
    assert 'already on attempt 2' in result.stdout
    assert 'no further retry was requested' in result.stdout
    assert 'no assigned runner' in result.stdout
    assert 'manual rerun remains available' in result.stdout


@pytest.fixture
def recovery_report(tmp_path, monkeypatch):
    assert Path(recovery.__file__).resolve() == ROOT / '.github/scripts/retry_macos_allocation.py'
    event = tmp_path / 'event.json'
    event.write_text(json.dumps({'workflow_run': {'id': 7}}))
    summary = tmp_path / 'summary'
    decision = {'retried': False, 'reason': 'owned inspection decision'}
    client = object()
    calls = []

    def constructor(repository):
        assert repository == 'owner/owned'
        return client

    def decide(fake_client, run, *, apply):
        assert fake_client is client and run == {'id': 7}
        calls.append(apply)
        return deepcopy(decision)

    monkeypatch.setattr(recovery, 'GitHub', constructor)
    monkeypatch.setattr(recovery, 'recover', decide)
    monkeypatch.setenv('GITHUB_EVENT_PATH', str(event))
    monkeypatch.setenv('GITHUB_REPOSITORY', 'owner/owned')
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    return SimpleNamespace(event=event, summary=summary, decision=decision, calls=calls)


def _recovery_summary_sink(monkeypatch, summary, stage, error, close_error=None):
    events = []
    real_open = Path.open

    class Sink:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()

        def write(self, text):
            events.append('write')
            if stage == 'write':
                raise error
            return len(text)

        def close(self):
            events.append('close')
            if close_error is not None:
                raise close_error
            if stage == 'close':
                raise error

    def opened(path, *args, **kwargs):
        if path != summary:
            return real_open(path, *args, **kwargs)
        events.append('open')
        if stage == 'open':
            raise error
        return Sink()

    monkeypatch.setattr(Path, 'open', opened)
    return events


def _assert_inspection_report(state, capsys):
    assert state.calls == [False], 'reporting changed or repeated the decision call'
    assert json.loads(capsys.readouterr().out) == state.decision


@pytest.mark.parametrize('stage', ['open', 'write', 'close'])
def test_recovery_summary_io_cannot_invalidate_decision(recovery_report, monkeypatch, capsys, stage):
    state = recovery_report
    events = _recovery_summary_sink(monkeypatch, state.summary, stage, OSError('owned summary refusal'))
    assert recovery.main([]) == 0
    _assert_inspection_report(state, capsys)
    assert events.count('close') == (0 if stage == 'open' else 1)


def test_recovery_summary_environment_is_optional(recovery_report, monkeypatch, capsys):
    state = recovery_report
    monkeypatch.delenv('GITHUB_STEP_SUMMARY')
    events = _recovery_summary_sink(monkeypatch, state.summary, 'open', AssertionError('absent sink opened'))
    assert recovery.main([]) == 0
    _assert_inspection_report(state, capsys)
    assert events == []


@pytest.mark.parametrize('stage', ['open', 'write', 'close'])
@pytest.mark.parametrize('kind', ['interrupt', 'exit'])
def test_recovery_summary_preserves_protected_stops(recovery_report, monkeypatch, capsys, stage, kind):
    state = recovery_report
    error = KeyboardInterrupt('owned reporting stop') if kind == 'interrupt' else SystemExit(17)
    _recovery_summary_sink(monkeypatch, state.summary, stage, error)
    with pytest.raises(type(error)) as caught:
        recovery.main([])
    assert caught.value is error
    _assert_inspection_report(state, capsys)


@pytest.mark.parametrize('kind', ['interrupt', 'exit'])
def test_recovery_summary_close_io_preserves_protected_write_stop(recovery_report, monkeypatch, capsys, kind):
    state = recovery_report
    error = KeyboardInterrupt('owned write stop') if kind == 'interrupt' else SystemExit(17)
    events = _recovery_summary_sink(monkeypatch, state.summary, 'write', error,
                                    close_error=OSError('owned close refusal'))
    with pytest.raises(type(error)) as caught:
        recovery.main([])
    assert caught.value is error and events.count('close') == 1
    _assert_inspection_report(state, capsys)


def test_recovery_decision_failure_stays_fatal(recovery_report, monkeypatch, capsys):
    state = recovery_report
    error = OSError('owned decision failure')

    def fail(*args, **kwargs):
        state.calls.append(kwargs['apply'])
        raise error

    monkeypatch.setattr(recovery, 'recover', fail)
    with pytest.raises(OSError) as caught:
        recovery.main([])
    assert caught.value is error and state.calls == [False]
    assert not state.summary.exists() and capsys.readouterr().out == ''


def test_recovery_event_read_failure_stays_fatal(recovery_report, capsys):
    state = recovery_report
    state.event.unlink()
    with pytest.raises(FileNotFoundError):
        recovery.main([])
    assert state.calls == [] and not state.summary.exists()
    assert capsys.readouterr().out == ''


def test_recovery_empty_summary_target_keeps_logged_decision(recovery_report, monkeypatch, capsys):
    state = recovery_report
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', '')
    assert recovery.main([]) == 0
    _assert_inspection_report(state, capsys)
    assert not state.summary.exists()


def _owned_recovery_workflow():
    """Stable source fixture: live workflows supply titles, not layout."""
    names = [_workflow_source((ROOT / path).read_text())['name'] for path in recovery.MACOS_JOBS]
    return ('name: Owned recovery source fixture\non:\n  workflow_run:\n    workflows: ' + json.dumps(names) + '\n    types: [completed]\n' + '''
permissions: {}
jobs:
  recover:
    if: >-
      github.event.workflow_run.run_attempt == 1 &&
      (github.event.workflow_run.conclusion == 'failure' ||
       github.event.workflow_run.conclusion == 'timed_out')
    runs-on: ubuntu-latest
    permissions: {contents: read, actions: write, checks: read, pull-requests: read}
    steps:
      - uses: actions/checkout@owned-source-only
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
      - name: Owned recovery command
        run: |
          python3 .github/scripts/retry_macos_allocation.py --apply
  retry-limit:
    if: >-
      github.event.workflow_run.run_attempt == 2 &&
      (github.event.workflow_run.conclusion == 'failure' ||
       github.event.workflow_run.conclusion == 'timed_out')
    runs-on: ubuntu-latest
    timeout-minutes: 2
    permissions: {}
    steps:
      - name: Owned report
        shell: bash
        run: |
          echo owned-source-only
''')


@pytest.mark.parametrize('variant,accepted', [
    ('original', True), ('block-workflows', True), ('extra-report-run', True), ('named-report-run', True), ('command-with-comments', True),
    ('ref-env-decoy', False), ('credentials-env-decoy', False),
    ('attempt-comment-decoy', False), ('command-comment-decoy', False),
])
def test_recovery_workflow_checks_actual_fields_not_unrelated_text(monkeypatch, variant, accepted):
    path = ROOT / '.github/workflows/macos-runner-recovery.yml'
    original_read = Path.read_text
    source = _owned_recovery_workflow()
    if variant == 'block-workflows':
        match = re.search(r'(?m)^    workflows: (\[[^\n]+\])$', source)
        names = ast.literal_eval(match[1])
        source = source.replace(match[0], '    workflows:\n' + '\n'.join('      - ' + json.dumps(name) for name in names), 1)
    elif variant == 'extra-report-run':
        source = source.replace('    steps:\n', '    steps:\n      - run: echo owned-source-only\n', 1)
    elif variant == 'command-with-comments':
        command = '          python3 .github/scripts/retry_macos_allocation.py --apply'
        source = source.replace(command, '          # Explain the trusted invocation.\n' + command + '\n          # Keep its result.', 1)
    elif variant == 'named-report-run':
        source = source.replace('    steps:\n', '    steps:\n      - name: Owned extra report\n        run: echo owned-source-only\n', 1)
    elif variant == 'ref-env-decoy':
        source = source.replace('ref: ${{ github.sha }}', 'ref: ${{ github.event.workflow_run.head_branch }}', 1)
        source = source.replace('        with:\n', '        env:\n          DECOY: "ref: ${{ github.sha }}"\n        with:\n', 1)
    elif variant == 'credentials-env-decoy':
        source = source.replace('persist-credentials: false', 'persist-credentials: true', 1)
        source = source.replace('        with:\n', '        env:\n          DECOY: "persist-credentials: false"\n        with:\n', 1)
    elif variant == 'attempt-comment-decoy':
        source = source.replace('run_attempt == 1', 'run_attempt >= 1', 1)
        source = '# github.event.workflow_run.run_attempt == 1\n' + source
    elif variant == 'command-comment-decoy':
        command = '          python3 .github/scripts/retry_macos_allocation.py --apply'
        assert source.count(command) == 1
        source = source.replace(command, '          echo owned-source-only\n          # ' + command, 1)
    else:
        assert variant == 'original'
    monkeypatch.setattr(Path, 'read_text', lambda p, *a, **k: source if p == path else original_read(p, *a, **k))
    if accepted:
        test_recovery_workflow_matches_sources_and_only_loads_trusted_code()
    else:
        with pytest.raises(AssertionError):
            test_recovery_workflow_matches_sources_and_only_loads_trusted_code()


@pytest.mark.parametrize('variant,accepted', [
    ('original', True), ('quoted-job', True), ('inline-condition', True),
    ('inline-script', True), ('multiline-permissions', True),
    ('nonempty-permissions', False), ('checkout-first', False), ('duplicate-job', False),
])
def test_retry_limit_source_reads_actual_job_values(variant, accepted):
    source = _owned_recovery_workflow()
    if variant == 'quoted-job':
        source = source.replace('  retry-limit:\n', '  "retry-limit":\n', 1)
    elif variant == 'inline-condition':
        header, tail = source.split('  retry-limit:\n', 1)
        match = re.search(r'    if: >-\n((?:      .*\n)+)', tail)
        condition = ' '.join(line.strip() for line in match[1].splitlines())
        tail = tail.replace(match[0], '    if: ' + json.dumps(condition) + '\n', 1)
        source = header + '  retry-limit:\n' + tail
    elif variant == 'inline-script':
        script = _retry_limit_script(source)
        header, tail = source.split('  retry-limit:\n', 1)
        match = re.search(r'        run: \|\n((?:          .*\n|\n)+)', tail)
        tail = tail.replace(match[0], '        run: ' + json.dumps(script) + '\n', 1)
        source = header + '  retry-limit:\n' + tail
    elif variant == 'multiline-permissions':
        header, tail = source.split('  retry-limit:\n', 1)
        source = header + '  retry-limit:\n' + tail.replace('    permissions: {}', '    permissions: {\n    }', 1)
    elif variant == 'nonempty-permissions':
        header, tail = source.split('  retry-limit:\n', 1)
        source = header + '  retry-limit:\n' + tail.replace('    permissions: {}', '    permissions: {contents: read}', 1)
    elif variant == 'checkout-first':
        source = source.replace('      - name: Owned report',
                                '      - uses: actions/checkout@owned', 1)
    elif variant == 'duplicate-job':
        tail = source.split('  retry-limit:\n', 1)[1]
        source += '\n  retry-limit:\n' + tail
    else:
        assert variant == 'original'
    if accepted:
        assert _retry_limit_script(source).strip()
    else:
        with pytest.raises(AssertionError):
            _retry_limit_script(source)
