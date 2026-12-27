import contextlib
import importlib.util
import builtins
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

WORKFLOWS = ['tests.yml', 'preflight.yml', 'sandbox-wrappers.yml']

_SPEC = importlib.util.spec_from_file_location('aggregate_workflow_source', Path(__file__).resolve().parents[1] / 'scripts/ci_workflow_yaml.py')
_SOURCE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_SOURCE)


def workflow_source(name):
    return (Path(__file__).resolve().parents[1] / 'workflows' / name).read_text()


def aggregate_job(workflow):
    jobs = _SOURCE.load_mapping(workflow).get('jobs')
    assert isinstance(jobs, dict), 'literal workflow jobs required'
    owners = [body for name,body in jobs.items() if re.fullmatch(r'[\w-]+-passed', name)]
    assert len(owners) == 1 and isinstance(owners[0], dict), 'missing or ambiguous aggregate gate owner'
    return owners[0]


def aggregate_step(workflow):
    items = aggregate_job(workflow).get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    candidates = [item for item in items if item.get('shell') == 'python']
    assert len(candidates) == 1, 'missing or ambiguous aggregate Python step'
    return candidates[0]


def source_script(workflow):
    program = aggregate_step(workflow).get('run')
    assert isinstance(program, str), 'aggregate Python step must own a literal run field'
    return program


@pytest.fixture(params=WORKFLOWS)
def gate_script(request):
    return compile(source_script(workflow_source(request.param)), request.param, 'exec')


def needs_spec(workflow):
    names = aggregate_job(workflow).get('needs')
    assert isinstance(names, list) and names and all(isinstance(name, str) for name in names), 'aggregate prerequisites must be explicit'
    payload = aggregate_step(workflow).get('env', {}).get('NEEDS_JSON')
    assert isinstance(payload, str), 'the full needs object must not enter the process environment'
    spec = json.loads(payload)
    assert set(spec) == set(names), 'result mapping drifted from declared prerequisites'
    for name, fields in spec.items():
        assert set(fields) == {'result'}, 'prerequisite outputs must not be forwarded'
        reference = re.fullmatch(r"\$\{\{ needs\['([^']+)'\]\.result \}\}", fields['result'])
        assert reference and reference[1] == name, 'result mapped to the wrong prerequisite'
    return spec


def run(script, needs, pages=None, error=None, summary_error=None, summary_stream=None):
    with tempfile.TemporaryDirectory() as d:
        summary = Path(d) / 'summary.md'
        env = dict(NEEDS_JSON=json.dumps(needs), GITHUB_SERVER_URL='https://github.com',
                   GITHUB_REPOSITORY='owner/repo', GITHUB_RUN_ID='123',
                   GITHUB_RUN_ATTEMPT='2', GITHUB_STEP_SUMMARY=str(summary))
        result = subprocess.CompletedProcess([], 0, json.dumps(pages or []), '')
        api = Mock(return_value=result, side_effect=error)
        process = SimpleNamespace(run=api, SubprocessError=subprocess.SubprocessError)
        real_import = builtins.__import__

        def owned_import(name, *args, **kwargs):
            return process if name == 'subprocess' else real_import(name, *args, **kwargs)

        def summary_open(file, *args, **kwargs):
            if str(file) == str(summary) and summary_error is not None:
                raise summary_error
            if str(file) == str(summary) and summary_stream is not None:
                return summary_stream
            return builtins.open(file, *args, **kwargs)

        namespace = {'__builtins__': dict(vars(builtins), __import__=owned_import,
                                         open=summary_open)}
        output = io.StringIO()
        with patch.dict(os.environ, env), contextlib.redirect_stdout(output):
            try:
                exec(script, namespace)
            except SystemExit as e:
                status = e.code
        return status, output.getvalue(), summary.read_text() if summary.exists() else "", api


def test_gate_reports_failures_without_changing_verdict(gate_script):
    status, out, summary, api = run(gate_script, {'scope': {'result':'success'}, 'acceptance': {'result':'skipped'}})
    assert status == 0 and not api.called and '| acceptance | skipped |' in summary
    job = dict(name='wrappers-macos-latest', conclusion='failure', labels=['macos-latest'], runner_name='', steps=[], html_url='https://github.com/owner/repo/actions/runs/123/job/456')
    status, out, summary, api = run(gate_script, {'scope':{'result':'success'}, 'acceptance':{'result':'failure'}}, [{'jobs':[]},{'jobs':[job]}])
    assert status == 1 and 'Required job acceptance reported failure' in out
    assert 'macos-latest' in out and 'runner=not assigned' in out
    assert 'No failing step was reported' in out and job['html_url'] in summary
    assert '/attempts/2/jobs' in api.call_args.args[0][-1]
    job['steps'] = [{'name':'Run tests', 'conclusion':'failure'}]
    status, out, _, _ = run(gate_script, {'acceptance':{'result':'failure'}}, [{'jobs':[job]}])
    assert status == 1 and 'Failed/cancelled steps: Run tests' in out
    for error in (FileNotFoundError(), subprocess.TimeoutExpired(['gh'],30), subprocess.CalledProcessError(1,['gh'])):
        status, out, summary, _ = run(gate_script, {'acceptance':{'result':'cancelled'}}, error=error)
        assert status == 1 and 'Could not retrieve' in out and '| acceptance | cancelled |' in summary


@pytest.mark.parametrize('name', WORKFLOWS)
def test_real_gate_process_starts_with_oversized_prerequisite_outputs(tmp_path, name):
    workflow = workflow_source(name)
    spec = needs_spec(workflow)
    context = {job: {'result': 'success', 'outputs': {}} for job in spec}
    first = next(iter(context))
    context[first]['outputs']['files'] = 'core/example/tests/test_case.py ' * 8000
    assert len(json.dumps(context).encode()) > 128 * 1024
    results = {job: {'result': data['result']} for job, data in context.items()}
    payload = json.dumps(results)
    assert len(payload.encode()) < 64 * 1024
    summary = tmp_path / 'summary.md'
    env = dict(os.environ, NEEDS_JSON=payload, GITHUB_SERVER_URL='https://github.com',
               GITHUB_REPOSITORY='owner/repo', GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2',
               GITHUB_STEP_SUMMARY=str(summary), GH_TOKEN='owned-token')
    result = subprocess.run([sys.executable, '-I', '-c', source_script(workflow)],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    assert all(f'| {job} | success |' in summary.read_text() for job in spec)


@pytest.mark.parametrize('name', WORKFLOWS)
def test_every_mapped_prerequisite_can_fail_the_gate(name):
    workflow = workflow_source(name)
    spec = needs_spec(workflow)
    script = compile(source_script(workflow), name, 'exec')
    for job in spec:
        results = {key: {'result': 'skipped'} for key in spec}
        results[job]['result'] = 'cancelled'
        status, _, summary, _ = run(script, results)
        assert status == 1 and f'| {job} | cancelled |' in summary


@pytest.mark.parametrize('upstream', ['success', 'skipped', 'failure', 'cancelled'])
@pytest.mark.parametrize('summary_error', [PermissionError('owned denied summary'),
                                         OSError(28, 'owned full summary device')])
def test_summary_io_failure_preserves_upstream_verdict(gate_script, upstream, summary_error):
    status, out, summary, api = run(gate_script, {'tests': {'result': upstream}},
                                    summary_error=summary_error)
    assert status == int(upstream not in ('success', 'skipped'))
    assert '::warning::Could not write job summary.' in out
    assert f'tests: {upstream}' in out
    assert not summary
    if upstream in ('success', 'skipped'):
        assert not api.called
    else:
        assert f'::error::Required job tests reported {upstream}' in out


@pytest.mark.parametrize('name', WORKFLOWS)
def test_real_gate_process_preserves_success_with_unwritable_summary(tmp_path, name):
    # Opening an existing directory as a file genuinely raises OSError,
    # without changing permissions or relying on the runner's effective UID.
    env = dict(os.environ, NEEDS_JSON=json.dumps({'tests': {'result': 'success'}}),
               GITHUB_SERVER_URL='https://github.com', GITHUB_REPOSITORY='owner/repo',
               GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2',
               GITHUB_STEP_SUMMARY=str(tmp_path), GH_TOKEN='owned-unused-token')
    result = subprocess.run([sys.executable, '-I', '-c', source_script(workflow_source(name))],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    assert '::warning::Could not write job summary.' in result.stdout
    assert 'tests: success' in result.stdout


def test_summary_protected_stop_propagates(gate_script):
    with pytest.raises(KeyboardInterrupt):
        run(gate_script, {'tests': {'result': 'success'}}, summary_error=KeyboardInterrupt())


@pytest.mark.parametrize('name', WORKFLOWS)
@pytest.mark.parametrize('addition', ['unrelated-job', 'later-step'])
def test_gate_harness_stays_bound_to_original_owner(name, addition):
    original = workflow_source(name)
    if addition == 'unrelated-job':
        changed = original + '\n  owned-unrelated:\n    steps:\n      - name: Owned unrelated fixture\n        run: |\n          raise AssertionError("must not execute unrelated job")\n'
    else:
        changed = original + '\n      - name: Owned later diagnostic fixture\n        run: |\n          raise AssertionError("must not execute later step")\n'
    script = compile(source_script(changed), name, 'exec')
    assert needs_spec(changed) == needs_spec(original)
    status, output, summary, api = run(script, {'owned': {'result': 'success'}})
    assert status == 0 and not api.called
    assert 'owned: success' in output and '| owned | success |' in summary


@pytest.mark.parametrize('fault', ['missing-owner', 'missing-python', 'ambiguous-python'])
def test_gate_harness_refuses_missing_or_ambiguous_owner(fault):
    source = workflow_source('preflight.yml')
    if fault == 'missing-owner':
        source = source.replace('  preflight-passed:\n', '  owned-unrelated:\n')
    elif fault == 'missing-python':
        source = source.replace('        shell: python\n', '        shell: bash\n')
    else:
        source += '\n      - name: Owned ambiguous Python step\n        shell: python\n        run: |\n          pass\n'
    with pytest.raises(AssertionError):
        source_script(source)


class OwnedSummaryStream:
    def __init__(self, write_error=None, close_error=None):
        self.write_error = write_error
        self.close_error = close_error
        self.closes = 0
        self.writes = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def write(self, text):
        if self.write_error is not None:
            raise self.write_error
        self.writes.append(text)

    def close(self):
        self.closes += 1
        if self.close_error is not None:
            raise self.close_error


@pytest.mark.parametrize('upstream', ['success', 'failure'])
def test_ordinary_summary_write_and_close_faults_keep_upstream_verdict(gate_script, upstream):
    for write_error in (None, OSError(28, 'owned summary write full')):
        stream = OwnedSummaryStream(write_error, OSError(5, 'owned summary close error'))
        status, output, _, _ = run(gate_script, {'owned': {'result': upstream}}, summary_stream=stream)
        assert status == int(upstream == 'failure')
        assert '::warning::Could not write job summary.' in output
        assert stream.closes == 1


@pytest.mark.parametrize('upstream', ['success', 'failure'])
def test_summary_close_fault_cannot_replace_protected_write_stop(gate_script, upstream):
    stop = KeyboardInterrupt('owned protected summary stop')
    stream = OwnedSummaryStream(stop, OSError(5, 'owned summary close error'))
    with pytest.raises(KeyboardInterrupt) as caught:
        run(gate_script, {'owned': {'result': upstream}}, summary_stream=stream)
    assert caught.value is stop
    assert stream.closes == 1


@pytest.mark.parametrize('variant,accepted', [
    ('block', True), ('flow', True), ('quoted-run', True), ('aliases', True),
    ('payload-in-other-step', False), ('output-leak', False),
    ('wrong-reference', False), ('duplicate-python', False),
])
def test_owned_aggregate_reader_binds_program_and_result_payload_to_same_step(variant, accepted):
    program = 'raise AssertionError("must not execute the reader witness")\n'
    expected = {'first': {'result': "${{ needs['first'].result }}"}}
    payload = json.loads(json.dumps(expected))
    if variant == 'output-leak':
        payload['first']['outputs'] = {'files': 'unbounded'}
    elif variant == 'wrong-reference':
        payload['first']['result'] = "${{ needs['other'].result }}"
    item = {'name': 'Gate', 'shell': 'python', 'env': {'NEEDS_JSON': json.dumps(payload)}, 'run': program}
    items = [item]
    if variant == 'payload-in-other-step':
        items.append({'name': 'Unrelated', 'env': item.pop('env'), 'run': 'echo owned\n'})
    elif variant == 'duplicate-python':
        items.append(dict(item))
    owner = {'needs': ['first'], 'steps': items}
    if variant == 'flow':
        text = json.dumps({'jobs': {'owned-passed': owner}})
    else:
        text = ('owned_shell: &shell python\nowned_program: &program ' + json.dumps(program) + '\n' if variant == 'aliases' else '')
        text += 'jobs:\n  owned-passed:\n    needs: [first]\n    steps:\n'
        for step in items:
            text += '      - name: ' + step['name'] + '\n'
            if 'shell' in step:
                text += '        shell: ' + ('*shell' if variant == 'aliases' else step['shell']) + '\n'
            if 'env' in step:
                text += '        env:\n          NEEDS_JSON: >-\n            ' + step['env']['NEEDS_JSON'] + '\n'
            if variant in {'quoted-run', 'aliases'}:
                text += '        run: ' + ('*program' if variant == 'aliases' else json.dumps(step['run'])) + '\n'
            else:
                text += '        run: |\n' + ''.join('          ' + line + '\n' for line in step['run'].splitlines())
    def read():
        assert source_script(text).strip() == program.strip()
        assert needs_spec(text) == expected
    if accepted:
        read()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            read()
