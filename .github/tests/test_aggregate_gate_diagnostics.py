"""Isolated Python steps for aggregate diagnostics and replay case discovery."""
from copy import deepcopy
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

WORKFLOWS = ['tests.yml', 'preflight.yml', 'sandbox-wrappers.yml']

_reader_path = Path(__file__).resolve().parents[1] / 'scripts/ci_workflow_yaml.py'
with fresh_module_tree("ci_workflow_yaml"), patch.object(sys, 'path', [str(_reader_path.parent), *sys.path]):
    import ci_workflow_yaml as _workflow_reader
if (_workflow_reader.__file__ is None
        or Path(_workflow_reader.__file__).resolve() != _reader_path):
    raise ImportError('Workflow reader belongs to a different source tree')
if (_workflow_reader.__spec__ is None or _workflow_reader.__spec__.loader is None
        or _workflow_reader.__spec__.origin is None
        or Path(_workflow_reader.__spec__.origin).resolve() != _reader_path):
    raise ImportError('Workflow reader has a foreign import origin')
_SOURCE = _workflow_reader


def workflow_source(name):
    return (Path(__file__).resolve().parents[1] / 'workflows' / name).read_text()


@lru_cache(maxsize=len(WORKFLOWS))
def _aggregate_owner(workflow):
    jobs = _SOURCE.load_mapping(workflow).get('jobs')
    assert isinstance(jobs, dict), 'literal workflow jobs required'
    owners = [body for name,body in jobs.items() if re.fullmatch(r'[\w-]+-passed', name)]
    assert len(owners) == 1 and isinstance(owners[0], dict), 'missing or ambiguous aggregate gate owner'
    return owners[0]


def aggregate_job(workflow):
    return deepcopy(_aggregate_owner(workflow))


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
    report = summary.read_text()
    assert all(f'| {job} | success |' in report for job in spec)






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


ROOT = Path(__file__).resolve().parents[2]


def _workflow_mapping(replay_workflow):
    try:
        return _workflow_reader.load_mapping(replay_workflow)
    except _workflow_reader.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc


@pytest.fixture(scope='module')
def replay_workflow():
    return (ROOT / '.github/workflows/replay-determinism.yml').read_text()


def workflow_steps(replay_workflow, name):
    # Use the same strict source reader as the cache contracts; YAML quoting,
    # folding and aliases belong to the parser, not a second hand-built lexer.
    return _workflow_mapping(replay_workflow)['jobs'][name]['steps']


def step(replay_workflow, name):
    matches = [item for item in workflow_steps(replay_workflow, 'replay-eval-private')
               if item.get('name') == name]
    assert len(matches) == 1, f'expected one step: {name}'
    return matches[0]


def discovery_code(replay_workflow):
    lines = step(replay_workflow, 'Discover local replay cases')['run'].splitlines()
    assert lines[0] == "python3 - <<'PY'" and lines[-1] == 'PY'
    return '\n'.join(lines[1:-1])


def run_discovery(replay_workflow, tmp_path, helper):
    repo = tmp_path / 'repo'
    destination = repo / '.github/evals/replay_eval.py'
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(helper)
    output = tmp_path / 'github-output'
    discovery_env = dict(os.environ, GITHUB_OUTPUT=str(output), PYTHONDONTWRITEBYTECODE='1')
    discovery_env.pop('PYTHONPATH', None)
    code = discovery_code(replay_workflow) + "\nassert 'packages.llm_analysis.agent' not in sys.modules\nassert 'core.llm.client' not in sys.modules\n"
    actual = subprocess.run([sys.executable, '-I', '-c', code], cwd=repo, env=discovery_env,
                            capture_output=True, text=True, timeout=10)
    return actual, output


@pytest.mark.parametrize('paths,present', [
    ([], False),
    (['core/audit/corpus/replay-cases/'], False),
    (['core/audit/corpus/replay-cases/one/notes.txt'], False),
    (['core/audit/corpus/replay-cases/one/llm-transcript.jsonl'], True),
    (['core/audit/corpus/replay-cases/group/one/llm-transcript.jsonl'], True),
    (['core/audit/corpus/replay-cases/one/llm-transcript.jsonl/'], False),
    (['unrelated/llm-transcript.jsonl'], False),
])
def test_native_discovery_reuses_the_lane_case_contract(replay_workflow, tmp_path, paths, present):
    for name in paths:
        path = tmp_path / 'repo' / name
        if name.endswith('/'):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            # Even an invalid transcript must request full deps, never be
            # mistaken for absence and hidden behind the expected skip.
            path.write_text('invalid transcript fixture')
    actual, output = run_discovery(replay_workflow, tmp_path,
                                   (ROOT / '.github/evals/replay_eval.py').read_text())
    assert actual.returncode == 0, actual.stdout + actual.stderr
    assert output.read_text() == f'present={str(present).lower()}\n'


def test_discovery_failure_cannot_publish_an_absent_corpus(replay_workflow, tmp_path):
    actual, output = run_discovery(replay_workflow, tmp_path,
                                   "def discover_cases():\n    raise OSError('owned discovery failure')\n")
    assert actual.returncode != 0
    assert 'owned discovery failure' in actual.stderr
    assert not output.exists()
