"""A deduplicated census must still execute on every supported event."""

import ast
import sys
from unittest.mock import patch as _import_path_patch
import json
from pathlib import Path
import re
import shlex

import pytest

ROOT = Path(__file__).resolve().parents[2]

with _import_path_patch.object(sys, "path", [str(ROOT / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as workflow_source

if (workflow_source.__file__ is None
        or Path(workflow_source.__file__).resolve()
        != (ROOT / '.github/scripts' / 'ci_workflow_yaml.py').resolve()):
    raise ImportError('workflow source reader belongs to a different checkout')
CENSUS = ".github/tests/test_redos_idiom_census.py"
AUTOMATIC = {"pull_request", "push", "merge_group"}
FULL = {"schedule", "workflow_dispatch"}


def _workflow(name):
    return (ROOT / ".github/workflows" / name).read_text()


def _source(workflow):
    try:
        return workflow_source.load_mapping(workflow)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc


def _triggers(workflow):
    events = _source(workflow).get('on')
    assert isinstance(events, dict), 'literal workflow events required'
    return events


def _job(workflow, name):
    job = _source(workflow)['jobs'][name]
    assert isinstance(job, dict), 'literal job required'
    return job


def _step(job, identity):
    steps = job.get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    owners = [step for step in steps if step.get('id') == identity]
    assert len(owners) == 1, 'missing or ambiguous owner: ' + identity
    return owners[0]


def _command(step):
    body = step.get('run')
    assert isinstance(body, str), 'literal command required'
    return shlex.split(body, comments=True)


def _option(command, option):
    values = []
    for index, word in enumerate(command):
        if word == option:
            assert index + 1 < len(command), 'missing option value: ' + option
            values.append(command[index + 1])
        elif word.startswith(option + '='):
            values.append(word.split('=', 1)[1])
    assert len(values) == 1, 'missing or ambiguous option: ' + option
    return values[0]


def _pytest_command(step):
    command = _command(step)
    assert command[:3] in (['python', '-m', 'pytest'], ['python3', '-m', 'pytest'])
    return command


def _budget_step(job):
    owners = []
    for step in job['steps']:
        if 'run' not in step:
            continue
        command = _command(step)
        if len(command) < 2 or command[0] not in ('python', 'python3') or command[1] != '.github/scripts/check_skip_budget.py':
            continue
        if _option(command, '--lane') == 'redos-census':
            # This role must enforce the recorded default, not rewrite it,
            # print help, report only, or choose an unrecorded alternate.
            for word in command[2:]:
                assert word != '-h', 'budget help does not enforce coverage'
                if word.startswith('--'):
                    option = word.split('=', 1)[0]
                    assert not any(mode.startswith(option) for mode in (
                        '--report-only', '--write-baseline', '--baseline', '--help',
                    )), 'non-enforcing budget mode: ' + option
            owners.append(step)
    assert len(owners) == 1, 'missing or ambiguous ReDoS budget command'
    return owners[0]


def _condition_allows(expression, *, event, outcome, cancelled):
    """Evaluate the small Boolean subset used by the fallback gate."""
    expression = expression.removeprefix("${{").removesuffix("}}").strip()
    expression = expression.replace("!cancelled()", "active")
    expression = expression.replace("github.event_name", "event")
    expression = expression.replace("steps.ci_tests.outcome", "outcome")
    expression = expression.replace("&&", " and ").replace("||", " or ")
    values = {"event": event, "outcome": outcome, "active": not cancelled}

    def value(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.BoolOp):
            items = [value(item) for item in node.values]
            return all(items) if isinstance(node.op, ast.And) else any(items)
        if isinstance(node, ast.Compare):
            assert len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq)
            return value(node.left) == value(node.comparators[0])
        raise AssertionError(f"unhandled workflow gate: {ast.dump(node)}")

    return value(ast.parse(expression, mode="eval").body)


@pytest.mark.parametrize("event", sorted(AUTOMATIC | FULL))
def test_census_has_exactly_one_owner_for_each_event(event):
    lint = _workflow("lint.yml")
    suite = _workflow("tests.yml")
    assert set(_triggers(suite)) == AUTOMATIC | FULL
    triggers = _triggers(lint)
    assert AUTOMATIC <= set(triggers)
    assert all(not isinstance(config, dict) or not {'paths', 'paths-ignore'} & config.keys()
               for config in triggers.values())
    for shared in ('pull_request', 'push'):
        assert triggers[shared].get('branches') == ['main']

    lint_owner = _step(_job(lint, 'repo-invariants'), 'redos_census')
    assert CENSUS in _pytest_command(lint_owner)
    ci = _job(suite, 'ci-lint-tests')
    main = _pytest_command(_step(ci, 'ci_tests'))
    assert _option(main, '--ignore') == CENSUS
    fallback = _step(ci, 'full_redos')
    assert CENSUS in _pytest_command(fallback)
    condition = fallback.get('if')
    assert isinstance(condition, str), 'fallback condition missing'
    for outcome in ("success", "failure", "skipped"):
        for cancelled in (False, True):
            runs = _condition_allows(condition, event=event, outcome=outcome, cancelled=cancelled)
            assert runs == (event in FULL and outcome != "skipped" and not cancelled)
    assert int(event in AUTOMATIC) + int(_condition_allows(
        condition, event=event, outcome="success", cancelled=False,
    )) == 1


def test_both_census_owners_reject_skipped_checks():
    baseline = json.loads((ROOT / ".github/scripts/skip_budget_baseline.json").read_text())
    assert baseline["redos-census"]["skips"] == 0
    for workflow, job, owner in (
        ('lint.yml', 'repo-invariants', 'redos_census'),
        ('tests.yml', 'ci-lint-tests', 'full_redos'),
    ):
        body = _job(_workflow(workflow), job)
        check = _budget_step(body)
        command = _command(check)
        assert _option(command, '--lane') == 'redos-census'
        assert '--full' in command
        emitted = _option(_pytest_command(_step(body, owner)), '--junitxml')
        assert _option(command, '--junit-xml') == emitted



def _owned_redos_sources():
    lint = """name: Owned lint
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
  merge_group:
concurrency:
  group: owned-lint
jobs:
  repo-invariants:
    steps:
      - name: Run ReDoS idiom census
        id: redos_census
        run: |
          python -m pytest OWNED_CENSUS -q --junitxml="$RUNNER_TEMP/lint-redos.xml"
      - name: Require complete ReDoS census execution
        run: |
          python3 .github/scripts/check_skip_budget.py --lane redos-census --full --junit-xml "$RUNNER_TEMP/lint-redos.xml"
"""
    suite = """name: Owned suite
on:
  pull_request:
  push:
  merge_group:
  schedule:
    - cron: '0 1 * * *'
  workflow_dispatch:
concurrency:
  group: owned-suite
jobs:
  ci-lint-tests:
    steps:
      - name: Run CI filter-coverage tests
        id: ci_tests
        run: |
          python -m pytest .github/tests --ignore=OWNED_CENSUS
      - name: Run ReDoS census for full-suite events
        id: full_redos
        if: ${{ !cancelled() && (steps.ci_tests.outcome == 'success' || steps.ci_tests.outcome == 'failure') && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') }}
        run: |
          python -m pytest OWNED_CENSUS -q --junitxml="$RUNNER_TEMP/suite-redos.xml"
      - name: Require complete ReDoS census execution
        run: |
          python3 .github/scripts/check_skip_budget.py --lane redos-census --full --junit-xml "$RUNNER_TEMP/suite-redos.xml"
"""
    return {'lint.yml': lint.replace('OWNED_CENSUS', CENSUS),
            'tests.yml': suite.replace('OWNED_CENSUS', CENSUS)}


@pytest.mark.parametrize('variant,accepted', [
    ('original', True), ('renamed-labels', True), ('flow-events', True),
    ('quoted-condition', True), ('strip-block', True), ('equals-options', True),
    ('echo-budget', False), ('wrong-lane-env-decoy', False), ('duplicate-id', False), ('duplicate-lane', False),
    ('report-budget', False), ('write-budget', False), ('override-budget', False), ('abbreviated-write-budget', False), ('help-budget', False),
])
def test_declared_redos_owners_use_fields_and_real_budget_command(monkeypatch, variant, accepted):
    sources = _owned_redos_sources()
    if variant == 'renamed-labels':
        sources = {name: re.sub(r'(?m)^(      - name: ).+$', r'\1Owned display label', text)
                   for name, text in sources.items()}
    elif variant == 'flow-events':
        for name, text in list(sources.items()):
            events = ({event: ({'branches': ['main']} if event in ('push', 'pull_request') else {})
                       for event in AUTOMATIC} if name == 'lint.yml' else
                      {event: ([{'cron': '0 1 * * *'}] if event == 'schedule' else {})
                       for event in AUTOMATIC | FULL})
            prefix, rest = text.split('\non:\n', 1)
            rest = rest.split('\nconcurrency:\n', 1)[1]
            sources[name] = prefix + '\non: ' + json.dumps(events) + '\nconcurrency:\n' + rest
    elif variant == 'quoted-condition':
        sources['tests.yml'] = re.sub(r'(?m)^        if: (.+)$',
                                     lambda m: '        if: ' + json.dumps(m[1]), sources['tests.yml'])
    elif variant == 'strip-block':
        sources = {name: text.replace('run: |\n', 'run: |-\n') for name, text in sources.items()}
    elif variant == 'equals-options':
        sources = {name: text.replace('--lane redos-census', '--lane=redos-census').replace(
            '--junit-xml ', '--junit-xml=') for name, text in sources.items()}
    elif variant == 'duplicate-lane':
        sources = {name: text.replace('--lane redos-census', '--lane redos-census --lane ci-lint')
                   for name, text in sources.items()}
    elif variant in ('report-budget', 'write-budget', 'override-budget', 'abbreviated-write-budget', 'help-budget'):
        extra = {'report-budget': '--report-only', 'write-budget': '--write-baseline',
                 'override-budget': '--baseline=owned-missing.json', 'abbreviated-write-budget': '--write',
                 'help-budget': '-h'}[variant]
        sources = {name: text.replace('--lane redos-census --full', '--lane redos-census --full ' + extra)
                   for name, text in sources.items()}
    elif variant == 'echo-budget':
        sources = {name: text.replace('python3 .github/scripts/check_skip_budget.py', 'echo')
                   for name, text in sources.items()}
    elif variant == 'wrong-lane-env-decoy':
        sources = {name: text.replace('--lane redos-census --full', '--lane ci-lint --full').replace(
            '      - name: Require complete ReDoS census execution\n',
            '      - name: Require complete ReDoS census execution\n        env:\n          DECOY: "--lane redos-census --full"\n')
                   for name, text in sources.items()}
    elif variant == 'duplicate-id':
        extra = ('      - name: Owned duplicate identity\n        id: redos_census\n'
                 '        run: |\n          python -m pytest ' + CENSUS + ' -q --junitxml="$RUNNER_TEMP/extra.xml"\n')
        sources['lint.yml'] += extra
    else:
        assert variant == 'original'
    monkeypatch.setitem(globals(), '_workflow', lambda name: sources[name])
    if accepted:
        for event in sorted(AUTOMATIC | FULL):
            test_census_has_exactly_one_owner_for_each_event(event)
        test_both_census_owners_reject_skipped_checks()
    elif variant == 'duplicate-id':
        with pytest.raises(AssertionError):
            test_census_has_exactly_one_owner_for_each_event('push')
    else:
        with pytest.raises(AssertionError):
            test_both_census_owners_reject_skipped_checks()
