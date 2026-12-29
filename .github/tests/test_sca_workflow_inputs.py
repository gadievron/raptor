"""Check the pull request baseline and self-bump workflow fields as data."""

import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_tests = Path(__file__).resolve().parent
with (
    fresh_module_tree("test_sca_pr_baseline"),
    fresh_module_tree("test_sca_self_bump_report"),
    patch.object(sys, "path", [str(_tests), *sys.path]),
):
    import test_sca_pr_baseline as _baseline
    import test_sca_self_bump_report as _bump

    for _module, _filename in (
        (_baseline, "test_sca_pr_baseline.py"),
        (_bump, "test_sca_self_bump_report.py"),
    ):
        _expected = _tests / _filename
        if _module.__file__ is None or Path(_module.__file__).resolve() != _expected:
            raise ImportError(f"{_filename} belongs to a different checkout")
        _spec = _module.__spec__
        if _spec is None or _spec.loader is None or _spec.origin is None or Path(_spec.origin).resolve() != _expected:
            raise ImportError(f"{_filename} has a foreign import origin")


def test_workflow_keeps_merge_checkout_and_shallow_history():
    checkouts = [item for item in _baseline.workflow_steps()
                 if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(checkouts) == 1
    options = checkouts[0].get('with')
    assert isinstance(options, dict)
    assert options.get('fetch-depth') == '2'
    assert 'ref' not in options
    assert options.get('persist-credentials') == 'false'
    item = _baseline.baseline_step()
    assert item.get('shell') == 'bash'
    script = _baseline.run_script(item)
    assert 'git fetch' not in script
    assert script.index('trap cleanup_baseline EXIT') < script.index('git worktree add')


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('missing-base', False),
    ('duplicate-base', False), ('checkout-env-decoy', False),
    ('checkout-ref-override', False), ('checkout-credentials', False),
    ('missing-cleanup-trap', False),
])
def test_owned_sca_baseline_fields_preserve_checkout_and_cleanup_contract(tmp_path, monkeypatch, variant, accepted):
    reader = _baseline._YAML
    source = reader.load_mapping(_baseline.WORKFLOW.read_text())
    items = source['jobs']['diff']['steps']
    base = next(item for item in items if item.get('id') == 'base_scan')
    base['id'] = 'base_scan'
    checkout = next(item for item in items if str(item.get('uses', '')).startswith('actions/checkout@'))
    if variant == 'renamed-label':
        base['name'] = 'Original base analysis'
    elif variant == 'missing-base':
        base.pop('id')
    elif variant == 'duplicate-base':
        items.append(dict(base))
    elif variant == 'checkout-env-decoy':
        checkout.setdefault('env', {})['fetch-depth'] = checkout['with'].pop('fetch-depth')
    elif variant == 'checkout-ref-override':
        checkout['with']['ref'] = 'main'
    elif variant == 'checkout-credentials':
        checkout['with']['persist-credentials'] = 'true'
    elif variant == 'missing-cleanup-trap':
        base['run'] = base['run'].replace('trap cleanup_baseline EXIT', '# trap removed')
    path = tmp_path / 'workflow.yml'
    path.write_text(json.dumps(source))
    monkeypatch.setitem(vars(_baseline), 'WORKFLOW', path)
    if accepted:
        test_workflow_keeps_merge_checkout_and_shallow_history()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_workflow_keeps_merge_checkout_and_shallow_history()


@pytest.mark.parametrize('variant', ['flow-jobs', 'renamed-label'])
def test_sca_fixture_donor_survives_upstream_label_change(tmp_path, monkeypatch, variant):
    source = _baseline._YAML.load_mapping(_baseline.WORKFLOW.read_text())
    owners = [item for item in source['jobs']['diff']['steps'] if item.get('id') == 'base_scan']
    assert len(owners) == 1
    owners[0]['name'] = 'Upstream presentation change'
    donor = tmp_path / 'donor.yml'
    donor.write_text(json.dumps(source))
    monkeypatch.setitem(vars(_baseline), 'WORKFLOW', donor)
    case = tmp_path / 'case'
    case.mkdir()
    test_owned_sca_baseline_fields_preserve_checkout_and_cleanup_contract(case, monkeypatch, variant, True)
    actual = _baseline._YAML.load_mapping((case / 'workflow.yml').read_text())
    name = next(item['name'] for item in actual['jobs']['diff']['steps'] if item.get('id') == 'base_scan')
    assert name == ('Original base analysis' if variant == 'renamed-label' else 'Upstream presentation change')


def _checkout():
    matches = [item for item in _bump._steps()
               if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(matches) == 1, 'missing or ambiguous checkout'
    return matches[0]


def report_python():
    return _bump.REPORT.read_text()


def test_workflow_owns_report_order_posture_and_token_separation():
    items = _bump._steps()
    harden = _bump.step('harden')['run']
    assert '--self-test \\' in harden and '--no-llm \\' in harden
    bump = _bump.step('bump')['run']
    assert '--apply \\' in bump and '--pr-comment \\' in bump
    assert '> "$RUNNER_TEMP/bump-proposals.md"' in bump
    assert items.index(_bump.step('apply_harden')) < items.index(_bump.step('bump'))
    assert items.index(_bump.step('exclude_workflows')) < items.index(_bump.step('phase_report'))
    assert items.index(_bump.step('phase_report')) < items.index(_bump.step('changes'))
    assembly = _bump.step('phase_report')['run']
    calls = [line.strip() for line in assembly.splitlines() if not line.lstrip().startswith('#')]
    assert calls.count('python3 .github/scripts/sca_self_bump_report.py') == 1
    assert calls.index('git diff --no-ext-diff --binary > "$RUNNER_TEMP/sca-applied.patch"') < calls.index('python3 .github/scripts/sca_self_bump_report.py')
    assert 'git diff --no-ext-diff --binary > "$RUNNER_TEMP/sca-applied.patch"' in assembly
    for identity in ('harden', 'bump', 'phase_report'):
        env = _bump.step(identity).get('env', {})
        assert isinstance(env, dict)
        assert 'GH_TOKEN' not in env and 'GITHUB_TOKEN' not in env
    assert _checkout().get('with', {}).get('persist-credentials') == 'false'
    commit = _bump.step('publish')['run']
    assert 'Every change passed the full' not in commit
    assert 'not functional or native compatibility' in commit
    assert 'gh auth setup-git' in commit and 'git push --force-with-lease' in commit
    assert _bump.step('publish').get('env', {}).get('GH_TOKEN') == '${{ secrets.GITHUB_TOKEN }}'


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-report-label', True), ('missing-report', False),
    ('duplicate-report', False), ('report-env-decoy', False),
    ('inverted-phase-order', False), ('analysis-token', False), ('checkout-credentials', False),
])
def test_owned_self_bump_report_fields_keep_phase_and_token_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = _bump.workflow_source
    original = _bump.WORKFLOW.read_text()
    source = reader.load_mapping(original)
    steps = source['jobs']['self-bump']['steps']
    names = {'Apply harden patch': 'apply_harden',
             "Exclude workflow-file changes (GITHUB_TOKEN can't push them)": 'exclude_workflows',
             'Assemble self-bump PR report': 'phase_report', 'Commit + push branch': 'publish'}
    for item in steps:
        if item.get('name') in names:
            item['id'] = names[item['name']]
    report = next(item for item in steps if item.get('id') == 'phase_report')
    if variant == 'missing-report':
        report.pop('id')
    elif variant == 'duplicate-report':
        steps.append(dict(report))
    elif variant == 'report-env-decoy':
        report['env']['EXAMPLE'] = report.pop('run')
    elif variant == 'inverted-phase-order':
        first = next(i for i, item in enumerate(steps) if item.get('id') == 'apply_harden')
        second = next(i for i, item in enumerate(steps) if item.get('id') == 'bump')
        steps[first], steps[second] = steps[second], steps[first]
    elif variant == 'analysis-token':
        next(item for item in steps if item.get('id') == 'harden').setdefault('env', {})['GH_TOKEN'] = 'owned-example'
    elif variant == 'checkout-credentials':
        next(item for item in steps if str(item.get('uses', '')).startswith('actions/checkout@'))['with']['persist-credentials'] = 'true'
    path = tmp_path / 'workflow.yml'
    path.write_text(original.replace('name: Assemble self-bump PR report', 'name: Summarize phase results')
                    if variant == 'renamed-report-label' else json.dumps(source))
    monkeypatch.setitem(vars(_bump), 'WORKFLOW', path)
    def verify():
        compile(report_python(), '<owned-report-source>', 'exec')
        test_workflow_owns_report_order_posture_and_token_separation()
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()
