"""Pure workflow-source contracts for tier marker and worker selection."""
from __future__ import annotations

import ast
import shlex
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(ROOT / ".github/scripts"), *sys.path]):
    import ci_workflow_yaml as _workflow_reader

_expected_reader = ROOT / ".github/scripts/ci_workflow_yaml.py"
if (_workflow_reader.__file__ is None
        or Path(_workflow_reader.__file__).resolve() != _expected_reader):
    raise ImportError("Workflow reader belongs to a different source tree")
if (_workflow_reader.__spec__ is None or _workflow_reader.__spec__.origin is None
        or Path(_workflow_reader.__spec__.origin).resolve() != _expected_reader):
    raise ImportError("Workflow reader has a foreign import origin")
_YAML = _workflow_reader


def _nightly_steps(job_name):
    jobs = _YAML.load_mapping((ROOT / '.github/workflows/nightly.yml').read_text())['jobs']
    items = jobs[job_name].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items



def _native_tier_settings(tier):
    jobs = _YAML.load_mapping((ROOT / '.github/workflows/tests.yml').read_text())['jobs']
    name = 'source-intel' if tier == 'source_intel' else tier
    job = jobs['python-unit-tests-' + name]
    inputs = job.get('with')
    assert isinstance(inputs, dict), 'literal caller inputs required'
    markers = inputs.get('native_pytest_markers')
    assert isinstance(markers, str) and markers, f'{tier} must include its native coverage'
    return job, markers



@pytest.mark.parametrize("tier", ["engine", "source_intel"])
@pytest.mark.parametrize("file_count", [1, 2, 5])
def test_native_worker_selection_matches_scope_output_contract(
    tmp_path, monkeypatch, tier, file_count,
):
    monkeypatch.syspath_prepend(str(ROOT / ".github/scripts"))
    from pytest_workers import worker_count
    from test_scope import _emit_outputs

    paths = [Path(f"test_{index}.py") for index in range(file_count)]
    for path in paths:
        (tmp_path / path).touch()
    outputs = {}
    _emit_outputs({tier: {"run": True, "files": paths}}, outputs.__setitem__)
    selected = outputs[f"{tier}_files"]
    monkeypatch.chdir(tmp_path)
    # This is the GHA contains(..., ' ') predicate on the actual emitter's
    # file-list format, cross-checked against the bounded-worker helper.
    assert (2 if " " in selected else 0) == worker_count(selected.split())

    block, _ = _native_tier_settings(tier)
    inputs = block['with']
    assert inputs.get('test_path') == f'${{{{ needs.changes.outputs.{tier}_files }}}}'
    distribution = 'worksteal' if tier == 'engine' else 'loadfile'
    assert inputs.get('pytest_args') == (
        f"${{{{ contains(needs.changes.outputs.{tier}_files, ' ') "
        f"&& '-n 2 --dist {distribution}' || '' }}}}"
    )



def test_combined_native_rule_controls_have_ci_and_nightly_owners():
    _, markers = _native_tier_settings("engine")
    assert markers == "integration and not corpus"
    path = ROOT / "engine/coccinelle/tests/test_resource_leak_err_rule.py"
    tree = ast.parse(path.read_text())
    case = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                and n.name == "test_error_path_controls")
    assert "pytest.mark.integration" in {ast.unparse(n) for n in case.decorator_list}
    matches = [item for item in _nightly_steps('slow-integration') if item.get('id') == 'integration_tests']
    assert len(matches) == 1, 'nightly must have one integration_tests owner'
    step = matches[0].get('run')
    assert isinstance(step, str), 'integration owner must execute a literal shell block'
    assert "python -m pytest" in step
    assert "-m integration core packages engine" in step
    tokens = shlex.split(step, comments=True)
    assert not any(token == "--ignore=engine" or token.startswith("--ignore=engine/coccinelle")
                   for token in tokens)



def test_semgrep_native_fixture_checks_keep_their_nightly_owner():
    path = ROOT / "engine/semgrep/tests/test_rule_fixtures.py"
    tree = ast.parse(path.read_text())
    fixtures = {
        node.name: node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and any(ast.unparse(decorator).startswith("pytest.fixture")
                for decorator in node.decorator_list)
    }

    def calls_with_fixtures(case, seen=None):
        seen = set() if seen is None else seen
        calls = {ast.unparse(n.func) for n in ast.walk(case) if isinstance(n, ast.Call)}
        for argument in case.args.args + case.args.kwonlyargs:
            if argument.arg in fixtures and argument.arg not in seen:
                seen.add(argument.arg)
                calls.update(calls_with_fixtures(fixtures[argument.arg], seen))
        return calls

    native = []
    for case in tree.body:
        if not isinstance(case, ast.FunctionDef) or not case.name.startswith("test_"):
            continue
        calls = calls_with_fixtures(case)
        markers = {ast.unparse(n) for n in case.decorator_list}
        if "_run_semgrep" in calls or "subprocess.run" in calls:
            native.append(case.name)
            assert "pytest.mark.integration" in markers, case.name
        else:
            assert "pytest.mark.integration" not in markers, case.name
    assert native
    matches = [item['run'] for item in _nightly_steps('semgrep-regressions')
               if isinstance(item.get('run'), str) and 'python -m pytest engine/semgrep/tests' in item['run']]
    assert len(matches) == 1, 'nightly must have one actual Semgrep regression command'
    step = matches[0]
    assert "python -m pytest engine/semgrep/tests" in step
    assert "-m 'slow or integration'" in step



@pytest.mark.parametrize('variant,accepted', [('flow-jobs', True), ('renamed-labels', True), ('duplicate-integration', False), ('missing-integration', False), ('duplicate-semgrep', False), ('semgrep-env-decoy', False)])
def test_owned_nightly_native_source_owners_ignore_layout(tmp_path, monkeypatch, variant, accepted):
    import json
    source = _YAML.load_mapping((ROOT / '.github/workflows/nightly.yml').read_text())
    integration = next(item for item in source['jobs']['slow-integration']['steps'] if item.get('id') == 'integration_tests')
    donors = [item for item in source['jobs']['semgrep-regressions']['steps']
              if isinstance(item.get('run'), str) and 'python -m pytest engine/semgrep/tests' in item['run']]
    assert len(donors) == 1, 'one original Semgrep regression donor required'
    semgrep = donors[0]
    source = {'jobs': {'slow-integration': {'steps': [integration]}, 'semgrep-regressions': {'steps': [semgrep]}}}
    if variant == 'duplicate-integration':
        source['jobs']['slow-integration']['steps'].append(dict(integration))
    elif variant == 'missing-integration':
        integration.pop('id')
    elif variant == 'duplicate-semgrep':
        source['jobs']['semgrep-regressions']['steps'].append(dict(semgrep))
    elif variant == 'semgrep-env-decoy':
        semgrep['env'] = {'EXAMPLE': semgrep.pop('run')}
    if variant == 'renamed-labels':
        for job in source['jobs'].values():
            for item in job['steps']:
                item['name'] = 'Display only'
    owned = tmp_path / 'owned-root'
    path = owned / '.github/workflows/nightly.yml'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(source))
    (path.parent / 'tests.yml').write_bytes((ROOT / '.github/workflows/tests.yml').read_bytes())
    for name in ['engine/coccinelle/tests/test_resource_leak_err_rule.py', 'engine/semgrep/tests/test_rule_fixtures.py']:
        target = owned / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    monkeypatch.setitem(globals(), 'ROOT', owned)
    def verify_fields():
        test_combined_native_rule_controls_have_ci_and_nightly_owners()
        test_semgrep_native_fixture_checks_keep_their_nightly_owner()
    if accepted:
        verify_fields()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError, IndexError)):
            verify_fields()



def test_nightly_fixture_donor_survives_upstream_semgrep_title_change(tmp_path, monkeypatch):
    import json
    original_root = ROOT
    source = _YAML.load_mapping((ROOT / '.github/workflows/nightly.yml').read_text())
    owners = [item for item in source['jobs']['semgrep-regressions']['steps']
              if isinstance(item.get('run'), str) and 'python -m pytest engine/semgrep/tests' in item['run']]
    assert len(owners) == 1
    owners[0]['name'] = 'Upstream presentation change'
    donor_root = tmp_path / 'donor-root'
    path = donor_root / '.github/workflows/nightly.yml'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(source))
    for name in ['.github/workflows/tests.yml', 'engine/coccinelle/tests/test_resource_leak_err_rule.py', 'engine/semgrep/tests/test_rule_fixtures.py']:
        target = donor_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((original_root / name).read_bytes())
    monkeypatch.setitem(globals(), 'ROOT', donor_root)
    case = tmp_path / 'case'
    case.mkdir()
    test_owned_nightly_native_source_owners_ignore_layout(case, monkeypatch, 'flow-jobs', True)
