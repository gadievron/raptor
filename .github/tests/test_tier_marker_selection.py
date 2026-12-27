"""Execute both reusable tier commands to pin selection and failure semantics."""

from __future__ import annotations

import ast
import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]

_YAML_SPEC = importlib.util.spec_from_file_location('tier_marker_workflow_source', ROOT / '.github/scripts/ci_workflow_yaml.py')
_YAML = importlib.util.module_from_spec(_YAML_SPEC)
_YAML_SPEC.loader.exec_module(_YAML)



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


def _source_intel_settings():
    return _native_tier_settings("source_intel")


def _run_tier(tmp_path, branch, native_markers, *, selection="", fail_phase=""):
    jobs = _YAML.load_mapping((ROOT / '.github/workflows/_tier.yml').read_text())['jobs']
    items = jobs[('image', 'runner')[branch]].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    owners = [item for item in items if item.get('id') == 'test_profiles']
    assert len(owners) == 1, 'one test_profiles owner required per execution branch'
    block = owners[0]
    assert block.get('env', {}).get('NATIVE_PYTEST_MARKERS') == '${{ inputs.native_pytest_markers }}'
    assert block.get('env', {}).get('RAPTOR_MAX_TEST_SECONDS') == '10'
    script = block.get('run')
    assert isinstance(script, str), 'literal tier script required'

    (tmp_path / "pytest.ini").write_text((ROOT / "pytest.ini").read_text())
    tests = tmp_path / "test_markers.py"
    tests.write_text(
        "import os, pytest\n"
        "def test_default():\n"
        "    assert os.environ['RAPTOR_MAX_TEST_SECONDS'] == '10'\n"
        "    assert os.environ.get('FAIL_PHASE') != 'fast'\n"
        "@pytest.mark.integration\ndef test_integration():\n"
        "    assert os.environ['RAPTOR_MAX_TEST_SECONDS'] == ''\n"
        "    assert os.environ.get('FAIL_PHASE') != 'native'\n"
        "@pytest.mark.slow\ndef test_slow():\n"
        "    assert os.environ['RAPTOR_MAX_TEST_SECONDS'] == ''\n"
        "@pytest.mark.corpus\ndef test_corpus(): assert False\n"
    )
    toolbin = tmp_path / "bin"
    toolbin.mkdir()
    python = toolbin / "python"
    python.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n")
    python.chmod(0o755)
    env = dict(
        os.environ, PATH=str(toolbin) + os.pathsep + os.environ.get("PATH", ""),
        PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTEST_ADDOPTS="",
        PYTEST_EXTRA="--noconftest -q" + (f" -k {selection}" if selection else ""),
        NATIVE_PYTEST_MARKERS=native_markers, RAPTOR_MAX_TEST_SECONDS="10",
        TEST_PATH=str(tests), RUNNER_TEMP=str(tmp_path), FAIL_PHASE=fail_phase,
    )
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        ["/bin/sh", "-eu", "-c", script], cwd=tmp_path, env=env,
        capture_output=True, text=True, timeout=20,
    )
    reports = {}
    for name in ("pytest-junit.xml", "pytest-native-junit.xml"):
        path = tmp_path / name
        if path.exists():
            reports[name] = {case.get("name") for case in ET.parse(path).iter("testcase")}
    return result, reports


@pytest.mark.parametrize("branch", [0, 1], ids=["image", "runner"])
@pytest.mark.parametrize("marker_mode", ["default", "source-intel", "engine", "slow-only"])
def test_tier_shell_preserves_disjoint_marker_selection(tmp_path, branch, marker_mode):
    markers, expected = {
        "default": ("", None),
        "source-intel": (_source_intel_settings()[1], {"test_integration", "test_slow"}),
        "engine": (_native_tier_settings("engine")[1], {"test_integration"}),
        "slow-only": ("slow", {"test_slow"}),
    }[marker_mode]
    result, reports = _run_tier(tmp_path, branch, markers)
    assert result.returncode == 0, result.stdout + result.stderr
    assert reports["pytest-junit.xml"] == {"test_default"}
    if expected is None:
        assert "pytest-native-junit.xml" not in reports
    else:
        assert reports["pytest-native-junit.xml"] == expected
        assert reports["pytest-junit.xml"].isdisjoint(reports["pytest-native-junit.xml"])


@pytest.mark.parametrize("branch", [0, 1], ids=["image", "runner"])
@pytest.mark.parametrize("selection,fail_phase,expected_status", [
    ("test_default", "", 0),  # no native cases in this scoped selection
    ("test_integration", "", 0),  # no default cases in this scoped selection
    ("test_corpus", "", 5),  # both empty must never greenwash zero coverage
    ("", "fast", 1),
    ("", "native", 1),
])
def test_tier_runs_both_phases_and_preserves_failures(
    tmp_path, branch, selection, fail_phase, expected_status,
):
    result, reports = _run_tier(
        tmp_path, branch, _source_intel_settings()[1],
        selection=selection, fail_phase=fail_phase,
    )
    assert result.returncode == expected_status, result.stdout + result.stderr
    assert set(reports) == {"pytest-junit.xml", "pytest-native-junit.xml"}
    if not selection:
        assert reports["pytest-junit.xml"] == {"test_default"}
        assert reports["pytest-native-junit.xml"] == {"test_integration", "test_slow"}


def test_source_intel_job_keeps_scoped_paths_and_bounded_workers():
    block, markers = _source_intel_settings()
    assert markers == "(slow or integration) and not corpus"
    inputs = block['with']
    assert inputs.get('test_path') == '${{ needs.changes.outputs.source_intel_files }}'
    assert "contains(needs.changes.outputs.source_intel_files, ' ')" in inputs.get('pytest_args', '')
    assert "&& '-n 2 --dist loadfile' || ''" in inputs.get('pytest_args', '')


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


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('marker-env-decoy', False), ('path-env-decoy', False),
    ('workers-env-decoy', False), ('wrong-marker', False), ('block', True),
])
def test_owned_native_tier_inputs_are_actual_caller_fields(tmp_path, monkeypatch, variant, accepted):
    import json
    spec = importlib.util.spec_from_file_location('owned_tier_selection_workflow', Path(__file__).resolve().parents[2] / '.github/scripts/ci_workflow_yaml.py')
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    text = """jobs:
  python-unit-tests-source-intel:
    with:
      native_pytest_markers: "(slow or integration) and not corpus"
      test_path: ${{ needs.changes.outputs.source_intel_files }}
      pytest_args: ${{ contains(needs.changes.outputs.source_intel_files, ' ') && '-n 2 --dist loadfile' || '' }}
"""
    if variant == 'flow-jobs':
        text = json.dumps(reader.load_mapping(text))
    elif variant.endswith('-env-decoy'):
        field = {'marker-env-decoy': 'native_pytest_markers', 'path-env-decoy': 'test_path', 'workers-env-decoy': 'pytest_args'}[variant]
        lines = text.splitlines()
        moved = next(line for line in lines if line.startswith('      ' + field + ':'))
        lines.remove(moved)
        text = '\n'.join(lines) + '\n    env:\n' + moved + '\n'
    elif variant == 'wrong-marker':
        text = text.replace('(slow or integration) and not corpus', 'slow')
    path = tmp_path / '.github/workflows/tests.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_source_intel_job_keeps_scoped_paths_and_bounded_workers()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_source_intel_job_keeps_scoped_paths_and_bounded_workers()


@pytest.mark.parametrize('branch', [0, 1], ids=['image', 'runner'])
@pytest.mark.parametrize('variant', ['flow-jobs', 'renamed-labels'])
def test_owned_tier_step_layout_keeps_real_synthetic_phase_behavior(tmp_path, monkeypatch, branch, variant):
    import json
    spec = importlib.util.spec_from_file_location('owned_tier_layout_workflow', Path(__file__).resolve().parents[2] / '.github/scripts/ci_workflow_yaml.py')
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    original = (ROOT / '.github/workflows/_tier.yml').read_text()
    ini = (ROOT / 'pytest.ini').read_bytes()
    owned = tmp_path / 'owned-root'
    path = owned / '.github/workflows/_tier.yml'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(reader.load_mapping(original)) if variant == 'flow-jobs' else original.replace('name: Run tests', 'name: Execute selected test profiles'))
    (owned / 'pytest.ini').write_bytes(ini)
    monkeypatch.setitem(globals(), 'ROOT', owned)
    result, reports = _run_tier(tmp_path, branch, '(slow or integration) and not corpus')
    assert result.returncode == 0, result.stdout + result.stderr
    assert reports == {'pytest-junit.xml': {'test_default'}, 'pytest-native-junit.xml': {'test_integration', 'test_slow'}}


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
