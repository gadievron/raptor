"""Execute both reusable tier commands to pin selection and failure semantics."""

from __future__ import annotations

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
assert _YAML_SPEC is not None and _YAML_SPEC.loader is not None
_YAML = importlib.util.module_from_spec(_YAML_SPEC)
_YAML_SPEC.loader.exec_module(_YAML)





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
