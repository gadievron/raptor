"""Execute both reusable tier commands to pin selection and failure semantics."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]

_READER_PATH = ROOT / ".github/scripts/ci_workflow_yaml.py"


def _workflow_reader():
    with fresh_module_tree("ci_workflow_yaml"), patch.object(sys, "path", [str(_READER_PATH.parent), *sys.path]):
        import ci_workflow_yaml as reader

    spec = reader.__spec__
    assert spec is not None and spec.loader is not None
    if reader.__file__ is None or Path(reader.__file__).resolve() != _READER_PATH:
        raise ImportError("Workflow reader belongs to a different source tree")
    if spec.origin is None or Path(spec.origin).resolve() != _READER_PATH:
        raise ImportError("Workflow reader has a foreign import origin")
    return reader


_YAML = _workflow_reader()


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


@pytest.mark.parametrize('branch', [0, 1], ids=['image', 'runner'])
@pytest.mark.parametrize('variant', ['flow-jobs', 'renamed-labels'])
def test_owned_tier_step_layout_keeps_real_synthetic_phase_behavior(tmp_path, monkeypatch, branch, variant):
    import json
    reader = _workflow_reader()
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
