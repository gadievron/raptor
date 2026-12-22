"""Nightly slow and integration phases partition their shared test universe."""

import os
import pytest
from pathlib import Path
import importlib.util
import shlex
import sys
import xml.etree.ElementTree as ET

from core.testing.standalone_cli import run_standalone_cli


ROOT = Path(__file__).resolve().parents[2]

_YAML_SPEC = importlib.util.spec_from_file_location('nightly_marker_workflow_source', ROOT / '.github/scripts/ci_workflow_yaml.py')
_YAML = importlib.util.module_from_spec(_YAML_SPEC)
_YAML_SPEC.loader.exec_module(_YAML)
TEST_ROOTS = ["core", "packages", "engine", ".github/tests", ".github/scripts/tests"]


def _commands(step_id):
    jobs = _YAML.load_mapping((ROOT / '.github/workflows/nightly.yml').read_text())['jobs']
    items = jobs['slow-integration'].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    owners = [item for item in items if item.get('id') == step_id]
    assert len(owners) == 1, 'one nightly phase owner required: ' + step_id
    body = owners[0].get('run')
    assert isinstance(body, str), 'literal nightly script required'
    script = body.replace("\\\n", " ")
    commands = []
    for line in script.splitlines():
        if not line.strip().startswith(("python -m pytest ",
                                         "python .github/scripts/pytest_session_watchdog.py ")):
            continue
        tokens = shlex.split(line, comments=True)
        if tokens[:2] == ["python", ".github/scripts/pytest_session_watchdog.py"]:
            assert "--" in tokens, "watchdog must separate its child command"
            tokens = tokens[tokens.index("--") + 1:]
            assert tokens[:3] == ["python", "-m", "pytest"], "watchdog must run pytest"
        if tokens[:3] != ["python", "-m", "pytest"]:
            continue
        tokens = tokens[3:]
        index = tokens.index("-m")
        marker = tokens[index + 1]
        roots = []
        for token in tokens[index + 2:]:
            if token.startswith("-"):
                break
            roots.append(token)
        exclusions = {token for token in tokens
                      if token.startswith(("--ignore=", "--deselect="))}
        commands.append((marker, roots, exclusions))
    return commands


def test_nightly_marker_phases_are_disjoint_and_complete(tmp_path):
    slow, = _commands("slow_tests")
    first, retry = _commands("integration_tests")
    assert first == retry, "retry must keep the original collection boundary"
    assert slow[1] == first[1] == TEST_ROOTS
    assert slow[2] == first[2], "exclusions must agree across phases"
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    slow: slow case\n    integration: native case\n"
    )
    for index, directory in enumerate(TEST_ROOTS):
        path = tmp_path / directory / f"test_markers_{index}.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "import pytest\n"
            "def test_default(): pass\n"
            "@pytest.mark.slow\ndef test_slow_only(): pass\n"
            "@pytest.mark.integration\ndef test_integration_only(): pass\n"
            "@pytest.mark.slow\n@pytest.mark.integration\ndef test_both(): pass\n"
            "@pytest.mark.slow\nclass TestSlowClass:\n"
            "    @pytest.mark.integration\n    def test_both_class(self): pass\n"
        )
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTEST_ADDOPTS="")
    env.pop("PYTHONPATH", None)
    reports = []
    for index, (marker, roots, _) in enumerate((slow, first)):
        report = tmp_path / f"phase-{index}.xml"
        result = run_standalone_cli(
            [sys.executable, "-m", "pytest", "-q", "-m", marker, *roots,
             f"--junitxml={report}"],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        cases = list(ET.parse(report).iter("testcase"))
        assert not any(case.find("skipped") is not None for case in cases)
        reports.append({(case.get("classname"), case.get("name")) for case in cases})
    assert reports[0].isdisjoint(reports[1]), "mixed-marker cases ran twice"
    assert len(reports[0]) == len(TEST_ROOTS)
    assert len(reports[1]) == 3 * len(TEST_ROOTS)
    assert {name for _, name in reports[0]} == {"test_slow_only"}
    assert {name for _, name in reports[1]} == {
        "test_integration_only", "test_both", "test_both_class",
    }


@pytest.mark.parametrize('variant,accepted', [('flow-jobs', True), ('renamed-labels', True), ('duplicate-step', False), ('missing-step', False), ('run-env-decoy', False)])
def test_owned_nightly_phase_owner_is_unique_actual_run(tmp_path, monkeypatch, variant, accepted):
    import importlib.util
    import json
    spec = importlib.util.spec_from_file_location('owned_nightly_phase_source', Path(__file__).resolve().parents[2] / '.github/scripts/ci_workflow_yaml.py')
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    original = (ROOT / '.github/workflows/nightly.yml').read_text()
    source = reader.load_mapping(original)
    items = source['jobs']['slow-integration']['steps']
    phase = next(item for item in items if item.get('id') == 'integration_tests')
    if variant == 'duplicate-step':
        items = [dict(phase), dict(phase)]
    elif variant == 'missing-step':
        items = [dict(phase, id='other')]
    elif variant == 'run-env-decoy':
        items = [{'id': 'integration_tests', 'env': {'EXAMPLE': phase['run']}}]
    else:
        items = [phase]
    selected = {'jobs': {'slow-integration': {'steps': items}}}
    if variant == 'flow-jobs':
        text = json.dumps(selected)
    else:
        text = 'jobs:\n  slow-integration:\n    steps:\n'
        for item in items:
            text += '      - name: ' + ('Display only' if variant == 'renamed-labels' else 'Owned phase') + '\n        id: ' + item['id'] + '\n'
            if 'run' in item:
                text += '        run: |\n' + ''.join('          ' + line + '\n' for line in item['run'].splitlines())
            if 'env' in item:
                text += '        env:\n'
                for key,value in item['env'].items():
                    text += '          ' + key + ': |\n' + ''.join('            ' + line + '\n' for line in value.splitlines())
    path = tmp_path / '.github/workflows/nightly.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        commands = _commands('integration_tests')
        assert len(commands) == 2 and commands[0] == commands[1]
        assert commands[0][1] == TEST_ROOTS
    else:
        with pytest.raises((AssertionError, KeyError, ValueError, StopIteration)):
            commands = _commands('integration_tests')
            assert len(commands) == 2
