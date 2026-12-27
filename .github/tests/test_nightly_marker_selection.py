"""Nightly slow and integration phases partition their shared test universe."""

import os
import pytest
from pathlib import Path
import shlex
import sys
import xml.etree.ElementTree as ET

from core.testing.standalone_cli import run_standalone_cli


ROOT = Path(__file__).resolve().parents[2]

_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as _YAML

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_YAML.__file__ is None
            or Path(_YAML.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_YAML.__spec__ is None or _YAML.__spec__.origin is None
            or Path(_YAML.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path
TEST_ROOTS = ["core", "packages", "engine", ".github/tests", ".github/scripts/tests"]
CALLER_PANEL = "core/audit/tests/test_original_caller_panel_continuation_sdk.py"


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
    main, panel = _commands("slow_tests")
    first, retry = _commands("integration_tests")
    assert first == retry, "retry must keep the original collection boundary"
    assert main[1] == first[1] == TEST_ROOTS
    assert panel[1] == [CALLER_PANEL]
    assert main[0] == panel[0] == "slow and not integration"
    assert main[2] == first[2] | {"--ignore=" + CALLER_PANEL}
    assert panel[2] == first[2]
    original_slow = (main[0], TEST_ROOTS, first[2])
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    slow: slow case\n    integration: native case\n"
    )
    synthetic_paths = [directory + f"/test_markers_{index}.py"
                       for index, directory in enumerate(TEST_ROOTS)] + [CALLER_PANEL]
    for relative in synthetic_paths:
        path = tmp_path / relative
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
    for index, (marker, roots, exclusions) in enumerate((original_slow, main, panel, first)):
        report = tmp_path / f"phase-{index}.xml"
        result = run_standalone_cli(
            [sys.executable, "-m", "pytest", "-q", "-m", marker, *roots,
             *sorted(exclusions), f"--junitxml={report}"],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        cases = list(ET.parse(report).iter("testcase"))
        assert not any(case.find("skipped") is not None for case in cases)
        reports.append({(case.get("classname"), case.get("name")) for case in cases})
    baseline, main_cases, panel_cases, integration_cases = reports
    assert main_cases.isdisjoint(panel_cases), "slow partitions overlap"
    assert main_cases | panel_cases == baseline, "slow partitions lost original cases"
    assert baseline.isdisjoint(integration_cases), "mixed-marker cases ran twice"
    assert len(main_cases) == len(TEST_ROOTS)
    assert len(panel_cases) == 1
    assert len(baseline) == len(TEST_ROOTS) + 1
    assert len(integration_cases) == 3 * (len(TEST_ROOTS) + 1)
    assert {name for _, name in baseline} == {"test_slow_only"}
    assert {name for _, name in integration_cases} == {
        "test_integration_only", "test_both", "test_both_class",
    }



@pytest.mark.parametrize('variant,accepted', [('flow-jobs', True), ('renamed-labels', True), ('duplicate-step', False), ('missing-step', False), ('run-env-decoy', False)])
def test_owned_nightly_phase_owner_is_unique_actual_run(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = _YAML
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


def test_slow_partition_runtime_and_single_aggregate_budget_contract():
    text = (ROOT / ".github/workflows/nightly.yml").read_text()
    slow = text.split("  slow-integration:\n", 1)[1].split("\n  slow-skip-budget:", 1)[0]
    assert "fail-fast: false" in slow
    assert "slow_partition: [main, caller-panel]" in slow
    assert "RAPTOR_MAX_SESSION_SECONDS: '2700'" in slow
    assert 'case "$SLOW_PARTITION" in' in slow
    assert '*) echo "Unknown slow partition" >&2; exit 2 ;;' in slow
    assert slow.count("matrix.slow_partition == 'main'") == 2
    assert "nightly-slow-integration-results-${{ matrix.slow_partition }}" in slow
    assert "slow-guards.json" in slow
    aggregate = text.split("  slow-skip-budget:\n", 1)[1].split("\n  java-query-regressions:", 1)[0]
    assert "needs: slow-integration" in aggregate
    assert "always() && !cancelled() && needs.slow-integration.result != 'skipped'" in aggregate
    assert '--lane nightly-slow --full' in aggregate
    assert aggregate.count('--junit-xml ') == 2
    assert 'slow-reports/main/slow.xml' in aggregate
    assert 'slow-reports/caller-panel/slow.xml' in aggregate
    assert 'pytest_retry_reports.py merge' not in aggregate

