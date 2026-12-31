"""Nightly slow and integration phases partition their shared test universe."""

import re

import pytest
from pathlib import Path
import shlex
import sys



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
        if step_id == "slow_tests":
            assert tokens[:2] == ["python", ".github/scripts/pytest_session_watchdog.py"]
            assert tokens[tokens.index("--budget-seconds") + 1] == "$RAPTOR_MAX_SESSION_SECONDS"
            assert "core.testing.pytest_progress" in tokens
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


def test_slow_partitions_run_every_test_once():
    main, *others = _commands("slow_tests")
    assert {marker for marker, _, _ in (main, *others)} == {"slow and not integration"}
    assert main[1] == TEST_ROOTS
    assert [roots for _, roots, _ in others] == [["core/sandbox", "packages/exploit_feasibility"], [CALLER_PANEL]]
    # The main part leaves out what the others run, and all leave out the same else.
    for _, roots, _ in others:
        assert {"--ignore=" + root for root in roots} <= main[2]
    common = main[2] - {"--ignore=" + root for _, roots, _ in others for root in roots}
    assert all(exclusions == common for _, _, exclusions in others)


def test_slow_partition_runtime_and_single_aggregate_budget_contract():
    text = (ROOT / ".github/workflows/nightly.yml").read_text()
    slow = text.split("  slow-integration:\n", 1)[1].split("\n  slow-skip-budget:", 1)[0]
    assert "fail-fast: false" in slow
    job = _YAML.load_mapping(text)["jobs"]["slow-integration"]
    partitions = job["strategy"]["matrix"]["slow_partition"]
    assert partitions[-2:] == ["sandboxed-programs", "caller-panel"]
    assert len(partitions) == len(set(partitions))
    assert partitions[0] == "main" and len(partitions) > 3
    assert "|".join(partitions[:-2]) + ")" in slow
    assert slow.count("-p nightly_slow_shards") == 1
    assert re.search(
        r'slow-collection.xml" \|\| \{\s+status=\$\?\s+'
        r'if \[\[ \$status == 124 \]\]; then\s+python \.github/scripts/nightly_slow_shards\.py'
        r'\s+fi\s+exit "\$status"\s+\}', slow,
    )
    assert slow.count("-n 2 --dist loadfile --no-loadscope-reorder") == 2
    assert "RAPTOR_RANDOMISE_TESTS: ${{ github.run_id }}" in slow
    assert "RAPTOR_MAX_SESSION_SECONDS: '2700'" in slow
    assert 'case "$SLOW_PARTITION" in' in slow
    assert '*) echo "Unknown slow partition" >&2; exit 2 ;;' in slow
    owners = [step for step in job["steps"] if "matrix.slow_partition" in step.get("if", "")]
    diagnostic, integration, budget = owners
    assert all("matrix.slow_partition == 'main'" in step["if"] for step in owners)
    assert diagnostic["continue-on-error"] == "true" and diagnostic["timeout-minutes"] == "1"
    assert "GITHUB_TOKEN" not in str(diagnostic)
    assert integration["id"] == "integration_tests"
    assert "--lane nightly-integration --full" in budget["run"]
    assert "nightly-slow-integration-results-${{ matrix.slow_partition }}" in slow
    assert "slow-guards.json" in slow
    aggregate = text.split("  slow-skip-budget:\n", 1)[1].split("\n  java-query-regressions:", 1)[0]
    assert "needs: slow-integration" in aggregate
    assert "always() && !cancelled() && needs.slow-integration.result != 'skipped'" in aggregate
    assert '--lane nightly-slow --full' in aggregate
    assert aggregate.count('--junit-xml ') == len(partitions)
    assert re.findall(r'--junit-xml "\$RUNNER_TEMP/slow-reports/([^/]+)/slow.xml"', aggregate) == partitions
    for name in partitions:
        assert (f'name: nightly-slow-integration-results-{name}\n'
                f'          path: ${{{{ runner.temp }}}}/slow-reports/{name}\n') in aggregate
    assert "for partition in " + " ".join(partitions[1:-2]) + "; do" in aggregate
    assert 'cmp main/slow-plan.json "$partition/slow-plan.json"' in aggregate
    assert 'pytest_retry_reports.py merge' not in aggregate

