"""Mac routing, timeout diagnostics and failure status stay wired together."""

import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]


def _job():
    text = (ROOT / '.github/workflows/tests.yml').read_text()
    opener = '  python-unit-tests-sandbox-macos:\n'
    assert opener in text, 'macos job renamed/removed — update this slicer'
    tail = text.split(opener, 1)[1]
    # Slice at the NEXT job header, whatever its name: anchoring on a
    # hand-named sibling would return the whole remainder of tests.yml
    # if that sibling were renamed or moved, letting the substring
    # asserts below satisfy from unrelated jobs.
    nxt = re.search(r'(?m)^  [A-Za-z0-9_-]+:\s*$', tail)
    assert nxt, 'no job follows the macos job — update this slicer'
    return tail[:nxt.start()]


def _step(name):
    match = re.search(r'(?ms)^      - name: ' + re.escape(name) + r'\n(.*?)(?=^      - |\Z)', _job())
    assert match, name
    return match.group(1)


def test_macos_gate_files_and_audit_use_platform_selection():
    workflow = (ROOT / '.github/workflows/tests.yml').read_text()
    assert "needs.changes.outputs.sandbox_macos == 'true'" in _job()
    assert 'SANDBOX_FILES: ${{ needs.changes.outputs.sandbox_macos_files }}' in _job()
    for output, value in [('sandbox_macos', 'run'), ('sandbox_macos_files', 'files'), ('sandbox_macos_audit', 'native_audit')]:
        assert output + ': ${{ steps.macos_scope.outputs.' + value + ' }}' in workflow
    assert 'id: macos_scope' in workflow
    assert 'SCOPE_MODE: ${{ steps.scope.outputs.scope_mode }}' in workflow
    assert 'run: python3 .github/scripts/macos_test_scope.py' in workflow
    assert "if: needs.changes.outputs.sandbox_macos_audit == 'true'" in _step('Run native audit checks (macOS slow)')
    assert 'timeout-minutes: 15' in _job()
    assert 'timeout-minutes: 8' in _step('Run sandbox tests (macOS)')
    assert 'timeout-minutes: 4' in _step('Run native audit checks (macOS slow)')
    upload = _step('Retain macOS sandbox diagnostics')
    assert 'if: always()' in upload
    assert 'timeout-minutes: 2' in upload and 'continue-on-error: true' in upload
    assert 'sandbox-macos*.log' in upload and 'sandbox-macos*.xml' in upload


@pytest.mark.parametrize('step', ['Run sandbox tests (macOS)', 'Run native audit checks (macOS slow)'],
                         ids=['default-phase', 'native-audit'])
@pytest.mark.parametrize('status', [0, 23], ids=['pass', 'failure'])
def test_real_shell_retains_failure_status_and_diagnostics(tmp_path, step, status):
    body = _step(step)
    match = re.search(r'(?ms)^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)', body)
    assert match, body
    command = textwrap.dedent(match.group(1))
    venv = tmp_path / 'venv'
    toolbin = venv / 'bin'
    toolbin.mkdir(parents=True)
    (toolbin / 'activate').write_text('')
    python = toolbin / 'python'
    python.write_text(f'#!{sys.executable}\n' + (
        'import os, pathlib, sys\n'
        'if sys.argv[1].endswith("pytest_workers.py"):\n'
        '    print(0)\n'
        '    raise SystemExit(0)\n'
        'assert sys.argv[1:3] == ["-m", "pytest"]\n'
        'xml = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junitxml="))\n'
        'pathlib.Path(xml).write_text("<testsuite/>")\n'
        'print("owned pytest diagnostic", flush=True)\n'
        'raise SystemExit(int(os.environ["TEST_STATUS"]))\n'
    ))
    python.chmod(0o700)
    env = dict(os.environ, HOME=str(tmp_path), VENV_PATH=str(venv),
               PATH=str(toolbin) + os.pathsep + os.defpath, RUNNER_TEMP=str(tmp_path),
               SANDBOX_FILES='core/sandbox/tests/test_owned.py', TEST_STATUS=str(status))
    result = subprocess.run(['bash', '-c', command], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == status, result.stdout + result.stderr
    assert 'owned pytest diagnostic' in result.stdout
    logs = list(tmp_path.glob('sandbox-macos*.log'))
    assert len(logs) == 1 and 'owned pytest diagnostic' in logs[0].read_text()
    assert len(list(tmp_path.glob('sandbox-macos*.xml'))) == 1


def test_browser_runtime_is_provisioned_only_for_its_native_family():
    workflow = (ROOT / '.github/workflows/sandbox-wrappers.yml').read_text()
    step = workflow.split('      - name: Install isolated Chromium runtime\n', 1)[1].split('      - name:', 1)[0]
    assert "if: contains(matrix.families, 'playwright-browser')" in step
    assert 'timeout-minutes: 5' in step


with fresh_module_tree('ci_workflow_yaml'):
    _original_recovery_path = sys.path
    try:
        sys.path = [str(ROOT / '.github/scripts'), *_original_recovery_path]
        import ci_workflow_yaml as workflow_source
        _expected_recovery_reader = ROOT / '.github/scripts/ci_workflow_yaml.py'
        if (workflow_source.__file__ is None
                or Path(workflow_source.__file__).resolve() != _expected_recovery_reader.resolve()):
            raise ImportError('Recovery workflow reader belongs to a different source tree')
        if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
                or Path(workflow_source.__spec__.origin).resolve() != _expected_recovery_reader.resolve()):
            raise ImportError('Recovery workflow reader has a foreign import origin')
    finally:
        sys.path = _original_recovery_path


def _workflow_source(text):
    try:
        return workflow_source.load_mapping(text)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc



def _retry_limit_script(workflow):
    job = _workflow_source(workflow)['jobs']['retry-limit']
    assert job.get('runs-on') == 'ubuntu-latest'
    assert job.get('permissions') == {}
    assert job.get('timeout-minutes') == '2'
    condition = job.get('if', '')
    assert 'github.event.workflow_run.run_attempt == 2 &&' in condition
    assert "conclusion == 'failure'" in condition
    assert "conclusion == 'timed_out'" in condition
    steps = job.get('steps')
    assert isinstance(steps, list) and len(steps) == 1
    step = steps[0]
    assert isinstance(step, dict) and 'uses' not in step
    assert step.get('shell') == 'bash'
    body = step.get('run')
    assert isinstance(body, str) and body.strip(), 'retry-limit script missing'
    return body



def test_retry_limit_report_runs_without_checkout_or_api_access(tmp_path):
    import os

    # Exercise the actual decoded report script, retaining no-checkout and
    # no-permissions field checks. No recovery/API command is executed here.
    workflow = (ROOT / '.github/workflows/macos-runner-recovery.yml').read_text()
    script = _retry_limit_script(workflow)
    summary = tmp_path / 'summary.md'
    summary.write_text('Earlier summary\n')
    result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', script],
                            cwd=tmp_path, capture_output=True, text=True, check=True,
                            env={**os.environ, 'GITHUB_STEP_SUMMARY': str(summary)})
    assert summary.read_text() == 'Earlier summary\n' + result.stdout
    assert 'already on attempt 2' in result.stdout
    assert 'no further retry was requested' in result.stdout
    assert 'no assigned runner' in result.stdout
    assert 'manual rerun remains available' in result.stdout

