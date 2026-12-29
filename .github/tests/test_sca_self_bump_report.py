"""Generate the maintenance PR body from inert, owned phase artifacts."""
from pathlib import Path
import json
import subprocess
import sys
from unittest.mock import patch as _import_path

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/sca-self-bump.yml'
REPORT = ROOT / '.github/scripts/sca_self_bump_report.py'

with fresh_module_tree("ci_workflow_yaml"), _import_path.object(sys, "path", [str(ROOT / ".github/scripts"), *sys.path]):
    import ci_workflow_yaml as workflow_source

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.loader is None
            or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")


SCRIPT = ROOT / ".github/scripts/check_refresh_source_streaks.py"

BUILD_CORPUS_LOG = """\
building corpus from 3 sources
raptor-sca-build-corpus: kev updated (1234 records)
raptor-sca-build-corpus: epss unchanged (98765 records)
raptor-sca-build-corpus: osv FAILED: connection reset by peer
raptor-sca-build-corpus: wrote corpus.json (99999 records)
"""


def _steps():
    job = workflow_source.load_mapping(WORKFLOW.read_text())['jobs']['self-bump']
    assert isinstance(job, dict), 'literal report job required'
    steps = job.get('steps')
    assert isinstance(steps, list) and all(isinstance(item, dict) for item in steps)
    return steps


def step(identity):
    matches = [item for item in _steps() if item.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


@pytest.mark.parametrize('state', ['success', 'git-failure', 'missing-artifact'])
def test_actual_report_step_runs_standalone_helper_with_owned_artifacts(tmp_path, state):
    import json
    import os
    import shlex
    import shutil
    import subprocess
    import sys
    repo = tmp_path / 'repo'
    scripts = repo / '.github/scripts'
    scripts.mkdir(parents=True)
    code = REPORT.read_bytes()
    (scripts / REPORT.name).write_bytes(code)
    runtime = tmp_path / 'runtime'
    runtime.mkdir()
    hardening = runtime / 'hardening report.md'
    if state != 'missing-artifact':
        hardening.write_text('Owned hardening report')
    (runtime / 'bump-proposals.md').write_text('Owned proposals')
    (runtime / 'excluded-workflows.txt').write_text('')
    tools = tmp_path / 'tools'
    tools.mkdir()
    python3 = tools / 'python3'
    python3.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
    python3.chmod(0o700)
    log = tmp_path / 'git.json'
    git = tools / 'git'
    git.write_text(f'#!{sys.executable} -IB\n' +
                  'import json,os,sys\nfrom pathlib import Path\n' +
                  'assert sys.argv[1:] == ["diff", "--no-ext-diff", "--binary"]\n' +
                  'Path(os.environ["OWNED_GIT_LOG"]).write_text(json.dumps(sys.argv[1:]))\n' +
                  'status = int(os.environ["OWNED_GIT_STATUS"])\n' +
                  'if not status: sys.stdout.write("-owned-old\\n+owned-new\\n")\n' +
                  'sys.exit(status)\n')
    git.chmod(0o700)
    bash = shutil.which('bash')
    assert bash is not None, 'bash is required to exercise the workflow shell'
    result = subprocess.run(
        [bash, '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step('phase_report')['run']],
        cwd=repo, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
                           RUNNER_TEMP=str(runtime), HARDEN_REPORT=str(hardening), HARDEN_PATCH_APPLIED='true',
                           OWNED_GIT_LOG=str(log), OWNED_GIT_STATUS='27' if state == 'git-failure' else '0'),
        capture_output=True, text=True, timeout=5,
    )
    assert json.loads(log.read_text()) == ['diff', '--no-ext-diff', '--binary']
    if state == 'success':
        assert result.returncode == 0, result.stdout + result.stderr
        report = (runtime / 'pr-body.md').read_text()
        assert 'Owned hardening report' in report and 'Owned proposals' in report
        assert '-owned-old\n+owned-new' in report
        assert 'does not establish functional or native compatibility' in report
    else:
        assert result.returncode == (27 if state == 'git-failure' else 1), result.stdout + result.stderr
        assert not (runtime / 'pr-body.md').exists()


def run_script(log: Path, ledger: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--log", str(log),
         "--ledger", str(ledger), *args],
        capture_output=True, text=True,
    )



def test_streak_builds_across_runs_and_alarms_at_threshold(tmp_path):
    log = tmp_path / "refresh.log"
    log.write_text(BUILD_CORPUS_LOG)
    ledger = tmp_path / "streaks" / "build-corpus.json"
    for expected_streak in (1, 2):
        result = run_script(log, ledger, "--format", "build-corpus",
                            "--threshold", "3")
        assert result.returncode == 0, result.stdout + result.stderr
        assert json.loads(ledger.read_text())["osv"] == expected_streak
    result = run_script(log, ledger, "--format", "build-corpus",
                        "--threshold", "3")
    assert result.returncode == 1
    assert "::error::" in result.stdout
    assert "osv" in result.stdout
    # Healthy sources never alarm.
    assert json.loads(ledger.read_text())["kev"] == 0



def test_recovery_resets_the_streak(tmp_path):
    log = tmp_path / "refresh.log"
    log.write_text(BUILD_CORPUS_LOG)
    ledger = tmp_path / "ledger.json"
    ledger.write_text(json.dumps({"osv": 2}))
    healed = BUILD_CORPUS_LOG.replace(
        "osv FAILED: connection reset by peer", "osv updated (5 records)"
    )
    log.write_text(healed)
    result = run_script(log, ledger, "--format", "build-corpus",
                        "--threshold", "3")
    assert result.returncode == 0
    assert json.loads(ledger.read_text())["osv"] == 0



def test_zero_parsed_sources_is_a_loud_failure(tmp_path):
    # Anti-vacuity: a format drift must red the run, not disarm the alarm.
    log = tmp_path / "refresh.log"
    log.write_text("some completely unrelated output\n")
    result = run_script(log, tmp_path / "ledger.json", "--format", "typosquat")
    assert result.returncode == 2
    assert "format drift" in result.stdout



def test_missing_log_is_a_loud_failure(tmp_path):
    result = run_script(tmp_path / "absent.log", tmp_path / "ledger.json",
                        "--format", "typosquat")
    assert result.returncode == 2
    assert "unreadable" in result.stdout

