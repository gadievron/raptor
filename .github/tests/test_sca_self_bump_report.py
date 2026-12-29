"""Generate the maintenance PR body from inert, owned phase artifacts."""
from pathlib import Path
import json
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/sca-self-bump.yml'
REPORT = ROOT / '.github/scripts/sca_self_bump_report.py'


_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as workflow_source

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path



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


def _checkout():
    matches = [item for item in _steps()
               if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(matches) == 1, 'missing or ambiguous checkout'
    return matches[0]


def report_python():
    return REPORT.read_text()


def test_workflow_owns_report_order_posture_and_token_separation():
    items = _steps()
    harden = step('harden')['run']
    assert '--self-test \\' in harden and '--no-llm \\' in harden
    bump = step('bump')['run']
    assert '--apply \\' in bump and '--pr-comment \\' in bump
    assert '> "$RUNNER_TEMP/bump-proposals.md"' in bump
    assert items.index(step('apply_harden')) < items.index(step('bump'))
    assert items.index(step('exclude_workflows')) < items.index(step('phase_report'))
    assert items.index(step('phase_report')) < items.index(step('changes'))
    assembly = step('phase_report')['run']
    calls = [line.strip() for line in assembly.splitlines() if not line.lstrip().startswith('#')]
    assert calls.count('python3 .github/scripts/sca_self_bump_report.py') == 1
    assert calls.index('git diff --no-ext-diff --binary > "$RUNNER_TEMP/sca-applied.patch"') < calls.index('python3 .github/scripts/sca_self_bump_report.py')
    assert 'git diff --no-ext-diff --binary > "$RUNNER_TEMP/sca-applied.patch"' in assembly
    for identity in ('harden', 'bump', 'phase_report'):
        env = step(identity).get('env', {})
        assert isinstance(env, dict)
        assert 'GH_TOKEN' not in env and 'GITHUB_TOKEN' not in env
    assert _checkout().get('with', {}).get('persist-credentials') == 'false'
    commit = step('publish')['run']
    assert 'Every change passed the full' not in commit
    assert 'not functional or native compatibility' in commit
    assert 'gh auth setup-git' in commit and 'git push --force-with-lease' in commit
    assert step('publish').get('env', {}).get('GH_TOKEN') == '${{ secrets.GITHUB_TOKEN }}'


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-report-label', True), ('missing-report', False),
    ('duplicate-report', False), ('report-env-decoy', False),
    ('inverted-phase-order', False), ('analysis-token', False), ('checkout-credentials', False),
])
def test_owned_self_bump_report_fields_keep_phase_and_token_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = workflow_source
    original = WORKFLOW.read_text()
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
    monkeypatch.setitem(globals(), 'WORKFLOW', path)
    def verify():
        compile(report_python(), '<owned-report-source>', 'exec')
        test_workflow_owns_report_order_posture_and_token_separation()
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()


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

