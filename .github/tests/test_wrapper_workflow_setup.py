"""Exercise sandbox setup, macOS diagnostics and runner recovery with owned shell inputs."""

import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]


def _step(name):
    workflow = (ROOT / '.github/workflows/sandbox-wrappers.yml').read_text()
    match = re.search(r'(?ms)^      - name: ' + re.escape(name) + r'\n(.*?)(?=^      - |\Z)', workflow)
    assert match, name
    return match.group(1)


def _command(step):
    match = re.search(r'(?ms)^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)', step)
    assert match, step
    return textwrap.dedent(match.group(1))


def _tools(tmp_path):
    toolbin = tmp_path / 'bin'
    toolbin.mkdir()
    script = f'#!{sys.executable}\n' + textwrap.dedent('''\
        import json, os, pathlib, sys
        name = pathlib.Path(sys.argv[0]).name
        with open(os.environ['SETUP_CALLS'], 'a') as output:
            output.write(json.dumps([name, *sys.argv[1:]]) + '\\n')
        if name == 'dpkg-query':
            if os.environ.get('UIDMAP_INSTALLED') == 'true':
                print('install ok installed')
                raise SystemExit(0)
            raise SystemExit(1)
        if name == 'brew' and sys.argv[1] == '--prefix':
            if sys.argv[2] == os.environ.get('FAIL_BREW_PREFIX'):
                raise SystemExit(29)
            print(str(pathlib.Path(os.environ['SETUP_ROOT']) / sys.argv[2]))
        if name == os.environ.get('FAIL_TOOL'):
            raise SystemExit(29)
    ''')
    for name in ('sudo', 'brew', 'uv', 'gem', 'ROPgadget', 'dpkg-query'):
        target = toolbin / name
        target.write_text(script)
        target.chmod(0o700)
    return dict(os.environ, PATH=str(toolbin) + os.pathsep + os.defpath,
                SETUP_CALLS=str(tmp_path / 'calls'), SETUP_ROOT=str(tmp_path),
                GITHUB_PATH=str(tmp_path / 'github-path'), VENV_PATH=str(tmp_path),
                RUNNER_TEMP=str(tmp_path), GITHUB_WORKSPACE=str(tmp_path),
                FAIL_TOOL='', FAIL_BREW_PREFIX='')


@pytest.mark.parametrize('platform', ['Linux', 'macOS'])
@pytest.mark.parametrize('radare,gadgets', list(itertools.product([False, True], repeat=2)),
                         ids=['base', 'gadgets', 'radare', 'all-tools'])
def test_native_setup_installs_only_selected_tool_groups(tmp_path, platform, radare, gadgets):
    step = _step('Install Linux parser tools and Chromium dependencies' if platform == 'Linux'
                 else 'Install macOS parser tools')
    condition = f"if: runner.os == '{platform}'"
    if platform == 'macOS':
        condition += " && toJSON(matrix.families) != '[]'"
    assert condition + '\n' in step
    assert "NEEDS_RADARE2: ${{ contains(matrix.families, 'radare2') }}" in step
    assert "NEEDS_GADGETS: ${{ contains(matrix.families, 'gadget-parsers') }}" in step
    assert 'timeout-minutes: 8' in step
    env = _tools(tmp_path)
    env.update(NEEDS_RADARE2=str(radare).lower(), NEEDS_GADGETS=str(gadgets).lower(), NEEDS_BROWSER='false')
    result = subprocess.run(['bash', '-c', _command(step)], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [json.loads(line) for line in Path(env['SETUP_CALLS']).read_text().splitlines()]
    expected = ['binutils'] + (['libseccomp2'] if platform == 'Linux' else [])
    expected += ['radare2'] if radare else []
    expected += ['ruby'] if gadgets else []
    if platform == 'Linux':
        assert calls == [['sudo', 'bash', '.github/scripts/with-ubuntu-apt.sh',
                          'packages', *expected]]
    else:
        assert calls[0] == ['brew', 'install', *expected]
        assert (['brew', '--prefix', 'ruby'] in calls) == gadgets
        paths = Path(env['GITHUB_PATH']).read_text().splitlines()
        assert (str(tmp_path / 'ruby/bin') in paths) == gadgets
        assert str(tmp_path / 'binutils/libexec/gnubin') in paths


@pytest.mark.parametrize('platform,failure,prefix', [
    ('Linux', 'sudo', ''), ('macOS', 'brew', ''),
    ('macOS', '', 'ruby'), ('macOS', '', 'binutils'),
], ids=['apt', 'brew-install', 'ruby-prefix', 'binutils-prefix'])
def test_native_setup_refuses_package_manager_and_prefix_failures(tmp_path, platform, failure, prefix):
    step = _step('Install Linux parser tools and Chromium dependencies' if platform == 'Linux'
                 else 'Install macOS parser tools')
    env = _tools(tmp_path)
    env.update(NEEDS_RADARE2='true', NEEDS_GADGETS='true', NEEDS_BROWSER='false',
               FAIL_TOOL=failure, FAIL_BREW_PREFIX=prefix)
    result = subprocess.run(['bash', '-c', _command(step)], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 29, result.stdout + result.stderr
    if prefix == 'ruby':
        assert not Path(env['GITHUB_PATH']).exists()


@pytest.mark.parametrize('missing', [False, True], ids=['cached-tool', 'missing-tool'])
def test_cached_python_parser_tools_cover_elf_worker_and_refuse_missing_tool(tmp_path, missing):
    step = _step('Expose cached Python parser tools')
    assert "if: contains(matrix.families, 'gadget-parsers') || contains(matrix.families, 'elf-worker')" in step
    assert 'uv pip install' not in _command(step)
    env = _tools(tmp_path)
    env['VENV_PATH'] = '.venv'
    tool = tmp_path / '.venv/bin/ROPgadget'
    tool.parent.mkdir(parents=True)
    if not missing:
        tool.write_text('#!/bin/sh\nexit 0\n')
        tool.chmod(0o700)
    result = subprocess.run(['bash', '-c', _command(step)], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == (1 if missing else 0), result.stdout + result.stderr
    assert not Path(env['SETUP_CALLS']).exists()
    if missing:
        assert not Path(env['GITHUB_PATH']).exists()
    else:
        assert Path(env['GITHUB_PATH']).read_text().strip() == str(tmp_path / '.venv/bin')


@pytest.mark.parametrize('radare,gadgets', list(itertools.product([False, True], repeat=2)),
                         ids=['browser', 'browser-gadgets', 'browser-radare', 'all-tools'])
def test_linux_browser_and_parser_packages_share_the_signed_helper(tmp_path, radare, gadgets):
    step = _step('Install Linux parser tools and Chromium dependencies')
    env = _tools(tmp_path)
    env.update(NEEDS_RADARE2=str(radare).lower(), NEEDS_GADGETS=str(gadgets).lower(),
               NEEDS_BROWSER='true', VENV_PATH='.venv')
    result = subprocess.run(['bash', '-c', _command(step)], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    packages = ['binutils', 'libseccomp2'] + (['radare2'] if radare else []) + (['ruby'] if gadgets else [])
    calls = [json.loads(line) for line in Path(env['SETUP_CALLS']).read_text().splitlines()]
    assert calls == [['sudo', 'bash', '.github/scripts/with-ubuntu-apt.sh', 'packages-playwright',
                      str(tmp_path / '.venv/bin/python'), *packages]]


@pytest.mark.parametrize('failure', ['', 'gem'], ids=['pass', 'ruby-install-failure'])
def test_ruby_parser_dependencies_stay_gated_and_preserve_failures(tmp_path, failure):
    step = _step('Install Ruby parser dependencies')
    assert "if: contains(matrix.families, 'gadget-parsers')" in step
    assert 'timeout-minutes: 8' in step
    env = _tools(tmp_path)
    env['FAIL_TOOL'] = failure
    result = subprocess.run(['bash', '-c', _command(step)], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == (29 if failure else 0), result.stdout + result.stderr
    calls = [json.loads(line) for line in Path(env['SETUP_CALLS']).read_text().splitlines()]
    assert calls == [['gem', 'install', '--no-document', '--install-dir',
                      str(tmp_path / 'wrapper-gems'), 'one_gadget', '-v', '1.10.0']]


@pytest.mark.parametrize('installed,failure', [(True, ''), (False, ''), (False, 'sudo')],
                         ids=['warm-no-archive', 'missing-signed-fallback', 'install-failure'])
def test_userns_setup_refreshes_archives_only_for_missing_uidmap(tmp_path, installed, failure):
    action = (ROOT / '.github/actions/enable-userns/action.yml').read_text()
    command = textwrap.dedent(action.split('      run: |\n', 1)[1])
    env = _tools(tmp_path)
    env.update(UIDMAP_INSTALLED=str(installed).lower(), FAIL_TOOL=failure)
    result = subprocess.run(['bash', '-eo', 'pipefail', '-c', command], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == (29 if failure else 0), result.stdout + result.stderr
    calls = [json.loads(line) for line in Path(env['SETUP_CALLS']).read_text().splitlines()]
    assert calls[0] == ['dpkg-query', '-W', '-f=${Status}', 'uidmap']
    archive = ['sudo', 'bash', '.github/scripts/with-ubuntu-apt.sh', 'packages', 'uidmap']
    policy = ['sudo', 'sysctl', '-w', 'kernel.apparmor_restrict_unprivileged_userns=0']
    assert (archive in calls) is (not installed)
    assert (policy in calls) is (not failure)
    assert len(calls) == (2 if installed or failure else 3)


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


def _macos_step(name):
    step_match = re.search(r'(?ms)^      - name: ' + re.escape(name) + r'\n(.*?)(?=^      - |\Z)', _job())
    assert step_match, name
    return step_match.group(1)


@pytest.mark.parametrize('step_name', ['Run sandbox tests (macOS)', 'Run native audit checks (macOS slow)'],
                         ids=['default-phase', 'native-audit'])
@pytest.mark.parametrize('status', [0, 23], ids=['pass', 'failure'])
def test_real_shell_retains_failure_status_and_diagnostics(tmp_path, step_name, status):
    step_body = _macos_step(step_name)
    run_match = re.search(r'(?ms)^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)', step_body)
    assert run_match, step_body
    macos_command = textwrap.dedent(run_match.group(1))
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
    result = subprocess.run(['bash', '-c', macos_command], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == status, result.stdout + result.stderr
    assert 'owned pytest diagnostic' in result.stdout
    logs = list(tmp_path.glob('sandbox-macos*.log'))
    assert len(logs) == 1 and 'owned pytest diagnostic' in logs[0].read_text()
    assert len(list(tmp_path.glob('sandbox-macos*.xml'))) == 1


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


def _workflow_source(recovery_text):
    try:
        return workflow_source.load_mapping(recovery_text)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc


def _retry_limit_script(recovery):
    job = _workflow_source(recovery)['jobs']['retry-limit']
    assert job.get('runs-on') == 'ubuntu-latest'
    assert job.get('permissions') == {}
    assert job.get('timeout-minutes') == '2'
    condition = job.get('if', '')
    assert 'github.event.workflow_run.run_attempt == 2 &&' in condition
    assert "conclusion == 'failure'" in condition
    assert "conclusion == 'timed_out'" in condition
    steps = job.get('steps')
    assert isinstance(steps, list) and len(steps) == 1
    retry_step = steps[0]
    assert isinstance(retry_step, dict) and 'uses' not in retry_step
    assert retry_step.get('shell') == 'bash'
    report_body = retry_step.get('run')
    assert isinstance(report_body, str) and report_body.strip(), 'retry-limit script missing'
    return report_body


def test_retry_limit_report_runs_without_checkout_or_api_access(tmp_path):
    import os

    # Exercise the actual decoded report script, retaining no-checkout and
    # no-permissions field checks. No recovery/API command is executed here.
    recovery = (ROOT / '.github/workflows/macos-runner-recovery.yml').read_text()
    report_script = _retry_limit_script(recovery)
    summary = tmp_path / 'summary.md'
    summary.write_text('Earlier summary\n')
    result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', report_script],
                            cwd=tmp_path, capture_output=True, text=True, check=True,
                            env={**os.environ, 'GITHUB_STEP_SUMMARY': str(summary)})
    assert summary.read_text() == 'Earlier summary\n' + result.stdout
    assert 'already on attempt 2' in result.stdout
    assert 'no further retry was requested' in result.stdout
    assert 'no assigned runner' in result.stdout
    assert 'manual rerun remains available' in result.stdout
