"""Exercise Ubuntu APT provisioning and nightly cache recovery with local tools."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import textwrap

import pytest

from core.testing.standalone_cli import run_standalone_cli

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / '.github/scripts/with-ubuntu-apt.sh'


@pytest.fixture
def apt_runner(tmp_path):
    owned = tmp_path / 'owned apt setup'
    owned.mkdir()
    release = owned / 'os-release'
    keyring = owned / 'ubuntu-keyring.gpg'
    keyring.write_text('owned fixture; never used by real apt')

    def prepare_helper(source: Path) -> Path:
        script = source.read_text().replace('. /etc/os-release', f'. "{release}"')
        script = script.replace('/usr/share/keyrings/ubuntu-archive-keyring.gpg', str(keyring))
        script = script.replace('/tmp/raptor-ci-apt.XXXXXXXX', str(owned / 'apt.XXXXXXXX'))
        target = owned / 'helper.sh'
        target.write_text(script)
        return target

    helper = prepare_helper(HELPER)
    tools = owned / 'bin'
    tools.mkdir()
    log = owned / 'calls.jsonl'
    fake = f'#!{sys.executable}\n' + r'''
import json, os, pathlib, re, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
if name == 'dpkg':
    print(os.environ.get('FAKE_ARCH', 'amd64'))
    raise SystemExit(0)
config = pathlib.Path(os.environ['APT_CONFIG'])
text = config.read_text()
source = pathlib.Path(re.search(r'Dir::Etc::sourcelist "([^\"]+)";', text)[1])
lists = pathlib.Path(re.search(r'Dir::State::lists "([^\"]+)";', text)[1])
archives = pathlib.Path(re.search(r'Dir::Cache::archives "([^\"]+)";', text)[1])
stage = config.parent.name
command = sys.argv[4:] if name == 'timeout' else sys.argv
command_name = pathlib.Path(command[0]).name
phase = ('plan' if command_name == 'python-owned' else
         'update' if 'update' in command else
         'simulate' if '-s' in command else
         'download' if '--download-only' in command else 'install')
failures = os.environ.get('FAIL_PHASES', '').split(',')
if name == 'timeout' and stage + ':timeout-' + phase not in failures:
    env = dict(os.environ, OWNED_TIMEOUT=sys.argv[3])
    raise SystemExit(subprocess.call(command, env=env))
row = dict(name=name, args=sys.argv[1:], stage=stage, phase=phase,
           config=text, sources=source.read_text(), lists=str(lists),
           archives=str(archives), limit=os.environ.get('OWNED_TIMEOUT'),
           empty_lists=not any(lists.iterdir()))
with open(os.environ['CALL_LOG'], 'a') as output:
    output.write(json.dumps(row) + '\n')
if name == 'timeout':
    raise SystemExit(124)
if phase == 'update':
    (lists / 'owned-index').write_text(stage)
if stage + ':' + phase in failures:
    raise SystemExit(100)
if phase == 'plan':
    assert sys.argv[1:] == ['-m', 'playwright', 'install-deps', '--dry-run', 'chromium']
    status = subprocess.call(['apt-get', 'install', '-s', '--no-install-recommends', 'owned-chromium'])
    if status:
        raise SystemExit(status)
    plan = os.environ.get('FAKE_PLAN', 'missing')
    if plan == 'installed':
        print('All system dependencies are installed.')
        raise SystemExit(0)
    if plan == 'injection':
        print('Missing system dependencies (1):\n  $(touch /not-an-owned-path)')
    elif plan == 'flag':
        print('Missing system dependencies (1):\n  --allow-unauthenticated')
    elif plan == 'empty':
        print('')
    elif plan == 'header-only':
        print('Missing system dependencies (1):')
    elif plan == 'blank-package':
        print('Missing system dependencies (1):\n  ')
    elif plan == 'zero-count':
        print('Missing system dependencies (0):')
    elif plan == 'count':
        print('Missing system dependencies (2):\n  owned-chromium')
    elif plan in ('unknown', 'zero-unknown'):
        print('unexpected plan format')
        if plan == 'zero-unknown':
            raise SystemExit(0)
    else:
        print('Missing system dependencies (2):\n  owned-chromium\n  owned-fonts')
    raise SystemExit(1)
if stage == 'primary' and phase == 'update' and os.environ.get('WARN_UPDATE'):
    raise SystemExit(100 if ('APT::Update::Error-Mode=any' in sys.argv
                            or 'APT::Update::Error-Mode "any";' in text) else 0)
if phase == 'download':
    (archives / 'owned-debs').write_text(stage)
if phase == 'install':
    assert '--no-download' in sys.argv
    assert row['limit'] is None, 'dpkg configuration must not have a timeout'
    assert (archives / 'owned-debs').exists(), 'offline install has no acquired packages'
'''
    for name in ('apt-get', 'dpkg', 'python-owned', 'timeout'):
        path = tools / name
        path.write_text(fake)
        path.chmod(0o700)

    def run(*, failures='', warning=False, codename='noble', system='ubuntu',
            arch='amd64', missing_key=False, mode='packages', plan='missing'):
        release.write_text(f'ID={system}\nVERSION_CODENAME={codename}\n')
        if missing_key:
            keyring.unlink()
        env = dict(os.environ, FAKE_PLAN=plan, PATH=str(tools) + os.pathsep + os.defpath,
                   CALL_LOG=str(log), FAIL_PHASES=failures,
                   FAKE_ARCH=arch, WARN_UPDATE='1' if warning else '')
        args = ['bash', str(helper), mode]
        if mode == 'packages':
            args += ['one-package', 'another-package']
        else:
            args += [str(tools / 'python-owned')]
            if mode == 'packages-playwright':
                args += ['one-package', 'another-package']
        result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    return run


@pytest.mark.parametrize('failures,expected,status', [
    ('', [('primary', 'update'), ('primary', 'download'), ('primary', 'install')], 0),
    ('primary:update', [('primary', 'update'), ('fallback', 'update'), ('fallback', 'download'), ('fallback', 'install')], 0),
    ('primary:download', [('primary', 'update'), ('primary', 'download'), ('fallback', 'update'), ('fallback', 'download'), ('fallback', 'install')], 0),
    ('primary:update,fallback:update', [('primary', 'update'), ('fallback', 'update')], 100),
    ('primary:download,fallback:download', [('primary', 'update'), ('primary', 'download'), ('fallback', 'update'), ('fallback', 'download')], 100),
    ('primary:install', [('primary', 'update'), ('primary', 'download'), ('primary', 'install')], 100),
])
def test_bounded_routes_preserve_setup_failures(apt_runner, failures, expected, status):
    result, calls = apt_runner(failures=failures)
    assert result.returncode == status, result.stdout + result.stderr
    assert [(call['stage'], call['phase']) for call in calls] == expected
    for call in calls:
        if call['phase'] == 'update':
            assert call['empty_lists']
            assert call['limit'] == '45s'
            assert 'APT::Update::Error-Mode=any' in call['args']
        else:
            option = '--download-only' if call['phase'] == 'download' else '--no-download'
            assert call['args'] == ['install', '-y', '--no-install-recommends', option, '--', 'one-package', 'another-package']
            assert call['limit'] == ('90s' if call['phase'] == 'download' else None)
        assert 'Acquire::Retries "2";' in call['config']
        assert 'Acquire::https::Timeout "20";' in call['config']
        assert 'Dir::Etc::sourceparts "-";' in call['config']
        assert 'AllowUnauthenticated "false"' in call['config']
        assert 'AllowInsecureRepositories "false"' in call['config']
        assert all('signed-by=' in row for row in call['sources'].splitlines())
    updates = [call for call in calls if call['phase'] == 'update']
    assert len({call['lists'] for call in updates}) == len(updates)
    assert len({call['archives'] for call in calls}) == 1
    if len(updates) == 2:
        assert 'https://mirrors.kernel.org/ubuntu' in updates[1]['sources']
        assert 'archive.ubuntu.com' not in updates[1]['sources']
    if status and failures != 'primary:install':
        assert 'failed on both signed archive routes' in result.stderr
    if failures == 'primary:install':
        assert 'offline install failed' in result.stderr


def test_warning_only_incomplete_index_is_a_failed_route(apt_runner):
    result, calls = apt_runner(warning=True)
    assert result.returncode == 0, result.stderr
    assert [(call['stage'], call['phase']) for call in calls] == [
        ('primary', 'update'), ('fallback', 'update'), ('fallback', 'download'), ('fallback', 'install')]
    assert 'index refresh failed status=100' in result.stderr


@pytest.mark.parametrize('codename', ['noble', 'resolute'])
def test_each_route_keeps_actual_release_and_security_pockets(apt_runner, codename):
    result, calls = apt_runner(codename=codename, failures='primary:update')
    assert result.returncode == 0, result.stderr
    for call in calls:
        rows = call['sources'].splitlines()
        assert len(rows) == 3
        assert [row.split()[-5] for row in rows] == [codename, codename + '-updates', codename + '-security']
        assert all(row.endswith('main restricted universe multiverse') for row in rows)


@pytest.mark.parametrize('kwargs', [dict(system='debian'), dict(codename='bad/path'),
                                   dict(arch='arm64'), dict(missing_key=True)])
def test_unsupported_or_unsigned_setup_never_invokes_apt(apt_runner, kwargs):
    result, calls = apt_runner(**kwargs)
    assert result.returncode != 0
    assert calls == []


def test_playwright_dependency_install_inherits_each_scoped_config(apt_runner):
    result, calls = apt_runner(mode='playwright', failures='primary:download')
    assert result.returncode == 0, result.stderr
    plans = [call for call in calls if call['phase'] == 'plan']
    assert [call['stage'] for call in plans] == ['primary', 'fallback']
    assert all(call['limit'] == '15s' for call in plans)
    installs = [call for call in calls if call['phase'] == 'install']
    assert len(installs) == 1 and installs[0]['stage'] == 'fallback'
    assert installs[0]['args'][-2:] == ['owned-chromium', 'owned-fonts']


@pytest.mark.parametrize('mode', ['packages', 'playwright', 'packages-playwright'])
@pytest.mark.parametrize('phase', ['update', 'download'])
def test_acquisition_deadline_reaches_fallback_without_installing_primary(apt_runner, mode, phase):
    result, calls = apt_runner(mode=mode, failures='primary:timeout-' + phase)
    assert result.returncode == 0, result.stderr
    assert any(call['name'] == 'timeout' and call['stage'] == 'primary' and call['phase'] == phase for call in calls)
    installs = [call for call in calls if call['phase'] == 'install']
    assert [call['stage'] for call in installs] == ['fallback']
    assert installs[0]['limit'] is None


def test_both_acquisition_deadlines_stay_failed(apt_runner):
    result, calls = apt_runner(mode='playwright', failures='primary:timeout-download,fallback:timeout-download')
    assert result.returncode == 124
    assert not any(call['phase'] == 'install' for call in calls)
    assert 'failed on both signed archive routes' in result.stderr


@pytest.mark.parametrize('plan', ['injection', 'flag', 'count', 'unknown', 'zero-unknown',
                                 'empty', 'header-only', 'blank-package', 'zero-count'])
def test_unknown_playwright_plan_never_downloads_or_installs(apt_runner, plan):
    result, calls = apt_runner(mode='playwright', plan=plan)
    assert result.returncode != 0
    assert not any(call['phase'] in ('download', 'install') for call in calls)


@pytest.mark.parametrize('mode', ['playwright', 'packages-playwright'])
def test_already_installed_browser_preserves_parser_packages(apt_runner, mode):
    result, calls = apt_runner(mode=mode, plan='installed')
    assert result.returncode == 0, result.stderr
    installs = [call for call in calls if call['phase'] == 'install']
    assert len(installs) == (mode == 'packages-playwright')
    if installs:
        assert installs[0]['args'][-2:] == ['one-package', 'another-package']


@pytest.mark.parametrize('failures,status,stages', [
    ('', 0, ['primary']),
    ('primary:update', 0, ['primary', 'fallback']),
    ('primary:download', 0, ['primary', 'fallback']),
    ('primary:download,fallback:download', 100, ['primary', 'fallback']),
])
def test_combined_browser_and_parser_install_share_one_refresh_per_route(apt_runner, failures, status, stages):
    result, calls = apt_runner(mode='packages-playwright', failures=failures)
    assert result.returncode == status, result.stderr
    updates = [call for call in calls if call['phase'] == 'update']
    assert [call['stage'] for call in updates] == stages
    downloads = [call for call in calls if call['phase'] == 'download']
    for call in downloads:
        assert call['args'][-4:] == ['one-package', 'another-package', 'owned-chromium', 'owned-fonts']
    assert len({call['archives'] for call in calls}) == 1
    assert all('AllowUnauthenticated "false"' in call['config'] for call in calls)
    installs = [call for call in calls if call['phase'] == 'install']
    assert len(installs) == (0 if status else 1)


def test_combined_playwright_update_warning_uses_independent_fallback(apt_runner):
    result, calls = apt_runner(mode='packages-playwright', warning=True)
    assert result.returncode == 0, result.stderr
    assert [call['stage'] for call in calls if call['phase'] == 'update'] == ['primary', 'fallback']
    assert [call['stage'] for call in calls if call['phase'] == 'install'] == ['fallback']


# Exercise the nightly caller with a recorded installer in place of sudo.
def _step(name):
    workflow = (ROOT / '.github/workflows/nightly.yml').read_text()
    parts = re.split(r'^      - name: ', workflow, flags=re.M)[1:]
    return next(part for part in parts if part.splitlines()[0] == name)


def _script():
    step = _step('Install binary-analysis toolchain (radare2 + LLVM 21)')
    body = re.search(r'^        run: \|\n((?:          .*\n|\n)+)', step, re.M)
    assert body is not None
    return textwrap.dedent(body[1])


FAKE = r'''
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ['CALL_LOG'], 'a') as log:
    log.write(json.dumps([name, *args]) + '\n')
fail = os.environ.get('FAIL', '')
if name == 'python3':
    phase = args[1]
    if phase == fail:
        sys.exit(23)
    if fail == phase + '-write':
        pathlib.Path(args[-1]).write_text('partial')
        sys.exit(28)
    if phase == 'snapshot':
        pathlib.Path(args[-1]).write_text('{}')
    elif phase == 'extract':
        pathlib.Path(args[-1]).write_text(
            'Start-Date: fixture\nInstall: radare2:amd64 (1), '
            'llvm-21:amd64 (21), fonts-tool-dependency:amd64 (1)\nEnd-Date: fixture\n')
    else:
        sys.exit(91)
elif name == 'sudo':
    if args[0] == 'dpkg' and fail in ('dpkg', 'repair'):
        sys.exit(24)
    if args[:3] == ['apt-get', 'install', '-f'] and fail == 'repair':
        sys.exit(25)
    if args == ['bash', '.github/scripts/with-ubuntu-apt.sh', 'packages', 'radare2'] and fail == 'install':
        sys.exit(26)
    if '--download-only' in args:
        if fail == 'download':
            sys.exit(27)
        pathlib.Path(os.environ['DEBS_DIR'], 'captured.deb').write_text('inert')
    if args[0] == 'bash' and args != ['bash', '.github/scripts/with-ubuntu-apt.sh', 'packages', 'radare2']:
        sys.exit(94)
    if args[0] not in ('dpkg', 'apt-get', 'bash', 'mkdir', 'find', 'chown',
                        'update-alternatives', os.environ['LLVM_SCRIPT']):
        sys.exit(92)
elif name not in ('curl', 'sha256sum', 'chmod', 'r2', 'clang', 'llvm-cov', 'llvm-profdata'):
    sys.exit(93)
'''


def _run(tmp_path, *, warm=False, fail='', partial=False, usable=None):
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    fake = bindir / 'fake'
    fake.write_text(f'#!{sys.executable}\n' + FAKE)
    fake.chmod(0o755)
    for name in ('sudo', 'curl', 'sha256sum', 'chmod', 'python3', 'r2',
                 'clang', 'llvm-cov', 'llvm-profdata'):
        (bindir / name).symlink_to(fake)
    debs = tmp_path / 'debs'
    debs.mkdir()
    if warm or partial:
        (debs / 'old.deb').write_text('inert')
    llvm_script = tmp_path / 'llvm.sh'
    script = _script().replace('/tmp/llvm.sh', str(llvm_script))
    for name in ('llvm-cov', 'llvm-profdata'):
        script = script.replace(f'/usr/lib/llvm-21/bin/{name}', str(bindir / name))
    script_path = tmp_path / 'toolchain.sh'
    script_path.write_text(script)
    path_file = tmp_path / 'github-path'
    step_log = tmp_path / 'calls.jsonl'
    step_env = {'PATH': f'{bindir}:/usr/bin:/bin', 'HOME': str(tmp_path),
           'RUNNER_TEMP': str(tmp_path), 'DEBS_DIR': str(debs),
           'APT_CACHE_USABLE': str(warm if usable is None else usable).lower(),
           'GITHUB_PATH': str(path_file), 'CALL_LOG': str(step_log),
           'LLVM_SCRIPT': str(llvm_script), 'FAIL': fail,
           # the fetch is faked; the pin pair only needs to be bound
           'LLVM_SH_COMMIT': 'f' * 40, 'LLVM_SH_SHA256': 'f' * 64}
    step_result = run_standalone_cli(
        ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script_path)],
        cwd=tmp_path, env=step_env, capture_output=True, text=True, timeout=10,
    )
    step_calls = [json.loads(line) for line in step_log.read_text().splitlines()]
    return step_result, step_calls, path_file, debs


def _published(calls, path_file):
    alternatives = [call for call in calls if call[:2] == ['sudo', 'update-alternatives']]
    assert len(alternatives) == 2
    assert path_file.read_text() == '/usr/lib/llvm-21/bin\n'
    assert [call[0] for call in calls[-4:]] == ['r2', 'clang', 'llvm-cov', 'llvm-profdata']


def test_cold_window_packages_and_install_order(tmp_path):
    result, calls, path_file, debs = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert calls[0][0:3] == ['python3', '.github/scripts/apt_history_window.py', 'snapshot']
    sudo = [call[1:] for call in calls if call[0] == 'sudo']
    assert sudo[:3] == [
        ['bash', '.github/scripts/with-ubuntu-apt.sh', 'packages', 'radare2'],
        [str(tmp_path / 'llvm.sh'), '21'],
        ['apt-get', 'install', '-y', '--no-install-recommends', 'llvm-21', 'clang-21'],
    ]
    download, = [call for call in calls if '--download-only' in call]
    assert download[-3:] == ['fonts-tool-dependency', 'llvm-21', 'radare2']
    assert (debs / 'captured.deb').is_file()
    _published(calls, path_file)


@pytest.mark.parametrize('fail', ['', 'dpkg', 'repair'])
def test_warm_install_and_repair(tmp_path, fail):
    result, calls, path_file, _ = _run(tmp_path, warm=True, fail=fail)
    assert result.returncode == (25 if fail == 'repair' else 0)
    assert calls[0][:3] == ['sudo', 'dpkg', '-i']
    assert not any(call[0] == 'python3' or '--download-only' in call for call in calls)
    repairs = [call for call in calls if call[:4] == ['sudo', 'apt-get', 'install', '-f']]
    assert len(repairs) == bool(fail)
    if fail == 'repair':
        assert not path_file.exists()
    else:
        _published(calls, path_file)


@pytest.mark.parametrize('fail', ['snapshot', 'extract', 'snapshot-write', 'extract-write', 'download'])
def test_capture_failure_publishes_tools_but_fails_step(tmp_path, fail):
    result, calls, path_file, _ = _run(tmp_path, fail=fail)
    assert result.returncode != 0
    assert ['sudo', 'apt-get', 'install', '-y', '--no-install-recommends', 'llvm-21', 'clang-21'] in calls
    if fail.startswith(('snapshot', 'extract')):
        assert not any('--download-only' in call for call in calls)
    if fail.startswith('snapshot'):
        assert 'refusing cache capture' in result.stdout
        assert not any(call[0] == 'python3' and call[2] == 'extract' for call in calls)
    _published(calls, path_file)


def test_original_install_failure_stops_later_commands(tmp_path):
    result, calls, path_file, _ = _run(tmp_path, fail='install')
    assert result.returncode == 26
    assert calls[-1] == ['sudo', 'bash', '.github/scripts/with-ubuntu-apt.sh', 'packages', 'radare2']
    assert not path_file.exists()


@pytest.mark.parametrize('usable', [False, True])
def test_restore_failure_or_empty_hit_takes_cold_path(tmp_path, usable):
    result, calls, path_file, debs = _run(tmp_path, partial=not usable, usable=usable)
    assert result.returncode == 0
    assert not (debs / 'old.deb').exists()
    assert calls[0][0] == 'python3'
    assert not any(call[:2] == ['sudo', 'dpkg'] for call in calls)
    _published(calls, path_file)
