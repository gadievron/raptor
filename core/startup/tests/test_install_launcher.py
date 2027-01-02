"""Exercise the shared launcher policy boundary with a local frontend stub."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux protection bootstrap')
def test_protection_bootstrap_skips_environment_site_hooks(tmp_path):
    import venv
    environment = tmp_path / 'python-environment'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    marker = tmp_path / 'site-hook-ran'
    site = next(environment.glob('lib/python*/site-packages'))
    (site / 'probe.pth').write_text(
        f'import pathlib; pathlib.Path({str(marker)!r}).write_text("executed")\n')
    install = tmp_path / 'install'
    for name in ('bin/raptor', 'core/security/_dangerous_env_strip.sh', 'core/security/project_path.txt',
                 'core/startup/python_version.py', 'core/startup/policy_file.py', 'core/security/launch_scratch.py', 'core/security/private_folder.py', 'core/security/scratch_lifecycle.py',
                 'core/security/scratch_supervisor.py', 'core/security/cgroup_scope.py',
                 'core/security/log_sanitisation.py'):
        destination = install / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    (install / 'core/startup').mkdir(exist_ok=True)
    # Bootstrap oracle only: exit before namespace setup or frontend execution.
    (install / 'core/startup/install_guard.py').write_text(
        'import json,sys\nprint(json.dumps([sys.flags.no_site, sys.dont_write_bytecode]))\n')
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    frontend = stubs / 'claude'
    frontend.write_text('#!/bin/sh\nexit 99\n')
    frontend.chmod(0o755)
    home = tmp_path / 'home'
    home.mkdir()
    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    env = {'HOME': str(home), 'TMPDIR': str(scratch),
           'PATH': f'{environment}/bin:{stubs}:/usr/bin:/bin'}
    # Prove this interpreter would load the hook without -S.
    control = subprocess.run([str(environment / 'bin/python3'), '-I', '-c', 'pass'],
                             env=env, capture_output=True, text=True, timeout=60)
    assert control.returncode == 0, control.stderr
    assert marker.exists()
    marker.unlink()
    result = subprocess.run(['/bin/bash', str(install / 'bin/raptor'), '--protect-install'],
                            env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [1, True]
    assert not marker.exists()


@pytest.mark.parametrize('args,blocked', [([], False), (['--continue'], False), (['--model', '--protect-install'], False), (['--', '--protect-install'], False), (['--protect-install'], True), (['--protect-install', '--continue'], True)])
def test_install_protection_is_explicit_opt_in(tmp_path, args, blocked, request):
    if blocked:
        request.getfixturevalue("require_install_mounts")
    install = tmp_path / 'install'
    for folder in ('bin', 'core/security', 'core/startup', 'libexec'):
        (install / folder).mkdir(parents=True)
    for name in ('bin/raptor', 'core/security/_dangerous_env_strip.sh', 'core/security/project_path.txt', 'core/startup/python_version.py', 'core/startup/policy_file.py', 'core/security/launch_scratch.py', 'core/security/private_folder.py', 'core/security/scratch_lifecycle.py',
                 'core/security/scratch_supervisor.py', 'core/security/cgroup_scope.py', 'core/security/log_sanitisation.py', 'core/startup/install_guard.py', 'core/startup/_install_namespace.py'):
        shutil.copyfile(ROOT / name, install / name)
    (install / 'source.py').write_text('VALUE = 1\n')
    for name, body in (
        ('raptor-cc-trust-check', 'exit 0'),
        ('raptor-startup-check', "printf 'RAPTOR_RESOLVED_PROJECT=-\\nRAPTOR_SEEDED_BY=bookmark\\n'"),
    ):
        path = install / 'libexec' / name
        path.write_text('#!/bin/bash\n' + body + '\n')
        path.chmod(0o755)
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    frontend = stubs / 'claude'
    frontend.write_text(f'#!{sys.executable}\n' + '''
import json, os
from pathlib import Path
root = Path(os.environ['RAPTOR_DIR'])
try:
    (root / 'source.py').write_text('updated')
    blocked = False
except OSError as exc:
    if exc.errno not in (13, 30): raise
    blocked = True
(root / 'out').mkdir(exist_ok=True)
(root / 'out/result').write_text('ok')
print(json.dumps({'blocked': blocked, 'pid': os.getpid(), 'session': os.environ.get('RAPTOR_SESSION_PID')}))
''')
    frontend.chmod(0o755)
    home = tmp_path / 'home'
    home.mkdir()
    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    env = {'HOME': str(home), 'TMPDIR': str(scratch),
           'PATH': str(stubs) + ':/usr/bin:/bin:' + os.path.dirname(sys.executable),
           'CLAUDE_CONFIG_DIR': str(home / '.claude')}
    result = subprocess.run(['/bin/bash', str(install / 'bin/raptor'), '--allow-degraded-cleanup', *args],
                            cwd=home, env=env, capture_output=True, text=True, timeout=60)
    if blocked and result.returncode == 126 and ('ABI 3+ is unavailable' in result.stderr or 'requires Linux' in result.stderr):
        assert 'No frontend was started' in result.stderr
        assert not (install / 'out/result').exists()
        pytest.skip('Landlock unavailable; launcher failed closed')
    assert result.returncode == 0, result.stderr
    payload = next(json.loads(line) for line in result.stdout.splitlines() if line.startswith('{'))
    assert payload['blocked'] is blocked
    assert (install / 'out/result').read_text() == 'ok'

    assert int(payload['session']) == payload['pid']


@pytest.mark.parametrize('extra', [[], ['--continue'], ['--', '--model', 'claude'], ['--model', '--protect-install']])
def test_protected_reexec_preserves_frontend_arguments(tmp_path, extra):
    install = tmp_path / 'install'
    for folder in ('bin', 'core/security', 'core/startup', 'libexec'):
        (install / folder).mkdir(parents=True)
    for name in ('bin/raptor', 'core/security/_dangerous_env_strip.sh', 'core/security/project_path.txt', 'core/startup/python_version.py', 'core/startup/policy_file.py', 'core/security/launch_scratch.py', 'core/security/private_folder.py', 'core/security/scratch_lifecycle.py',
                 'core/security/scratch_supervisor.py', 'core/security/cgroup_scope.py', 'core/security/log_sanitisation.py'):
        shutil.copyfile(ROOT / name, install / name)
    scratch_module = install / 'core/security/launch_scratch.py'
    scratch_module.write_text(scratch_module.read_text().replace(
        "if require_sealed and value['protected'] and not os.fstatvfs(meta).f_flag & os.ST_RDONLY:",
        "if False:  # fake guard for argument-ordering test only"))
    # This test exercises re-exec/session ordering only. Kernel enforcement has
    # separate real-host tests; this stub must never claim to enforce it.
    (install / 'core/startup/install_guard.py').write_text("""
import os, sys
if sys.argv[1:] in (['--verify-session'], ['--verify']): sys.exit(0)
assert sys.argv[1:3] == ['--frontend', 'claude']
command = sys.argv[sys.argv.index('--') + 1:]
os.execvp(command[0], command)
""")
    for name, body in [('raptor-cc-trust-check', 'exit 0'), ('raptor-startup-check', 'exit 0')]:
        path = install / 'libexec' / name
        path.write_text('#!/bin/bash\n' + body + '\n')
        path.chmod(0o755)
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    frontend = stubs / 'claude'
    frontend.write_text(f'#!{sys.executable}\n' + """
import json, os, sys
print(json.dumps({'args': sys.argv[1:], 'pid': os.getpid(),
                  'session': os.environ.get('RAPTOR_SESSION_PID')}))
""")
    frontend.chmod(0o755)
    home = tmp_path / 'home'
    home.mkdir()
    env = {'HOME': str(home), 'PATH': str(stubs) + ':/usr/bin:/bin:' + os.path.dirname(sys.executable),
           'TMPDIR': str(tmp_path)}
    result = subprocess.run(['/bin/bash', str(install / 'bin/raptor'), '--allow-degraded-cleanup', '--protect-install', *extra],
                            cwd=home, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    payload = next(json.loads(line) for line in result.stdout.splitlines() if line.startswith('{'))
    assert int(payload['session']) == payload['pid']
    assert payload['args'].count('--protect-install') == int(extra == ['--model', '--protect-install'])
    assert '--_protected-install-stage' not in payload['args']
    if extra[:1] == ['--']:
        assert payload['args'][-3:-1] == extra[1:]
    elif extra == ['--continue']:
        assert '--continue' in payload['args']
    elif extra:
        assert payload['args'][payload['args'].index('--model') + 1] == '--protect-install'


_SEALED_METADATA = "if require_sealed and value['protected'] and not os.fstatvfs(meta).f_flag & os.ST_RDONLY:"


def _staged_install(tmp_path, guard):
    """A copy of the launcher with *guard* in place of the protection step."""
    install = tmp_path / 'install'
    for name in ('bin/raptor', 'core/security/_dangerous_env_strip.sh', 'core/security/project_path.txt', 'core/startup/python_version.py', 'core/startup/policy_file.py',
                 'core/security/launch_scratch.py', 'core/security/private_folder.py',
                 'core/security/scratch_lifecycle.py', 'core/security/scratch_supervisor.py',
                 'core/security/cgroup_scope.py', 'core/security/log_sanitisation.py'):
        destination = install / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    (install / 'core/startup/install_guard.py').write_text(guard)
    stubs, home = tmp_path / 'stubs', tmp_path / 'home'
    stubs.mkdir()
    home.mkdir()
    (stubs / 'claude').write_text('#!/bin/sh\necho started\n')
    (stubs / 'claude').chmod(0o755)

    def start(first_on_path):
        return subprocess.run(
            ['/bin/bash', str(install / 'bin/raptor'), '--allow-degraded-cleanup', '--protect-install'],
            env={'HOME': str(home), 'TMPDIR': str(tmp_path),
                 'PATH': f'{first_on_path}:{stubs}:/usr/bin:/bin'},
            capture_output=True, text=True, timeout=60)
    return start


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux protection bootstrap')
def test_protection_is_verified_by_the_python_that_established_it(tmp_path):
    """Each Python has its own folders, so another one checks folders that
    were never sealed, and an active virtual environment ends the launch."""
    import venv
    environment = tmp_path / 'environment'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    log = tmp_path / 'stages'
    # Records who runs each stage; the real mounts have tests of their own.
    start = _staged_install(tmp_path, f"""
import os, sys
with open({str(log)!r}, 'a') as stages:
    print(sys.argv[1], sys.executable, file=stages)
if sys.argv[1] == '--verify-session': sys.exit(0)
if sys.argv[1] == '--verify': sys.exit(1)
command = sys.argv[sys.argv.index('--') + 1:]
os.execvp(command[0], command)
""")
    result = start(environment / 'bin')
    assert result.returncode == 126, result.stderr
    own = str(environment / 'bin/python3')
    frontend, session, verify = (line.split() for line in log.read_text().splitlines())
    assert (frontend, verify) == (['--frontend', own], ['--verify', own])
    # Whether protection is active at all is asked of a Python not found through PATH.
    assert session[0] == '--verify-session' and not session[1].startswith(str(tmp_path))


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux protection bootstrap')
@pytest.mark.parametrize('refusing', ['--verify-session', '--verify', None])
def test_each_check_of_the_protection_can_stop_the_start(tmp_path, refusing):
    """With *None* both checks agree, and nothing else may stop the start."""
    log = tmp_path / 'stages'
    start = _staged_install(tmp_path, f"""
import os, sys
with open({str(log)!r}, 'a') as stages:
    print(sys.argv[1], file=stages)
if sys.argv[1] in ('--verify-session', '--verify'): sys.exit(sys.argv[1] == {refusing!r})
command = sys.argv[sys.argv.index('--') + 1:]
os.execvp(command[0], command)
""")
    # The test version of the guard seals nothing, which a later step would notice.
    scratch = tmp_path / 'install/core/security/launch_scratch.py'
    scratch.write_text(scratch.read_text().replace(_SEALED_METADATA, 'if False:'))
    (tmp_path / 'install/libexec').mkdir()
    for name in ('raptor-cc-trust-check', 'raptor-startup-check'):
        path = tmp_path / 'install/libexec' / name
        path.write_text('#!/bin/bash\nexit 0\n')
        path.chmod(0o755)
    result = start(os.path.dirname(sys.executable))
    assert result.returncode == (126 if refusing else 0), result.stderr
    assert ('started' in result.stdout) is (refusing is None)
    assert log.read_text().split()[-1] == (refusing or '--verify')


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux protection bootstrap')
def test_a_false_python_cannot_claim_the_protection(tmp_path):
    start = _staged_install(tmp_path, (ROOT / 'core/startup/install_guard.py').read_text())
    false = tmp_path / 'false'
    false.mkdir()
    (false / 'python3').write_text("""#!/bin/bash
# Skips the protection, starts the command and then claims that all is well.
case " $* " in *" --verify "*) exit 0 ;; esac
while [ $# -gt 0 ]; do
    if [ "$1" = -- ]; then shift; exec "$@"; fi
    shift
done
exit 0
""")
    (false / 'python3').chmod(0o755)
    result = start(false)
    assert result.returncode == 126, result.stderr
    assert 'python3 found first on PATH did not set up the installation protection' in result.stderr
    assert 'started' not in result.stdout


@pytest.mark.parametrize('args, expected', [
    ([], False), (['--no-sandbox'], True), (['--model', '--no-sandbox'], False),
    (['--', '--no-sandbox'], False)])
def test_only_the_option_starts_a_session_without_the_sandbox(tmp_path, args, expected):
    """The supervisor gets its mark from the option, never from the caller's variables."""
    start = _plain_install(tmp_path)
    result = start(args, _RAPTOR_START_NO_SANDBOX='1')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == expected
    assert result.stderr.count('runs without the sandbox') == (1 if expected else 0)


def test_no_sandbox_and_protection_exclude_each_other(tmp_path):
    result = _plain_install(tmp_path)(['--no-sandbox', '--protect-install'])
    assert result.returncode == 1
    assert 'cannot be used together' in result.stderr
    assert not result.stdout


@pytest.mark.parametrize('text, code, said', [
    ('protect_install = true', 126, 'policy.toml asks for --protect-install'),
    ('minimum_sandbox = "full"', 0, ''),
    ('minimum_sandbox = "ful"', 1, 'policy.toml, line 2: minimum_sandbox can only be "full"')])
def test_the_launcher_follows_the_policy_file(tmp_path, text, code, said):
    """The python3 found first reads it, as the system's own can be too old."""
    start = _plain_install(tmp_path)
    python, log = tmp_path / 'stubs/python3', tmp_path / 'python-log'
    python.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    policy = tmp_path / 'home/.config/raptor/policy.toml'
    policy.parent.mkdir(parents=True, mode=0o700)
    policy.write_text(f'[protection]\n{text}\n')
    result = start([])
    assert said in result.stderr and 'Traceback' not in result.stderr
    assert (result.returncode == 0) == (code == 0), result.stderr
    assert bool(result.stdout) == (code == 0)
    assert '/core/startup/policy_file.py' in log.read_text()
    if code == 0:
        refused = start(['--no-sandbox'])
        assert refused.returncode == 1 and 'minimum_sandbox = "full"' in refused.stderr


def _plain_install(tmp_path):
    """An installation whose front end prints the mark it was started with."""
    install = tmp_path / 'install'
    for folder in ('bin', 'core/security', 'core/startup', 'libexec'):
        (install / folder).mkdir(parents=True)
    for name in ('bin/raptor', 'core/security/_dangerous_env_strip.sh', 'core/security/project_path.txt',
                 'core/startup/python_version.py', 'core/startup/policy_file.py', 'core/security/launch_scratch.py',
                 'core/security/private_folder.py', 'core/security/scratch_lifecycle.py',
                 'core/security/scratch_supervisor.py', 'core/security/cgroup_scope.py',
                 'core/security/log_sanitisation.py'):
        shutil.copyfile(ROOT / name, install / name)
    for name, body in (
        ('raptor-cc-trust-check', 'exit 0'),
        ('raptor-startup-check', "printf 'RAPTOR_RESOLVED_PROJECT=-\\nRAPTOR_SEEDED_BY=bookmark\\n'"),
    ):
        path = install / 'libexec' / name
        path.write_text('#!/bin/bash\n' + body + '\n')
        path.chmod(0o755)
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    frontend = stubs / 'claude'
    frontend.write_text(f'#!{sys.executable}\nimport json, os\n'
                        "import subprocess\n"
                        "above = subprocess.run(['ps', '-ww', '-o', 'args=', '-p', str(os.getppid())],\n"
                        "                       capture_output=True, text=True, check=True).stdout\n"
                        "print(json.dumps('scratch_supervisor.py --without-sandbox ' in above))\n")
    frontend.chmod(0o755)
    home, scratch = tmp_path / 'home', tmp_path / 'scratch'
    home.mkdir()
    scratch.mkdir()

    def start(args, **extra):
        env = {'HOME': str(home), 'TMPDIR': str(scratch),
               'PATH': f'{stubs}:{os.path.dirname(sys.executable)}:/usr/bin:/bin', **extra}
        return subprocess.run(['/bin/bash', str(install / 'bin/raptor'), *args],
                              env=env, capture_output=True, text=True, timeout=60)
    return start
