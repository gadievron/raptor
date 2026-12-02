"""Installed-dependency probes must not load Python from a target directory."""
import json
import os
from pathlib import Path
import subprocess
import sys
import py_compile
import shutil
import venv

import pytest

from core.security.python_probe import run_python_probe


def test_probe_ignores_target_cwd_and_startup_environment(tmp_path, monkeypatch):
    target = tmp_path/'target'
    target.mkdir()
    home = tmp_path/'home'
    home.mkdir()
    scratch = tmp_path/'scratch'
    scratch.mkdir()
    marker = target/'executed'
    payload = f'from pathlib import Path\nPath({str(marker)!r}).write_text("bad")\n'
    for module in ('json', 'sitecustomize', 'usercustomize'):
        (target/(module+'.py')).write_text(payload+'raise RuntimeError("target module loaded")\n')
    # Negative control: a normal -c import really can load this target file.
    control = subprocess.run([sys.executable, '-B', '-c', 'import json'], cwd=target,
        env={'HOME': str(home), 'PATH': os.defpath}, capture_output=True, timeout=10)
    assert control.returncode != 0 and marker.exists()
    marker.unlink()
    monkeypatch.chdir(target)
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('PYTHONPATH', str(target))
    monkeypatch.setenv('PYTHONUSERBASE', str(target))
    monkeypatch.setenv('PYTHONSTARTUP', str(target/'sitecustomize.py'))
    monkeypatch.setenv('RAPTOR_PROBE_CANARY', 'strip-me')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake-audit-canary')
    result = run_python_probe(sys.executable,
        "import json, os, sys; print(json.dumps({'cwd': os.getcwd(), "
        "'tmpdir': os.environ.get('TMPDIR'), 'paths': sys.path, "
        "'unsafe_env': sorted(k for k in os.environ if k in "
        "('PYTHONPATH', 'PYTHONUSERBASE', 'PYTHONSTARTUP', 'AWS_SECRET_ACCESS_KEY', 'RAPTOR_PROBE_CANARY'))}))",
        timeout=10, tmpdir=str(scratch))
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value['cwd'] == os.sep
    assert value['tmpdir'] == str(scratch)
    assert str(target) not in value['paths']
    assert value['unsafe_env'] == []
    assert not marker.exists()


def test_probe_preserves_installed_user_site_packages(tmp_path, monkeypatch):
    home = tmp_path/'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    executable = getattr(sys, '_base_executable', None) or sys.executable
    layout = run_python_probe(executable,
        'import json, site; print(json.dumps([site.ENABLE_USER_SITE, site.getusersitepackages()]))',
        timeout=10)
    assert layout.returncode == 0, layout.stderr
    enabled, directory = json.loads(layout.stdout)
    assert enabled, 'base interpreter unexpectedly disables user-site packages'
    site = Path(directory)
    assert site.is_relative_to(home)
    site.mkdir(parents=True)
    (site/'_raptor_probe_user_dependency.py').write_text('VALUE = 42\n')
    result = run_python_probe(executable,
        'import _raptor_probe_user_dependency as dependency; print(dependency.VALUE)', timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == b'42'


@pytest.mark.parametrize('stale_cache', [False, True], ids=['uncached-pth', 'stale-pth-pyc'])
def test_real_probe_preserves_owned_site_startup_without_bytecode_writes(
        tmp_path, monkeypatch, stale_cache):
    """Exercise original run_python_probe and real CPython, not a Popen mock.

    A source-declared owned PTH hook routes child caches into this fixture.
    The pre-fix -E control ignores PYTHONDONTWRITEBYTECODE; the actual
    producer must retain site/PTH behavior while explicitly suppressing writes.
    """
    environment = tmp_path/'owned-venv'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    executable = str(environment/'bin/python')
    packages = environment/'lib'/('python%d.%d' % sys.version_info[:2])/'site-packages'
    packages.mkdir(parents=True, exist_ok=True)
    home = tmp_path/'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('PYTHONDONTWRITEBYTECODE', '1')
    hook = packages/'owned_probe_hook.py'
    hook.write_text('VALUE = "real-owned-pth"\n')
    cache = tmp_path/'owned-cache'
    cache.mkdir()
    pth = packages/'owned_probe.pth'
    pth.write_text('import sys; sys.pycache_prefix = ' + repr(str(cache))
                   + '; import owned_probe_hook\n')
    # Discover the selected interpreter's cache path without site/PTH startup.
    lookup = subprocess.run([executable, '-I', '-S', '-B', '-X',
        'pycache_prefix=' + str(cache), '-c',
        'import importlib.util,sys; print(importlib.util.cache_from_source(sys.argv[1]))',
        str(hook)], env={'PATH': os.defpath}, cwd=tmp_path,
        capture_output=True, timeout=30, check=True)
    compiled = Path(lookup.stdout.decode().strip())
    compiled.relative_to(cache)
    if stale_cache:
        py_compile.compile(str(hook), cfile=str(compiled), doraise=True)
        before = hook.stat()
        os.utime(hook, ns=(before.st_atime_ns, before.st_mtime_ns+2_000_000_000))
    original = compiled.read_bytes() if compiled.exists() else None
    source_bytes, pth_bytes = hook.read_bytes(), pth.read_bytes()
    body = ('import sys; print(str(int(sys.flags.ignore_environment))+"|"+'
            'str(int(sys.dont_write_bytecode))+"|"+sys.modules["owned_probe_hook"].VALUE)')
    control = subprocess.run([executable, '-E', '-X', 'pycache_prefix='+str(cache), '-c', body],
        env={'PATH': os.defpath, 'HOME': str(home), 'PYTHONDONTWRITEBYTECODE': '1'},
        cwd=tmp_path, capture_output=True, timeout=30, check=True)
    assert control.stdout.strip() == b'1|0|real-owned-pth'
    assert compiled.is_file()
    assert original is None or compiled.read_bytes() != original
    # Restore only the owned cache fixture, never a selected runtime/cache.
    shutil.rmtree(cache)
    cache.mkdir()
    if original is not None:
        compiled.parent.mkdir(parents=True, exist_ok=True)
        compiled.write_bytes(original)
    def snapshot():
        return [(p.relative_to(cache).as_posix(), None if p.is_dir() else p.read_bytes())
                for p in sorted(cache.rglob('*'))]
    before_cache = snapshot()
    result = run_python_probe(executable, body, timeout=30, tmpdir=str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == b'1|1|real-owned-pth'
    assert snapshot() == before_cache
    assert hook.read_bytes() == source_bytes and pth.read_bytes() == pth_bytes
    assert (original is None and not compiled.exists()) or compiled.read_bytes() == original
