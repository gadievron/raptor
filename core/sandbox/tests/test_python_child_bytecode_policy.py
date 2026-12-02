"""Real owned CPython startup bytecode checks, no solver/tracer workload.

The sandbox-run leaf captures the original command and executes only its
interpreter startup prefix with a harmless body. This tests startup -B, not
sandbox policy, solver queries, tracing, or delegation capability.
"""
from __future__ import annotations

import hashlib
import inspect
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys
import tempfile
import venv

import pytest


def cache_state(root):
    return [(p.relative_to(root).as_posix(), 'dir' if p.is_dir() else 'file',
             None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(root.rglob('*'))]


@pytest.mark.parametrize('route', ['symbolic', 'tracer'])
@pytest.mark.parametrize('stale_cache', [False, True], ids=['uncached-pth', 'stale-pth-pyc'])
def test_original_child_prefix_never_rewrites_owned_pth_bytecode(
        tmp_path, monkeypatch, route, stale_cache):
    environment = tmp_path / 'owned-venv'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    executable = str(environment / 'bin/python')
    packages = environment / 'lib' / ('python%d.%d' % sys.version_info[:2]) / 'site-packages'
    packages.mkdir(parents=True, exist_ok=True)
    hook = packages / 'owned_startup_hook.py'
    hook.write_text('VALUE = "owned-startup-loaded"\n')
    (packages / 'owned_startup.pth').write_text('import owned_startup_hook\n')
    cache = tmp_path / 'only-owned-bytecode-cache'
    cache.mkdir()
    # Isolate ALL possible startup cache writes from the host/base runtime.
    # -X remains explicit because isolated -I intentionally ignores PYTHON* env.
    child_env = {'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'}
    real_executable = sys.executable
    real_cache_prefix = sys.pycache_prefix
    # Resolve the owned interpreter's real cache convention with site disabled
    # and -B; this neither changes parent sys nor runs any PTH carrier.
    location = subprocess.run([executable, '-I', '-S', '-B', '-X',
        'pycache_prefix=' + str(cache), '-c',
        'import importlib.util, sys; print(importlib.util.cache_from_source(sys.argv[1]))',
        str(hook)], env=child_env, cwd=tmp_path, capture_output=True, timeout=30, check=True)
    compiled = Path(location.stdout.decode().strip())
    compiled.relative_to(cache)  # Refuse a path outside the owned cache fixture.
    assert sys.executable == real_executable and sys.pycache_prefix == real_cache_prefix
    if stale_cache:
        py_compile.compile(str(hook), cfile=str(compiled), doraise=True)
        before = hook.stat()
        os.utime(hook, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
    initial = compiled.read_bytes() if compiled.exists() else None
    before_cache = cache_state(cache)
    before_source = hook.read_bytes()
    body = ('import sys; assert "owned_startup_hook" in sys.modules; '
            'assert sys.modules["owned_startup_hook"].VALUE == "owned-startup-loaded"; '
            'print(int(sys.dont_write_bytecode))')
    # A real pre-fix isolated interpreter ignores the parent's bytecode env:
    # imports the same actual PTH module and writes/refreshes the OWNED cache.
    control = subprocess.run([executable, '-I', '-X', 'pycache_prefix=' + str(cache), '-c', body],
        env=child_env, cwd=tmp_path, capture_output=True, timeout=30, check=True)
    assert control.stdout.strip() == b'0'
    assert compiled.is_file()
    assert initial is None or compiled.read_bytes() != initial
    assert cache_state(cache) != before_cache
    # Only our owned cache fixture is restored; no selected runtime is touched.
    shutil.rmtree(cache)
    cache.mkdir()
    if initial is not None:
        compiled.parent.mkdir(parents=True, exist_ok=True)
        compiled.write_bytes(initial)
    assert cache_state(cache) == before_cache
    actual = []
    if route == 'symbolic':
        from core.symbolic import _isolate as producer
        import core.sandbox as sandbox
        def original_run_leaf(command, **options):
            assert command[0] == executable
            at = command.index('-c')
            assert command[at + 1] is producer._WORKER_SOURCE
            assert options['block_network'] and options['restrict_reads'] and options['fake_home']
            assert options['strict_env'] and options['strip_trust_markers']
            assert options['start_new_session'] and options['_untrusted_workload']
            assert options['caller_label'] == 'symbolic-worker'
            prefix = command[:at]
            result = subprocess.run([*prefix, '-X', 'pycache_prefix=' + str(cache), '-c', body],
                env=child_env, cwd=tmp_path, capture_output=True, timeout=30, check=True)
            actual.append((list(command), result))
            return result
        # Replace only the sandbox execution leaf; original _run_confined creates
        # the command and all policy fields. Never invoke a symbolic query body.
        from core.testing.module_bindings import patch_module_attribute
        from core.testing.module_views import scoped_function_imports
        shared_run = sandbox.run
        with (scoped_function_imports(producer, ('_run_confined',),
                                      {'core.sandbox': sandbox}) as imports,
              monkeypatch.context() as local):
            patch_module_attribute(local, producer, 'sys', 'executable', executable)
            local.setattr(getattr(imports, 'core.sandbox'), 'run', original_run_leaf)
            assert sys.executable == real_executable and sys.pycache_prefix == real_cache_prefix
            assert sandbox.run is shared_run
            with tempfile.TemporaryFile() as connection:
                producer._run_confined(connection, 'core.symbolic.tests.owned', 'unused', {},
                                       str(tmp_path), 30)
        assert producer.sys is sys and sandbox.run is shared_run
    else:
        from core.sandbox._tracer_launch import prepare_tracer_launch
        command, env = prepare_tracer_launch(executable, 321, str(tmp_path), 18)
        assert command[command.index('-m') + 1] == 'core.sandbox.tracer'
        assert env == {'PYTHONPATH': str(Path(inspect.getfile(prepare_tracer_launch)).resolve().parents[2]),
                       'PATH': '/usr/bin:/bin'}
        prefix = command[:command.index('-m')]
        result = subprocess.run([*prefix, '-X', 'pycache_prefix=' + str(cache), '-c', body],
            env=env, cwd=tmp_path, capture_output=True, timeout=30, check=True)
        actual.append((command, result))
    assert sys.executable == real_executable and sys.pycache_prefix == real_cache_prefix
    assert len(actual) == 1
    command, result = actual[0]
    assert '-B' in command
    assert result.stdout.strip() == b'1'
    assert cache_state(cache) == before_cache
    assert hook.read_bytes() == before_source
    assert initial is None and not compiled.exists() or compiled.read_bytes() == initial

