"""Native thread stacks fit bounded tool processes without changing the parent."""

import json
import resource
import subprocess
import sys

import pytest

from core.sandbox import preexec
from core.testing.module_bindings import patch_module_attribute


@pytest.mark.parametrize('soft,hard,mb,want', [
    (8, -1, 64, (8, 64)), (8, 16, 64, (8, 16)),
    (-1, -1, 32, (32, 32)), (32, 64, 16, (16, 16)),
])
def test_stack_clamps_without_raising_inherited_limits(monkeypatch, soft, hard, mb, want):
    unit = 1024 * 1024
    original = (soft * unit if soft != -1 else -1, hard * unit if hard != -1 else -1)
    calls = []
    patch_module_attribute(monkeypatch, preexec, 'resource', 'getrlimit', lambda _: original)
    patch_module_attribute(monkeypatch, preexec, 'resource', 'setrlimit', lambda kind, value: calls.append((kind, value)))
    preexec._apply_stack_limit(mb)
    assert calls == [(resource.RLIMIT_STACK, tuple(v * unit for v in want))]


@pytest.mark.parametrize('value', [True, -1, 1.5, '64', None, sys.maxsize])
def test_invalid_stack_value_refuses(value):
    with pytest.raises(ValueError):
        preexec._apply_stack_limit(value)


def test_zero_stack_setting_leaves_inherited_limits(monkeypatch):
    def unexpected(*args):
        pytest.fail('inherit must not query or change a limit')
    patch_module_attribute(monkeypatch, preexec, 'resource', 'getrlimit', unexpected)
    patch_module_attribute(monkeypatch, preexec, 'resource', 'setrlimit', unexpected)
    preexec._apply_stack_limit(0)


@pytest.mark.parametrize('backend', ['preexec', 'spawn'])
@pytest.mark.parametrize('inherited_mb', [16, 128])
def test_real_child_backend_applies_stack_ceiling(backend, inherited_mb):
    before = resource.getrlimit(resource.RLIMIT_STACK)
    code = """
import json,resource
from core.sandbox.preexec import _make_preexec_fn
from core.sandbox._spawn import _set_rlimits
hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
cap = INHERITED*1024**2 if hard == -1 else min(INHERITED*1024**2, hard)
resource.setrlimit(resource.RLIMIT_STACK, (min(8*1024**2,cap), cap))
limits=dict(stack_mb=64,memory_mb=0,max_file_mb=0,cpu_seconds=0,nofile=0,nproc=0)
if BACKEND == 'preexec': _make_preexec_fn(limits)()
else: _set_rlimits(limits)
print(json.dumps(resource.getrlimit(resource.RLIMIT_STACK)))
""".replace('INHERITED', str(inherited_mb)).replace('BACKEND', repr(backend))
    result = subprocess.run([sys.executable, '-B', '-c', code],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    cap = min(64, inherited_mb)*1024**2
    if before[1] != resource.RLIM_INFINITY:
        cap = min(cap, before[1])
    assert json.loads(result.stdout) == [min(8*1024**2,cap), cap]
    assert resource.getrlimit(resource.RLIMIT_STACK) == before


def test_spawn_stack_setup_failure_reports_refusal_before_exec(tmp_path):
    status = tmp_path / 'status'
    code = """
import os
from core.sandbox import preexec
from core.sandbox._spawn import _set_rlimits
def fail(_): raise OSError(1,'owned stack refusal')
preexec._apply_stack_limit=fail
fd=os.open(STATUS,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
_set_rlimits(dict(stack_mb=64),status_fd=fd)
print('TARGET_MUST_NOT_RUN')
""".replace('STATUS', repr(str(status)))
    result = subprocess.run([sys.executable, '-B', '-c', code],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 99
    assert 'TARGET_MUST_NOT_RUN' not in result.stdout
    assert status.read_bytes().startswith(b'C')
    assert b'requested stack limit could not apply' in status.read_bytes()
