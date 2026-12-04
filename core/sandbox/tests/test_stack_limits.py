"""Native thread stacks fit bounded tool processes without changing the parent."""

import json
import resource
import subprocess
import sys

import pytest

from core.sandbox import preexec
from core.testing.module_bindings import patch_module_attribute


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('soft,hard,mb,linux_want,darwin_want', [
    (8, None, 64, (8, 64), (8, 8)),
    (8, 16, 64, (8, 16), (8, 8)),
    (None, None, 32, (32, 32), (32, 32)),
    (32, 64, 16, (16, 16), (16, 16)),
])
def test_stack_clamps_without_raising_inherited_limits(
    monkeypatch, platform, soft, hard, mb, linux_want, darwin_want,
):
    unit = 1024 * 1024
    original = tuple(resource.RLIM_INFINITY if v is None else v * unit
                     for v in (soft, hard))
    calls = []
    patch_module_attribute(monkeypatch, preexec, 'sys', 'platform', platform)
    patch_module_attribute(monkeypatch, preexec, 'resource', 'getrlimit', lambda _: original)
    patch_module_attribute(monkeypatch, preexec, 'resource', 'setrlimit', lambda kind, value: calls.append((kind, value)))
    preexec._apply_stack_limit(mb)
    want = darwin_want if platform == 'darwin' else linux_want
    assert calls == [(resource.RLIMIT_STACK, tuple(v * unit for v in want))]


@pytest.mark.parametrize('error', [ValueError('owned kernel refusal'),
                                  OSError(1, 'owned kernel refusal')])
def test_unbounded_inherited_stack_refusal_propagates_without_retry(monkeypatch, error):
    calls = []
    patch_module_attribute(monkeypatch, preexec, 'sys', 'platform', 'darwin')
    patch_module_attribute(monkeypatch, preexec, 'resource', 'getrlimit',
                           lambda _: (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    def refuse(kind, value):
        calls.append((kind, value))
        raise error
    patch_module_attribute(monkeypatch, preexec, 'resource', 'setrlimit', refuse)
    with pytest.raises(type(error)) as raised:
        preexec._apply_stack_limit(64)
    assert raised.value is error
    assert calls == [(resource.RLIMIT_STACK, (64 * 1024**2, 64 * 1024**2))]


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
import json,resource,sys
from core.sandbox.preexec import _make_preexec_fn
from core.sandbox._spawn import _set_rlimits
original = resource.getrlimit(resource.RLIMIT_STACK)
soft,hard = original
cap = INHERITED*1024**2
if hard != resource.RLIM_INFINITY: cap = min(cap, hard)
if sys.platform == 'darwin' and soft != resource.RLIM_INFINITY: cap = min(cap, soft)
seed_soft = min(8*1024**2, cap)
if soft != resource.RLIM_INFINITY: seed_soft = min(seed_soft, soft)
resource.setrlimit(resource.RLIMIT_STACK, (seed_soft, cap))
seeded = resource.getrlimit(resource.RLIMIT_STACK)
limits=dict(stack_mb=64,memory_mb=0,max_file_mb=0,cpu_seconds=0,nofile=0,nproc=0)
if BACKEND == 'preexec': _make_preexec_fn(limits)()
else: _set_rlimits(limits)
print(json.dumps(dict(original=original, seeded=seeded,
                      applied=resource.getrlimit(resource.RLIMIT_STACK))))
""".replace('INHERITED', str(inherited_mb)).replace('BACKEND', repr(backend))
    result = subprocess.run([sys.executable, '-B', '-c', code],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    observed = json.loads(result.stdout)
    assert observed['original'] == list(before)
    seed_cap = inherited_mb * 1024**2
    if before[1] != resource.RLIM_INFINITY:
        seed_cap = min(seed_cap, before[1])
    if sys.platform == 'darwin' and before[0] != resource.RLIM_INFINITY:
        seed_cap = min(seed_cap, before[0])
    seed_soft = min(8 * 1024**2, seed_cap)
    if before[0] != resource.RLIM_INFINITY:
        seed_soft = min(seed_soft, before[0])
    assert observed['seeded'] == [seed_soft, seed_cap]
    cap = min(64 * 1024**2, seed_cap)
    if sys.platform == 'darwin':
        cap = min(cap, seed_soft)
    assert observed['applied'] == [min(seed_soft, cap), cap]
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
