"""Native thread stacks fit bounded tool processes without changing the parent."""

import json
from pathlib import Path
import resource
import subprocess
import sys

import pytest

from core.sandbox import preexec
from core.testing.module_bindings import patch_module_attribute

_REPO = Path(__file__).resolve().parents[3]  # Children import core from here.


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


def _stack_ceiling(inherited, stack_mb, platform):
    soft, hard = inherited
    cap = stack_mb * 1024**2
    if hard != resource.RLIM_INFINITY:
        cap = min(cap, hard)
    if platform == 'darwin' and soft != resource.RLIM_INFINITY:
        cap = min(cap, soft)
    return [cap if soft == resource.RLIM_INFINITY else min(soft, cap), cap]


def _assert_backend_stack_result(backend, probe, observed, result, status, expected, darwin):
    detail = dict(probe=probe, observed=observed, exit=result.returncode,
                  stdout=result.stdout, stderr=result.stderr, status=repr(status))
    assert len(observed['calls']) == 1, detail
    call = observed['calls'][0]
    assert call['requested'] == expected, detail
    assert call['before'] == observed['seeded'], detail
    if probe['error'] is None:
        assert result.returncode == 0, ('backend refused an accepted native request', detail)
        assert result.stdout.splitlines() == ['STACK_TARGET_REACHED'], detail
        assert call['error'] is None and call['after'] == expected, detail
        assert observed['applied'] == expected, detail
        assert not status, detail
    else:
        # Only an independent Darwin native-setter refusal permits this arm.
        assert darwin, detail
        assert call['error'] == probe['error'], detail
        assert call['after'] == observed['seeded'] == probe['original'], detail
        assert 'STACK_TARGET_REACHED' not in result.stdout, detail
        if backend == 'spawn':
            assert result.returncode == 99, detail
            assert status.startswith(b'C:requested stack limit could not apply: '), detail
            assert probe['error']['message'].encode() in status, detail
            assert 'requested stack limit could not apply; refusing exec' in result.stderr, detail
        else:
            assert result.returncode == 73, detail
            assert observed['backend_error'] == probe['error'], detail
            assert observed['applied'] == observed['seeded'], detail
            assert 'preexec: requested stack limit could not apply; refusing exec' in result.stderr, detail
            assert not status, detail


@pytest.mark.parametrize('backend', ['preexec', 'spawn'])
def test_accepted_stack_probe_cannot_accept_backend_refusal(backend):
    limits = [8 * 1024**2, 8 * 1024**2]
    observed = dict(seeded=limits, calls=[dict(requested=limits, before=limits)])
    refused = subprocess.CompletedProcess([], 99 if backend == 'spawn' else 73,
                                          stdout='', stderr='owned refusal')
    with pytest.raises(AssertionError, match='backend refused an accepted native request'):
        _assert_backend_stack_result(backend, dict(error=None), observed, refused,
                                     b'', limits, True)


@pytest.mark.linux_native
@pytest.mark.darwin_native
@pytest.mark.parametrize('backend', ['preexec', 'spawn'])
@pytest.mark.parametrize('inherited_mb', [16, 128])
def test_real_child_backend_applies_stack_ceiling(backend, inherited_mb, tmp_path):
    before = resource.getrlimit(resource.RLIMIT_STACK)
    darwin = sys.platform == 'darwin'
    expected_seed = list(before)
    if not darwin:
        cap = inherited_mb * 1024**2
        if before[1] != resource.RLIM_INFINITY:
            cap = min(cap, before[1])
        soft = min(8 * 1024**2, cap)
        if before[0] != resource.RLIM_INFINITY:
            soft = min(soft, before[0])
        expected_seed = [soft, cap]
    expected = _stack_ceiling(expected_seed, 64, sys.platform)
    probe = dict(original=list(before), requested=expected, error=None)
    if darwin:
        # Framework executables with a custom Mach-O stack can reject even
        # unchanged rlimits (CPython issue142317). Probe the native setter in
        # a separate child, with the exact tuple the backend must request.
        code = """
import json,resource
original=resource.getrlimit(resource.RLIMIT_STACK)
soft,hard=original
cap=64*1024**2
if hard != resource.RLIM_INFINITY: cap=min(cap,hard)
if soft != resource.RLIM_INFINITY: cap=min(cap,soft)
requested=[cap if soft == resource.RLIM_INFINITY else min(soft,cap),cap]
error=None
try:
    resource.setrlimit(resource.RLIMIT_STACK, requested)
except (ValueError,OSError) as exc:
    error=dict(type=type(exc).__name__,errno=getattr(exc,'errno',None),message=str(exc))
print(json.dumps(dict(original=original,requested=requested,
                     after=resource.getrlimit(resource.RLIMIT_STACK),error=error)))
"""
        native = subprocess.run([sys.executable, '-B', '-c', code],
                                capture_output=True, text=True, timeout=30)
        assert native.returncode == 0, (native.stdout, native.stderr)
        probe = json.loads(native.stdout)
        # Exec may reset a framework executable's stack tuple. Compare the
        # two fresh same-interpreter children, not that child to this parent.
        expected_seed = probe['original']
        expected = _stack_ceiling(expected_seed, 64, 'darwin')
        assert probe['requested'] == expected, probe
        assert probe['after'] == (expected_seed if probe['error'] else expected), probe
    observation_path = tmp_path / 'stack-observation.json'
    status_path = tmp_path / 'stack-status'
    code = """
import json,os,resource,sys,types
from core.sandbox import preexec
from core.sandbox._spawn import _set_rlimits
original=resource.getrlimit(resource.RLIMIT_STACK)
if sys.platform != 'darwin':
    soft,hard=original
    cap=INHERITED*1024**2
    if hard != resource.RLIM_INFINITY: cap=min(cap,hard)
    seed_soft=min(8*1024**2,cap)
    if soft != resource.RLIM_INFINITY: seed_soft=min(seed_soft,soft)
    resource.setrlimit(resource.RLIMIT_STACK,(seed_soft,cap))
state=dict(original=original,seeded=resource.getrlimit(resource.RLIMIT_STACK),calls=[])
def save():
    with open(OBSERVATION,'w') as stream: json.dump(state,stream)
def error_data(exc):
    return dict(type=type(exc).__name__,errno=getattr(exc,'errno',None),message=str(exc))
# Observe and delegate to the real native setter; never replace its result,
# suppress its exception, change the tuple, or mock a resource capability.
native_setrlimit=resource.setrlimit
private_resource=types.ModuleType(resource.__name__)
vars(private_resource).update(vars(resource))
def observe_setrlimit(kind,value):
    if kind != resource.RLIMIT_STACK: return native_setrlimit(kind,value)
    call=dict(requested=value,before=resource.getrlimit(kind),error=None)
    state['calls'].append(call)
    try:
        return native_setrlimit(kind,value)
    except (ValueError,OSError) as exc:
        call['error']=error_data(exc)
        raise
    finally:
        call['after']=resource.getrlimit(kind)
        save()
private_resource.setrlimit=observe_setrlimit
preexec.resource=private_resource
save()
limits=dict(stack_mb=64,memory_mb=0,max_file_mb=0,cpu_seconds=0,nofile=0,nproc=0)
try:
    if BACKEND == 'preexec': preexec._make_preexec_fn(limits)()
    else:
        fd=os.open(STATUS,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try: _set_rlimits(limits,status_fd=fd)
        finally: os.close(fd)
except (ValueError,OSError) as exc:
    state['backend_error']=error_data(exc)
    state['applied']=resource.getrlimit(resource.RLIMIT_STACK)
    save()
    raise SystemExit(73)
state['applied']=resource.getrlimit(resource.RLIMIT_STACK)
save()
print('STACK_TARGET_REACHED')
""".replace('INHERITED', str(inherited_mb)).replace('BACKEND', repr(backend)).replace(
        'OBSERVATION', repr(str(observation_path))).replace('STATUS', repr(str(status_path)))
    result = subprocess.run([sys.executable, '-B', '-c', code], cwd=_REPO,
                            capture_output=True, text=True, timeout=30)
    assert observation_path.is_file(), (probe, result.stdout, result.stderr)
    observed = json.loads(observation_path.read_text())
    assert observed['original'] == (probe['original'] if darwin else list(before)), (probe, observed)
    assert observed['seeded'] == expected_seed, (probe, observed)
    status = status_path.read_bytes() if status_path.exists() else b''
    _assert_backend_stack_result(backend, probe, observed, result, status, expected, darwin)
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
    result = subprocess.run([sys.executable, '-B', '-c', code], cwd=_REPO,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 99
    assert 'TARGET_MUST_NOT_RUN' not in result.stdout
    assert status.read_bytes().startswith(b'C')
    assert b'requested stack limit could not apply' in status.read_bytes()
