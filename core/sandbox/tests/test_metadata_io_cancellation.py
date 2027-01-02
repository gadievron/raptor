"""Metadata descriptor cleanup preserves cancellation and close-only failures."""

import errno
import json
import os
from types import ModuleType

import pytest

from core.sandbox import calibrate as cal, host_consent as hc
from core.testing.state_isolation import pin_user_state_dirs


class Cancelled(BaseException):
    pass


OPERATIONS = ['cache-stat', 'cache-read', 'host-stat', 'host-read']


@pytest.fixture
def owned(tmp_path, monkeypatch, request):
    pin_user_state_dirs(monkeypatch, tmp_path / 'state')
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setattr(cal, '_CACHE_DIR', tmp_path / 'cache')
    cal._CACHE_DIR.mkdir()
    profile = cal.SandboxProfile('/owned/tool', 'hash', 'env', 'timestamp')
    cache = cal._CACHE_DIR / 'entry.json'
    cache.write_text(profile.to_json())
    cache.chmod(0o600)
    marker = tmp_path / 'marker.json'
    marker.write_text(json.dumps({'schema': 1, 'owned': 'marker'}))
    marker.chmod(0o600)
    monkeypatch.setattr(hc, 'marker_path', lambda: marker)
    opened, closed, released = [], [], set()
    close_error = OSError(errno.EIO, 'owned close failure')
    controls = {'close_fails': False, 'primary': None, 'phase': None}

    def release_if_needed(fd):
        if fd not in released:
            os.close(fd)
            released.add(fd)

    def open_fd(*args, **kwargs):
        fd = os.open(*args, **kwargs)
        # Register ownership before any later operation can fail.
        request.addfinalizer(lambda: release_if_needed(fd))
        released.discard(fd)
        opened.append(fd)
        return fd

    def close(fd):
        os.close(fd)
        released.add(fd)
        closed.append(fd)
        if controls['close_fails']:
            raise close_error

    def fault(phase, real):
        def invoke(*args, **kwargs):
            if controls['phase'] == phase and controls['primary'] is not None:
                raise controls['primary']
            return real(*args, **kwargs)
        return invoke

    for module in (cal, hc):
        private = ModuleType('owned_metadata_os')
        vars(private).update(vars(os))
        private.open, private.close = open_fd, close
        private.fstat = fault('stat', os.fstat)
        private.read = fault('read', os.read)
        monkeypatch.setattr(module, 'os', private)

    def invoke(operation):
        if operation.startswith('cache'):
            return cal._read_cache_profile(cache)
        return hc._read_marker_record(marker)

    def assert_released():
        assert len(opened) == 1
        assert closed == opened
        with pytest.raises(OSError) as error:
            os.fstat(opened[0])
        assert error.value.errno == errno.EBADF

    return invoke, controls, close_error, assert_released, profile


@pytest.mark.parametrize('operation', OPERATIONS)
@pytest.mark.parametrize('error_type', [KeyboardInterrupt, SystemExit, Cancelled],
                         ids=['interrupt', 'exit', 'base-cancellation'])
@pytest.mark.parametrize('close_fails', [False, True], ids=['close-ok', 'close-error'])
def test_primary_cancellation_survives_cleanup(owned, operation, error_type, close_fails):
    invoke, controls, _close_error, assert_released, _profile = owned
    primary = error_type('owned primary cancellation')
    controls.update(primary=primary, phase=operation.split('-')[1], close_fails=close_fails)
    with pytest.raises(error_type) as caught:
        invoke(operation)
    assert_released()
    assert caught.value is primary


@pytest.mark.parametrize('operation', ['cache-read', 'host-read'])
@pytest.mark.parametrize('close_fails', [False, True], ids=['close-ok', 'close-error'])
def test_successful_body_keeps_close_failure_authoritative(owned, operation, close_fails):
    invoke, controls, close_error, assert_released, profile = owned
    controls['close_fails'] = close_fails
    if close_fails:
        with pytest.raises(OSError) as caught:
            invoke(operation)
        assert caught.value is close_error
    else:
        result = invoke(operation)
        if operation.startswith('cache'):
            assert result == profile
        else:
            assert result == ({'schema': 1, 'owned': 'marker'}, None)
    assert_released()


@pytest.mark.parametrize('route', ['cache', 'host'])
@pytest.mark.parametrize('phase', ['stat', 'read'])
def test_public_readers_do_not_turn_cancellation_into_fallback(owned, monkeypatch, route, phase):
    _invoke, controls, _close_error, assert_released, _profile = owned
    primary = KeyboardInterrupt('owned cancellation')
    controls.update(primary=primary, phase=phase, close_fails=True)
    if route == 'cache':
        call = lambda: cal._load_from_cache('entry')
    else:
        # Reach the reader without inspecting the operator's host.
        private_sys = ModuleType('owned_host_sys')
        vars(private_sys).update(vars(hc.sys))
        private_sys.platform = 'linux'
        monkeypatch.setattr(hc, 'sys', private_sys)
        monkeypatch.setattr(hc, '_is_wsl', lambda: True)
        call = hc.applied_consent
    with pytest.raises(KeyboardInterrupt) as caught:
        call()
    assert_released()
    assert caught.value is primary


@pytest.mark.parametrize('route', ['cache', 'host'])
def test_public_readers_still_fail_closed_on_close_only_error(owned, monkeypatch, route):
    _invoke, controls, _close_error, assert_released, _profile = owned
    controls['close_fails'] = True
    if route == 'cache':
        assert cal._load_from_cache('entry') is None
    else:
        private_sys = ModuleType('owned_host_sys')
        vars(private_sys).update(vars(hc.sys))
        private_sys.platform = 'linux'
        monkeypatch.setattr(hc, 'sys', private_sys)
        monkeypatch.setattr(hc, '_is_wsl', lambda: True)
        assert hc.applied_consent() is None
    assert_released()
