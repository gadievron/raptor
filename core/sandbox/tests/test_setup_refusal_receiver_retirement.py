"""Explicit setup refusals retain their status without certifying a handoff."""

import os
import socket
from types import SimpleNamespace

import pytest

from core.sandbox import _spawn
from core.sandbox.errors import SandboxSetupError
from core.testing.module_views import module_function_view


def _collect(tmp_path, frame, *, transport_error=None, duplicate=False, observer=None):
    """Use owned pipes/endpoints and inert wait status, never a native child."""
    status_r, status_w = os.pipe()
    death_r, death_w = os.pipe()
    parent, child = socket.socketpair()
    owned = {status_r, death_w}
    failures = []
    retired = []
    registry = _spawn._NativeUnixScopeRegistry()
    if transport_error is not None:
        registry.record_failure(transport_error)
    if duplicate:
        class Supervisor:
            def close(self):
                pass

            def retire_native(self, deadline):
                pass
        registry.append(Supervisor())
        registry.append(Supervisor())
    os.write(status_w, frame)
    os.close(status_w)
    os.close(death_r)
    os.set_blocking(status_r, False)
    root = tmp_path / 'owned-collection'
    root.mkdir()

    def waitpid(pid, flags):
        assert (pid, flags) == (987654321, 0)
        return pid, 126 << 8

    def close(fd):
        if fd in owned:
            owned.remove(fd)
            os.close(fd)

    def leftovers():
        for fd in tuple(owned):
            close(fd)
        retired.append('fds')

    def retire():
        try:
            registry.retire(parent, child, None)
        except BaseException as error:
            failures.append(error)
            raise

    os_view = SimpleNamespace(**vars(os))
    os_view.waitpid = waitpid
    view = module_function_view(_spawn, bindings={'os': os_view})
    try:
        result = view._collect_parent_result(
            SandboxSetupError=SandboxSetupError, cmd=['INERT-NOT-EXECUTED'],
            child_pid=987654321, timeout=None, text=False, pidns_attest=False,
            _capture_any=False, _capture_stdout=False, _capture_stderr=False,
            _capture_cap=0, out_r=None, err_r=None, status_r=status_r, att_r=None,
            death_w=death_w, tracer_pid=None, _exec_pid_delivered=False,
            _execution_handoff=None, _parent_fds=owned, _root_dir=str(root),
            _native_retirement_owner=observer, _native_retirement_faults=failures,
            _close_parent_fd=close, retire_scope_endpoints=retire,
            _retire_audit_config=lambda: retired.append('audit'),
            _retire_evidence=lambda: retired.append('evidence'),
            _close_leftover=leftovers,
            _fail_native_retirement=lambda error: failures.append(error),
        )
        return result, failures
    finally:
        # Original collection must attempt every supplied owner, even on fault.
        assert retired == ['audit', 'evidence', 'fds']
        assert not owned
        assert parent.fileno() == child.fileno() == -1
        assert not root.exists()
        parent.close()
        child.close()


@pytest.mark.parametrize('category', list('MLSUXPFC'))
def test_explicit_setup_refusal_survives_absent_receiver_handoff(tmp_path, category):
    cp, failures = _collect(tmp_path, (category + ':original setup refusal').encode())
    assert cp.returncode == 126
    assert cp._setup_status == (category, 'original setup refusal')
    assert failures
    assert all(isinstance(error, RuntimeError) for error in failures)
    assert all(str(error) == 'unix-scope receiver handoff is incomplete' for error in failures)


@pytest.mark.parametrize('frame', [b'G:', b'', b'!:unknown', b'Z:unknown'])
def test_unknown_or_executed_status_still_refuses_missing_handoff(tmp_path, frame):
    with pytest.raises(RuntimeError, match='handoff is incomplete'):
        _collect(tmp_path, frame)


@pytest.mark.parametrize('failure_type', [OSError, RuntimeError, KeyboardInterrupt, SystemExit])
def test_real_transport_failure_keeps_original_identity(tmp_path, failure_type):
    error = failure_type('original receiver or owner fault')
    with pytest.raises(failure_type) as caught:
        _collect(tmp_path, b'M:original setup refusal', transport_error=error)
    assert caught.value is error


def test_extra_supervisors_are_not_an_absent_handoff(tmp_path):
    with pytest.raises(RuntimeError, match='handoff is incomplete'):
        _collect(tmp_path, b'M:original setup refusal', duplicate=True)


class _NegativeObserver:
    """Record component negatives only; no native receipt or completion exists."""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def fail_native_cleanup(self, error):
        if self.calls:
            raise AssertionError('original negative native record was already consumed')
        self.calls.append(error)
        if self.error is not None:
            raise self.error

    def complete_native_cleanup(self):
        raise AssertionError('component fixture cannot certify native cleanup')


def test_original_negative_recording_precedes_retained_setup_result(tmp_path):
    observer = _NegativeObserver()
    cp, failures = _collect(tmp_path, b'M:original setup refusal', observer=observer)
    assert cp._setup_status == ('M', 'original setup refusal')
    assert len(observer.calls) == 1
    assert observer.calls[0] is failures[0]


@pytest.mark.parametrize('failure_type', [OSError, KeyboardInterrupt, SystemExit])
def test_negative_recording_fault_propagates_without_certification(tmp_path, failure_type):
    error = failure_type('original negative-recording cleanup fault')
    observer = _NegativeObserver(error)
    with pytest.raises(failure_type) as caught:
        _collect(tmp_path, b'M:original setup refusal', observer=observer)
    assert caught.value is error
    assert len(observer.calls) == 1
