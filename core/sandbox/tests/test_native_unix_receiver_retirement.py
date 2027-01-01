"""Retirement of actual parent receiver threads without entering native code."""

import socket
import threading
import time

import pytest

from core.sandbox import _spawn


class _Supervisor:
    def __init__(self):
        self.closed = threading.Event()
        self.retired = False

    def close(self):
        self.closed.set()

    def retire_native(self, deadline):
        assert self.closed.is_set()
        assert not _registry_thread_alive(self)
        self.retired = True


def _registry_thread_alive(supervisor):
    receiver = getattr(supervisor, 'receiver', None)
    return receiver is not None and receiver.is_alive()


def test_native_scope_joins_actual_receiver_before_supervisor_retirement():
    registry = _spawn._NativeUnixScopeRegistry()
    supervisor = _Supervisor()

    def serve():
        registry.append(supervisor)
        supervisor.closed.wait()

    receiver = threading.Thread(target=serve)
    registry.receiver = receiver
    supervisor.receiver = receiver
    receiver.start()
    try:
        registry.retire(None, None, None)
        assert not receiver.is_alive()
        assert supervisor.retired
    finally:
        supervisor.close()
        receiver.join(1)


def test_native_scope_accepts_already_sent_late_receiver_handoff():
    registry = _spawn._NativeUnixScopeRegistry()
    supervisor = _Supervisor()
    ready = threading.Event()

    def serve():
        ready.wait()
        registry.append(supervisor)
        supervisor.closed.wait()

    receiver = threading.Thread(target=serve)
    registry.receiver = receiver
    supervisor.receiver = receiver
    receiver.start()
    ready.set()
    try:
        registry.retire(None, None, None)
        assert not receiver.is_alive()
        assert supervisor.retired
    finally:
        ready.set()
        supervisor.close()
        receiver.join(1)


def test_stopping_registry_closes_late_supervisor():
    registry = _spawn._NativeUnixScopeRegistry()
    registry.retire(None, None, None)
    supervisor = _Supervisor()
    registry.append(supervisor)
    assert supervisor.closed.is_set()


def test_receiver_fault_keeps_exact_protected_primary_and_retires_endpoints():
    registry = _spawn._NativeUnixScopeRegistry()
    failure = KeyboardInterrupt('receiver failure')
    registry.record_failure(OSError('earlier ordinary close'))
    registry.record_failure(failure)
    left, right = socket.socketpair()
    try:
        with pytest.raises(KeyboardInterrupt) as caught:
            registry.retire(left, right, None)
        assert caught.value is failure
        assert left.fileno() == right.fileno() == -1
    finally:
        left.close()
        right.close()


def test_missing_receiver_handoff_is_not_success():
    registry = _spawn._NativeUnixScopeRegistry()
    left, right = socket.socketpair()
    try:
        with pytest.raises(RuntimeError, match='handoff is incomplete'):
            registry.retire(left, right, None)
        assert left.fileno() == right.fileno() == -1
    finally:
        left.close()
        right.close()


def test_live_receiver_timeout_does_not_certify(monkeypatch):
    registry = _spawn._NativeUnixScopeRegistry()
    release = threading.Event()
    receiver = threading.Thread(target=release.wait)
    registry.receiver = receiver
    registry.receiver_ready.set()
    monkeypatch.setattr(_spawn, '_CHILD_CLEANUP_TIMEOUT_S', 0.02)
    receiver.start()
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match='receiver did not retire'):
            registry.retire(None, None, None)
        assert receiver.is_alive()
        assert time.monotonic() - started < 1
    finally:
        release.set()
        receiver.join(1)
    assert not receiver.is_alive()


def test_supervisor_failure_still_attempts_all_owners():
    registry = _spawn._NativeUnixScopeRegistry()
    failure = OSError('owned worker cleanup')

    class FailingSupervisor(_Supervisor):
        def retire_native(self, deadline):
            raise failure

    first, second = FailingSupervisor(), _Supervisor()
    registry.append(first)
    registry.append(second)
    with pytest.raises(OSError) as caught:
        registry.retire(None, None, None)
    assert caught.value is failure
    assert first.closed.is_set() and second.closed.is_set()
    assert second.retired
