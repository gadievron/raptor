"""Ordinary original lifecycle methods, no policy construction/native proof."""
import os
import threading
import time

import pytest

from core.sandbox import _unix_scope as scope
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture
def owner():
    fd, writer = os.pipe()
    obj = scope.UnixScopeSupervisor.__new__(scope.UnixScopeSupervisor)
    obj._fd, obj._owns_fd = fd, True
    obj._close_lock = threading.RLock()
    obj._closed = threading.Event()
    obj._inflight = threading.Semaphore(scope._MAX_INFLIGHT)
    obj._worker_lock, obj._fault_lock = threading.RLock(), threading.Lock()
    obj._workers, obj._retirement_faults = {}, []
    obj._notif_lock, obj._notif_deadlines = threading.Lock(), {}
    obj._label = "owned-lifecycle"
    try:
        yield obj
    finally:
        obj.close()
        os.close(writer)


def test_no_worker_retires_owned_pipe(owner):
    owner.retire_native(time.monotonic() + 1)
    assert not owner._owns_fd and not owner._workers
    with pytest.raises(OSError):
        os.fstat(owner._fd)


def test_completed_worker_is_joined(owner):
    done = threading.Event()
    owner._handle_one = lambda *args: done.set()
    owner._start_notification_worker(1, 0, 0, 0, 0, 0)
    assert done.wait(2)
    owner.retire_native(time.monotonic() + 2)
    assert not owner._workers and not owner._notif_deadlines


def test_parked_worker_remains_owned_until_actual_completion(owner):
    entered, release = threading.Event(), threading.Event()
    def parked(*args):
        entered.set()
        release.wait()
    owner._handle_one = parked
    owner._start_notification_worker(1, 0, 0, 0, 0, 0)
    assert entered.wait(2)
    try:
        with pytest.raises(TimeoutError) as original:
            owner.retire_native(time.monotonic())
        assert len(owner._workers) == 1
    finally:
        release.set()
        with pytest.raises(TimeoutError) as repeated:
            owner.retire_native(time.monotonic() + 2)
        assert repeated.value is original.value
        assert not owner._workers


def test_handler_fault_identity_survives_retirement(owner):
    primary = KeyboardInterrupt("owned worker fault")
    def fail(*args):
        raise primary
    owner._handle_one = fail
    owner._start_notification_worker(1, 0, 0, 0, 0, 0)
    with pytest.raises(KeyboardInterrupt) as caught:
        owner.retire_native(time.monotonic() + 2)
    assert caught.value is primary and not owner._workers


def test_close_effect_then_error_is_not_clean(owner, monkeypatch):
    original, primary = os.close, OSError("owned close fault")
    def close(fd):
        original(fd)
        if fd == owner._fd:
            raise primary
    patch_module_attribute(monkeypatch, scope, "os", "close", close)
    with pytest.raises(OSError) as caught:
        owner.retire_native(time.monotonic() + 1)
    assert caught.value is primary and not owner._owns_fd


def test_start_failure_releases_slot_and_remains_uncertified(owner, monkeypatch):
    original, primary = threading.Thread, RuntimeError("owned start fault")
    def make(*args, **kwargs):
        worker = original(*args, **kwargs)
        def fail():
            raise primary
        worker.start = fail
        return worker
    patch_module_attribute(monkeypatch, scope, "threading", "Thread", make)
    with pytest.raises(RuntimeError) as caught:
        owner._start_notification_worker(1, 0, 0, 0, 0, 0)
    assert caught.value is primary and owner._closed.is_set()
    assert not owner._notif_deadlines
    permits = [owner._inflight.acquire(blocking=False) for _ in range(scope._MAX_INFLIGHT)]
    assert all(permits)
    for _ in permits:
        owner._inflight.release()
    with pytest.raises(RuntimeError) as caught:
        owner.retire_native(time.monotonic() + 1)
    assert caught.value is primary
