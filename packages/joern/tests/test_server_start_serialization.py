"""JoernServer.start() is self-serializing.

Two threads passing the ``_proc is None`` guard together would both
spawn JVMs, and the second ``_proc`` assignment would orphan the first
JVM with no handle left to stop it. start() must admit exactly one
booter; late callers return via the guard. Hermetic: the boot body is
replaced by a stub that keeps the guard — no real JVM.
"""

from __future__ import annotations

import threading

from packages.joern.server import JoernServer


def test_concurrent_start_boots_exactly_once():
    srv = JoernServer()
    release = threading.Event()
    in_boot = threading.Event()
    boots: list[int] = []
    errors: list[BaseException] = []

    def fake_start_locked() -> None:
        # Mirrors the real body's idempotence guard.
        if srv._proc is not None:
            return
        assert not in_boot.is_set(), "two boots overlapped"
        in_boot.set()
        try:
            release.wait(10)
            boots.append(threading.get_ident())
            srv._proc = object()
        finally:
            in_boot.clear()

    srv._start_locked = fake_start_locked

    def call() -> None:
        try:
            srv.start()
        except BaseException as exc:  # noqa: BLE001 — surfaced below
            errors.append(exc)

    first = threading.Thread(target=call)
    first.start()
    assert in_boot.wait(5), "first start() never reached its boot body"
    # The serialization mechanism itself: the booting thread holds the
    # start lock for the entire boot, so a concurrent start() queues
    # here instead of double-booting.
    assert srv._start_lock.locked()

    second = threading.Thread(target=call)
    second.start()
    release.set()
    first.join(10)
    second.join(10)
    assert not first.is_alive() and not second.is_alive()

    assert errors == []
    assert len(boots) == 1, "concurrent start() double-booted"
    assert srv._proc is not None

    # A later sequential start() takes the guard, never a second boot.
    srv.start()
    assert len(boots) == 1


def test_start_lock_is_not_held_between_calls():
    # restart() and the relaunch path call start() while holding their
    # own locks; start() must release its lock on every exit so those
    # callers never deadlock on a stale hold.
    srv = JoernServer()
    srv._start_locked = lambda: None
    srv.start()
    assert not srv._start_lock.locked()
    srv._proc = object()
    srv.start()
    assert not srv._start_lock.locked()
