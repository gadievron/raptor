"""``_HELD`` registry thread discipline (``core.audit.run_lock``).

The registry is the self-held authority consulted on every re-entry;
its mutations (acquire-time append, release-time remove) and the
authority scan must happen under the module registry lock so a
threaded acquirer can never corrupt the state that prevents
self-refusal. Also pins the at-fork re-mint of that lock.
"""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from core.audit import run_lock
from core.audit.run_lock import acquire_run_lock, run_lock_path


def test_held_mutations_happen_under_the_registry_lock(
        tmp_path: Path, monkeypatch) -> None:
    events: list[str] = []

    class GuardedList(list):
        def append(self, item) -> None:  # noqa: ANN001 — list protocol
            assert run_lock._HELD_LOCK.locked(), \
                "_HELD.append outside _HELD_LOCK"
            events.append("append")
            super().append(item)

        def remove(self, item) -> None:  # noqa: ANN001 — list protocol
            assert run_lock._HELD_LOCK.locked(), \
                "_HELD.remove outside _HELD_LOCK"
            events.append("remove")
            super().remove(item)

    monkeypatch.setattr(run_lock, "_HELD", GuardedList())
    handle = acquire_run_lock(tmp_path, "run")
    try:
        assert handle.held
        assert events == ["append"]
        # The self-held authority scan answers while the registry is
        # consistent.
        assert run_lock._held_by_this_process(run_lock_path(tmp_path))
    finally:
        handle.release()
    assert events == ["append", "remove"]
    assert list(run_lock._HELD) == []


def test_concurrent_acquire_release_keeps_registry_consistent(
        tmp_path: Path, monkeypatch) -> None:
    """Threads interleaving acquire / self-held scan / re-entry /
    release must never corrupt the registry or mis-answer self-held.
    No timing or win-count assertions — only the invariant."""
    monkeypatch.setattr(run_lock, "_HELD", [])
    workers = 8
    rounds = 10
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=60)
            for round_no in range(rounds):
                # Fresh dir per round: a released lock leaves its own
                # live stamp behind, and re-acquiring over an alive
                # stamp refuses by design.
                run_dir = tmp_path / f"run-{index}-{round_no}"
                handle = acquire_run_lock(run_dir, "run")
                assert handle.held
                lock_path = run_lock_path(run_dir)
                assert run_lock._held_by_this_process(lock_path)
                # In-process re-entry is a registry-answered no-op.
                reentry = acquire_run_lock(run_dir, "run")
                assert not reentry.held
                handle.release()
                assert not run_lock._held_by_this_process(lock_path)
        except BaseException as exc:  # noqa: BLE001 — collected for assert
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,))
               for i in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not any(thread.is_alive() for thread in threads)
    assert errors == []
    assert run_lock._HELD == []


def test_fork_reset_remints_the_registry_lock() -> None:
    """The at-fork hook must replace a possibly-held inherited lock
    with a fresh unlocked one (a parent thread holding it does not
    exist in the child)."""
    if not hasattr(run_lock.os, "register_at_fork"):
        pytest.skip("no fork on this platform")
    old = run_lock._HELD_LOCK
    old.acquire()
    try:
        run_lock._reset_held_lock_after_fork()
        assert run_lock._HELD_LOCK is not old
        assert not run_lock._HELD_LOCK.locked()
    finally:
        old.release()
        run_lock._HELD_LOCK = old
