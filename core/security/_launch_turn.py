"""Bounded waiting for the process-wide launch lock.

Sandboxed launches run side by side. The lock is held only while one is
admitted or completed. Two things still have to run alone, with no launch
live: registering a key or config that running children do not exclude, and a
journal route with a selected original store. This module decides only how
long anyone waits. It grants nothing, and giving up changes no custody state,
because nothing was launched or registered.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import math
import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

#: How often a waiter looks at its stop request, its limit and the live launches.
_POLL_S = 0.05
#: Longest wait when the caller sets no limit.
_LIMIT_S = 3600.0
#: Longest wait for a process that is meant to stay up. Long enough for one
#: that is just stopping; waiting for one that is not would never help.
_LONG_RUNNING_GRACE_S = 5.0


@dataclass(frozen=True)
class _Policy:
    limit_s: float | None = None
    cancelled: Callable[[], bool] | None = None
    long_running: str | None = None


_POLICY: ContextVar[_Policy] = ContextVar("sandbox_launch_turn_policy", default=_Policy())
#: Clear while a new key is read or written after a launch: the proxy may then
#: start no parser worker. Only the custody of that key clears it and sets it.
PARSER_STARTS_ALLOWED = threading.Event()
PARSER_STARTS_ALLOWED.set()
#: One token for each thread that waits to run alone. A set, so that taking a
#: token back is safe wherever an interrupt arrived.
_ALONE_WAITING: set[object] = set()


@contextmanager
def launch_turn_policy(*, limit_s: float | None = None,
                       cancelled: Callable[[], bool] | None = None,
                       long_running: str | None = None) -> Iterator[None]:
    """Set how launches made in this block, by this thread, wait.

    *limit_s* bounds the wait, not the command. *cancelled* is asked while
    waiting and again just before the command starts. *long_running* names a
    process that stays up; work that must run alone refuses instead of waiting
    for it.
    """
    if limit_s is not None and not (math.isfinite(limit_s) and limit_s >= 0):
        raise ValueError("launch wait limit must be finite and not negative")
    token = _POLICY.set(_Policy(limit_s, cancelled, long_running))
    try:
        yield
    finally:
        _POLICY.reset(token)


def long_running_name() -> str | None:
    return _POLICY.get().long_running


def require_not_cancelled() -> None:
    from core.sandbox.errors import SandboxLaunchCancelledError
    cancelled = _POLICY.get().cancelled
    if cancelled is not None and cancelled():
        raise SandboxLaunchCancelledError("sandboxed launch was cancelled before it started")


class _Wait:
    def __init__(self):
        self.started = time.monotonic()
        limit = _POLICY.get().limit_s
        self.limit = _LIMIT_S if limit is None else min(limit, _LIMIT_S)

    def check(self, reason, *, limit=math.inf):
        from core.sandbox.errors import SandboxBusyError
        require_not_cancelled()
        waited = time.monotonic() - self.started
        if waited >= min(self.limit, limit):
            raise SandboxBusyError(
                f"gave up after waiting {waited:.0f}s: {reason}",
                "Nothing was started. Try again when the other work in this "
                "RAPTOR process has ended.")

    def lock(self, lock):
        while not lock.acquire(timeout=_POLL_S):
            self.check("other protected work in this process has not finished")


@contextmanager
def launch_turn(lock) -> Iterator[None]:
    """Hold *lock* for a short step. Work waiting to run alone goes first.

    A thread that already holds the lock never waits.
    """
    if lock._is_owned():
        with lock:
            yield
        return
    wait = _Wait()
    try:
        require_not_cancelled()
        wait.lock(lock)
        while _ALONE_WAITING:
            lock.release()
            time.sleep(_POLL_S)
            wait.check("a new key or config is waiting for running launches to end")
            wait.lock(lock)
        require_not_cancelled()
        yield
    finally:
        # Also covers an interrupt before the lock was noticed, or right here.
        # Inline on purpose: a helper would add another point to interrupt.
        try:
            while lock._is_owned():
                lock.release()
        finally:
            while lock._is_owned():
                lock.release()


@contextmanager
def alone(lock, live) -> Iterator[None]:
    """Hold *lock* with no launch live, and keep new launches out meanwhile.

    *live* returns the live launch records. The caller must not hold the lock
    or have a launch of its own: it would wait for itself.
    """
    if lock._is_owned():
        raise RuntimeError("the launch lock is already held")
    wait = _Wait()
    token = object()
    try:
        require_not_cancelled()
        wait.lock(lock)
        _ALONE_WAITING.add(token)
        while running := tuple(live()):
            lock.release()
            time.sleep(_POLL_S)
            name = next((value.long_running for value in running if value.long_running), None)
            if name is None:
                wait.check("sandboxed launches in this process have not finished")
            else:
                wait.check(f"{name} is running in this process and stays up",
                           limit=_LONG_RUNNING_GRACE_S)
            wait.lock(lock)
        _ALONE_WAITING.discard(token)
        require_not_cancelled()
        yield
    finally:
        try:
            _ALONE_WAITING.discard(token)
            while lock._is_owned():
                lock.release()
        finally:
            _ALONE_WAITING.discard(token)
            while lock._is_owned():
                lock.release()


@contextmanager
def completion(lock, faults) -> Iterator[None]:
    """Hold *lock* to record a finished launch. This never gives up.

    An interrupt that arrives while waiting is added to *faults*, so that it
    is raised only after the bookkeeping.
    """
    nested = lock._is_owned()
    while True:
        try:
            if nested or not lock._is_owned():
                lock.acquire()
            break
        except BaseException as error:  # Kept for the caller to raise.
            faults.append(error)
    try:
        yield
    finally:
        lock.release()
