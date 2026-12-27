"""Waiting for the process-wide launch lock, with an end to the wait.

Sandboxed launches in one process take turns: the lock is held from admission
until the child and its bookkeeping are finished. This module decides only how
long a launch waits for its turn. It grants nothing, and giving up changes no
custody state, because nothing was launched.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import math
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

#: How often a waiting launch looks at its stop request and its limit.
_POLL_S = 0.1
#: Allowed on top of the running launch's own time limit, for its cleanup.
_CLEANUP_GRACE_S = 60.0
#: Longest wait behind one launch that has no time limit of its own.
_UNLIMITED_HOLDER_S = 3600.0
#: Longest wait behind a process that is meant to stay up. Long enough for one
#: that is just stopping; waiting for one that is not would never help.
_LONG_RUNNING_GRACE_S = 5.0
#: Longest wait overall, however many launches are ahead.
_TOTAL_S = 6 * 3600.0


@dataclass(frozen=True)
class _Policy:
    limit_s: float | None = None
    cancelled: Callable[[], bool] | None = None
    long_running: str | None = None


@dataclass(frozen=True, eq=False)
class _Holder:
    deadline: float | None
    long_running: str | None


_POLICY: ContextVar[_Policy] = ContextVar("sandbox_launch_turn_policy", default=_Policy())
_HOLDER: _Holder | None = None  # Written only by the thread holding the lock.


@contextmanager
def launch_turn_policy(*, limit_s: float | None = None,
                       cancelled: Callable[[], bool] | None = None,
                       long_running: str | None = None) -> Iterator[None]:
    """Set how launches made in this block, by this thread, wait their turn.

    *limit_s* bounds the wait, not the command. *cancelled* is asked while
    waiting and again just before the command starts. *long_running* names a
    process that stays up; other launches then refuse instead of waiting for it.
    """
    if limit_s is not None and not (math.isfinite(limit_s) and limit_s >= 0):
        raise ValueError("launch wait limit must be finite and not negative")
    token = _POLICY.set(_Policy(limit_s, cancelled, long_running))
    try:
        yield
    finally:
        _POLICY.reset(token)


def require_not_cancelled() -> None:
    from core.sandbox.errors import SandboxLaunchCancelledError
    cancelled = _POLICY.get().cancelled
    if cancelled is not None and cancelled():
        raise SandboxLaunchCancelledError("sandboxed launch was cancelled before it started")


def _acquire(lock) -> None:
    from core.sandbox.errors import SandboxBusyError
    policy = _POLICY.get()
    started = time.monotonic()
    seen, seen_at = None, started
    while True:
        require_not_cancelled()
        if lock.acquire(timeout=_POLL_S):
            require_not_cancelled()
            return
        now = time.monotonic()
        holder = _HOLDER
        if holder is not seen:
            seen, seen_at = holder, now
        if holder is not None and holder.long_running is not None:
            limit = seen_at + _LONG_RUNNING_GRACE_S
            reason = f"{holder.long_running} is running in this process and stays up"
        else:
            deadline = holder.deadline if holder is not None else None
            limit = seen_at + _UNLIMITED_HOLDER_S if deadline is None else deadline
            reason = "another sandboxed launch in this process has not finished"
        limit = min(limit, started + _TOTAL_S)
        if policy.limit_s is not None:
            limit = min(limit, started + policy.limit_s)
        if now >= limit:
            raise SandboxBusyError(
                f"sandboxed launch gave up after waiting {now - started:.0f}s: {reason}",
                "Launches in one RAPTOR process take turns. Nothing was started; "
                "try again when the other launch has ended.")


@contextmanager
def launch_turn(lock) -> Iterator[None]:
    """Hold *lock* for the block. Nested use by the holding thread never waits."""
    if lock._is_owned():
        with lock:
            yield
        return
    try:
        _acquire(lock)
        yield
    finally:
        # Also covers an interrupt between acquiring the lock and noticing it.
        if lock._is_owned():
            lock.release()


@contextmanager
def announced_holder(timeout) -> Iterator[None]:
    """Tell waiting launches how long the launch holding the lock may take."""
    global _HOLDER
    deadline = None
    if type(timeout) in (int, float) and math.isfinite(timeout):
        deadline = time.monotonic() + max(0.0, timeout) + _CLEANUP_GRACE_S
    previous, _HOLDER = _HOLDER, _Holder(deadline, _POLICY.get().long_running)
    try:
        yield
    finally:
        _HOLDER = previous
