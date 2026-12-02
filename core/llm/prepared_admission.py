"""Owned admission of one prepared SDK request before transport dispatch.

The token travels with an SDK request so synchronous helper threads retain
the same admission owner. It is removed before the request reaches transport.
Callback commitment is distinct from evidence that any bytes were sent.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event, Lock, RLock
from typing import Any
from uuid import uuid4

from .budget_errors import LLMCallAdmissionRefused


WIRE_HEADER = "X-Raptor-Attempt-Admission"

_registry_lock = Lock()
_registry: dict[str, _PreparedAttempt] = {}


# Per execution context only; never enumerate process-wide attempts. Maintenance
# belongs at normal unit/post-return boundaries, outside any SDK dispatch.
_checkpoint_dispatch_depth: ContextVar[int] = ContextVar("checkpoint_dispatch_depth", default=0)
_original_callback_active: ContextVar[bool] = ContextVar("original_prepared_callback_active", default=False)


@contextmanager
def _original_callback_boundary():
    token=_original_callback_active.set(True)
    try:yield
    finally:_original_callback_active.reset(token)


def _original_admission_callback_active_here() -> bool:
    return _original_callback_active.get()


@contextmanager
def _checkpoint_dispatch_boundary():
    token = _checkpoint_dispatch_depth.set(_checkpoint_dispatch_depth.get() + 1)
    try:
        yield
    finally:
        _checkpoint_dispatch_depth.reset(token)


def _checkpoint_maintenance_blocked_here() -> bool:
    return _checkpoint_dispatch_depth.get() != 0


class _PreparedAttempt:
    def __init__(self, callback: Callable[[Any], None], after_admit: Callable[[Any], None] | None = None,
                 before_admit: Callable[[Any], None] | None = None):
        self._token = uuid4().hex
        self._callback = callback
        self._after_admit_callback = after_admit
        self._before_admit_callback = before_admit
        self._pre_issued = False
        self._pre_ready = False
        self._pre_request = None
        self._post_issued = False
        self._lock = RLock()
        self._closed = Event()
        self._issued = False
        self._admitted = False
        self._failure: BaseException | None = None

    @property
    def token(self) -> str:
        return self._token

    @property
    def admitted(self) -> bool:
        """Whether the callback committed admission, not whether wire ran."""
        with self._lock:
            return self._admitted

    def _admit(self, request: Any) -> None:
        with self._lock:
            if self._closed.is_set():
                raise LLMCallAdmissionRefused("owned model attempt is closed")
            if self._failure is not None:
                raise self._failure
            if self._issued:
                raise LLMCallAdmissionRefused(
                    "another generation requires a new admitted model attempt")
            self._issued = True
            try:
                with _original_callback_boundary():
                    self._callback(request)
            except BaseException as error:
                self._failure = error
                raise
            self._admitted = True
            if self._closed.is_set():
                raise LLMCallAdmissionRefused("owned model attempt closed during admission")

    def _prepare_admission(self, request: Any) -> None:
        """Claim once, reserve outside owner/registry locks, never refund."""
        with _registry_lock:
            registered = _registry.get(self._token) is self
        with self._lock:
            if (not registered or self._closed.is_set() or self._failure is not None
                    or self._issued or self._admitted or self._pre_issued):
                raise LLMCallAdmissionRefused("owned pre-admission reservation unavailable")
            self._pre_issued = True
            self._pre_request = request
        try:
            callback = self._before_admit_callback
            if callback is None:
                raise TypeError("'NoneType' object is not callable")
            callback(request)
        except BaseException as error:
            with self._lock:
                self._failure = error
            raise
        with _registry_lock:
            registered = _registry.get(self._token) is self
        with self._lock:
            if (not registered or self._closed.is_set() or self._failure is not None
                    or self._issued or self._admitted or not self._pre_issued
                    or self._pre_request is not request):
                raise LLMCallAdmissionRefused("owned pre-admission reservation retired")
            self._pre_ready = True

    def _admit_reserved(self, request: Any) -> None:
        # New optional path only. The original _admit body stays exact, and
        # its native commit cannot race a second prephase/admission claim.
        with self._lock:
            if (not self._pre_ready or self._pre_request is not request
                    or self._closed.is_set() or self._failure is not None):
                raise LLMCallAdmissionRefused("owned reserved admission is unavailable")
            self._admit(request)

    def _after_admit(self, request: Any) -> None:
        """Optional private phase; no owner/registry lock spans its callback.

        Original admission remains consumed if this phase refuses or is
        cancelled. Nothing refunds money, resets issued/admitted, or retries.
        """
        with self._lock:
            if (self._closed.is_set() or self._failure is not None
                    or not self._issued or not self._admitted or self._post_issued):
                raise LLMCallAdmissionRefused("owned post-admission observation unavailable")
            self._post_issued = True
        try:
            callback = self._after_admit_callback
            if callback is None:
                raise TypeError("'NoneType' object is not callable")
            callback(request)
        except BaseException as error:
            with self._lock:
                self._failure = error
            raise
        with self._lock:
            if (self._closed.is_set() or self._failure is not None
                    or not self._issued or not self._admitted or not self._post_issued):
                raise LLMCallAdmissionRefused("owned model attempt closed during observation")

    def _close(self) -> None:
        # Closing must not wait behind callback IO. A callback already in
        # progress records its commitment but checks closure before dispatch.
        self._closed.set()
        self._pre_request = None  # Release native request reference after retirement.


@contextmanager
def prepared_attempt(callback: Callable[[Any], None], *,
                     after_admit: Callable[[Any], None] | None = None,
                     before_admit: Callable[[Any], None] | None = None) -> Iterator[_PreparedAttempt]:
    """Own a callback for one prepared generation and retire it on exit."""
    if not callable(callback):
        raise TypeError("prepared attempt admission must be callable")
    if after_admit is not None and not callable(after_admit):
        raise TypeError("post-admission observation must be callable")
    if before_admit is not None and not callable(before_admit):
        raise TypeError("pre-admission reservation must be callable")
    state = _PreparedAttempt(callback, after_admit, before_admit)
    with _registry_lock:
        while state.token in _registry:
            state._token = uuid4().hex
        _registry[state.token] = state
    try:
        with _checkpoint_dispatch_boundary():
            yield state
    finally:
        try:
            state._close()
        finally:
            with _registry_lock:
                _registry.pop(state.token, None)


def admit_prepared_request(request: Any) -> None:
    """HTTPX hook: consume an owned token and admit before transport runs."""
    token = request.headers.pop(WIRE_HEADER, None)
    if token is None:
        return
    with _registry_lock:
        state = _registry.get(token)
    if state is None:
        raise LLMCallAdmissionRefused("prepared model attempt is unavailable or closed")
    with _checkpoint_dispatch_boundary():
        if state._before_admit_callback is not None:
            state._prepare_admission(request)
        if state._before_admit_callback is not None:
            state._admit_reserved(request)
        else:
            state._admit(request)
        if state._after_admit_callback is not None:
            state._after_admit(request)
