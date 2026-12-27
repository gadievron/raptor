"""Initial bootstrap association inside one original CLI invocation.

This records only already-selected configuration origin after ALL bootstrap
retirement. No FD, config bytes, key, freshness receipt or issuer attestation
is retained. Python module privacy assumes the trusted interpreter; hostile
same-UID/in-process mutation and copied secret memory are not excluded.
"""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass
import os
import threading

from core.llm.budget_errors import LLMBudgetExceededError
from core.security._journal_refusal import JournalProtectionRefused, loaded_original_module
from core.security._retirement_exception import exception_state


class InitialJournalOriginRefused(JournalProtectionRefused):
    """The original invocation has no matching initial bootstrap snapshot."""


def _task():
    module = loaded_original_module("asyncio")
    if module is None:
        return None
    try:
        return module.current_task()
    except RuntimeError:
        return None


@dataclass(frozen=True, repr=False)
class _InvocationOwner:
    uid: int
    euid: int
    gid: int
    egid: int
    pid: int
    thread: int
    task: object
    environment: tuple

    def __repr__(self):
        return "<original journal invocation owner>"


def _capture_invocation_owner():
    return _InvocationOwner(
        os.getuid(), os.geteuid(), os.getgid(), os.getegid(), os.getpid(),
        threading.get_ident(), _task(),
        (os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME")),
    )


def _require_invocation_owner(invocation):
    entry = invocation._entry
    if (type(entry) is not _InvocationOwner
            or entry.uid != entry.euid or entry.gid != entry.egid
            or entry.uid != os.getuid() or entry.euid != os.geteuid()
            or entry.gid != os.getgid() or entry.egid != os.getegid()
            or entry.pid != os.getpid() or entry.thread != threading.get_ident()
            or entry.task is not _task()
            or entry.environment != (os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME"))):
        raise InitialJournalOriginRefused("original invocation entry owner changed")
    return entry


@dataclass(frozen=True, repr=False)
class _InitialOrigin:
    data_home: str
    registration: str
    uid: int
    gid: int
    pid: int
    thread: int
    task: object
    environment: tuple

    def __repr__(self):
        return "<initial original journal configuration association>"


_CURRENT = ContextVar("original_initial_journal_invocation", default=None)


class original_journal_invocation:
    """Lexical original-main lifetime, with no OS resource acquisition.

    Entry captures kernel identity, task and HOME/XDG spellings without
    selecting configuration. Same-owner copy_context is NOT distinguishable;
    copied tasks/threads/PIDs and observed environment drift refuse before
    original account/config lookup. No atomic snapshot claim is made.

    This is not a public permission/receipt constructor. Entering an empty
    invocation does not install configuration origin. Only the original
    selector publishes after successful validation AND retirement.
    """
    def __init__(self):
        self._closed = False
        self._token = None
        self._origin = None
        self._selection_started = False
        self._entry = None

    def __enter__(self):
        if self._closed or self._token is not None or _CURRENT.get() is not None:
            raise InitialJournalOriginRefused("single original journal invocation required")
        self._entry = _capture_invocation_owner()
        self._token = _CURRENT.set(self)
        return self

    def __exit__(self, kind, value, traceback):
        # Invalidate first; reset is attempted ONCE, never retried. A copied
        # or lingering ContextVar still refers to a closed, empty object.
        self._closed = True
        self._origin = None
        self._entry = None
        token, self._token = self._token, None
        reset_fault = None
        if token is not None:
            try:
                _CURRENT.reset(token)
            except BaseException as error:
                reset_fault = error
        if reset_fault is None:
            return False

        # Capture no exception attribute/property before the reset attempt.
        # Existing retained C metadata access bypasses subclass hooks. The
        # real budget type was imported before entering the body, not lazily
        # discovered while cleanup is already failing.
        primary = exception_state(value) if value is not None else None
        fault = exception_state(reset_fault)
        primary_protected = primary is not None and (
            not isinstance(primary[0], Exception)
            or isinstance(primary[0], LLMBudgetExceededError)
        )
        fault_protected = (not isinstance(fault[0], Exception)
                           or isinstance(fault[0], LLMBudgetExceededError))
        if primary is not None and (primary_protected or not fault_protected):
            # Original protected terminal wins; ordinary first body error
            # also wins an ordinary reset error. Returning False leaves the
            # original with machinery to propagate the same body exception.
            return False
        raise BaseException.with_traceback(fault[0], fault[1]) from (
            primary[0] if primary is not None else None
        )


def _begin_original_selection():
    """Reserve one selector call when original main supplied a lifetime."""
    invocation = _CURRENT.get()
    if invocation is None:
        return None  # Public programmatic Path-only compatibility, no origin.
    if (type(invocation) is not original_journal_invocation
            or invocation._closed or invocation._token is None
            or invocation._selection_started):
        raise InitialJournalOriginRefused("one original selection per invocation required")
    _require_invocation_owner(invocation)
    invocation._selection_started = True
    return invocation


def _publish_original_selection(invocation, fields):
    """Called by original selector only, after all bootstrap close attempts.

    `fields` came from the active original store, never Namespace/environment
    root selection. The private Python call is not a hostile-code boundary.
    """
    if invocation is None:
        return
    if (_CURRENT.get() is not invocation or invocation._closed
            or invocation._token is None or invocation._origin is not None
            or not invocation._selection_started):
        raise InitialJournalOriginRefused("original selection lifetime changed")
    entry = _require_invocation_owner(invocation)
    origin = _InitialOrigin(*fields)
    if (origin.uid != entry.uid or origin.gid != entry.gid
            or origin.pid != entry.pid or origin.thread != entry.thread
            or origin.task is not entry.task or origin.environment != entry.environment):
        raise InitialJournalOriginRefused("bootstrap and invocation entry association changed")
    _require_owner(origin)
    invocation._origin = origin


def _require_owner(origin):
    if (origin.pid != os.getpid() or origin.thread != threading.get_ident()
            or origin.task is not _task()
            or origin.uid != os.getuid() or origin.uid != os.geteuid()
            or origin.gid != os.getgid() or origin.gid != os.getegid()
            or origin.environment != (os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME"))):
        raise InitialJournalOriginRefused("initial original configuration owner changed")


def _initial_journal_origin_if_present():
    """Return only a validated original published initial association.

    An unselected current invocation supplies no protection authority. A
    failed selection, retired/copied owner, or identity drift instead refuses;
    it must not silently become unowned execution. This is calling-context
    state, not a process-wide inventory or issuer/alias/freshness proof.
    """
    invocation = _CURRENT.get()
    if invocation is None:
        return None
    if type(invocation) is not original_journal_invocation:
        raise InitialJournalOriginRefused("original initial invocation changed")
    origin = invocation._origin
    if origin is None and not invocation._selection_started:
        # No selection was attempted: this invocation installed no owning
        # policy, so ordinary unrelated execution keeps its prior behavior.
        # The selector itself still checks entry identity before any lookup.
        return None
    if invocation._closed or invocation._token is None:
        raise InitialJournalOriginRefused("original initial invocation retired")
    _require_invocation_owner(invocation)
    if origin is None:
        raise InitialJournalOriginRefused("original initial selection did not publish")
    if type(origin) is not _InitialOrigin:
        raise InitialJournalOriginRefused("original initial association changed")
    _require_owner(origin)
    return origin


def require_initial_journal_origin(data_home):
    """Return the initial fixed registration spelling to original policy.

    Root equality is an association check, NOT root/issuer authority or a
    fresh alias/config-integrity check. Backend admission still must enforce
    actual final grants/FD/metadata policy; this API cannot authorize launch.
    """
    origin = _initial_journal_origin_if_present()
    if origin is None:
        raise InitialJournalOriginRefused("original initial configuration association required")
    if os.fspath(data_home) != origin.data_home:
        raise InitialJournalOriginRefused("initial original data-root association changed")
    return origin.registration
