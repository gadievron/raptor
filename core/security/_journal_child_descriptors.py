"""Staged descriptor transactions for owning journal material scopes.

Python fork preparation holds the original ledger lock through fork; the child
never acquires or releases that copied lock. Reentrant/in-flight state refuses
child continuation. Only admitted Python callback routes are coordinated;
native fork, exec isolation and explicit FD forwarding need separate checks.
Scope bookkeeping never authenticates an issuer or proves complete confinement.
"""
from __future__ import annotations

import sys
from core.security import mac_key as _mac_key

# Publish the original association before slow task imports. No descriptor
# scope or allocation exists yet, and no caller acquires permission here.
if (_mac_key._ORIGINAL_DESCRIPTOR_MODULE is not None
        or _mac_key._ORIGINAL_DESCRIPTOR_GETTER is not None):
    raise _mac_key.ExistingKeyRefused("original descriptor registry is already published")
_CURRENT = _mac_key._ORIGINAL_DESCRIPTOR_CURRENT
_mac_key._ORIGINAL_DESCRIPTOR_MODULE = sys.modules[__name__]

import asyncio as _asyncio
import os
import threading
from core.security._journal_refusal import JournalProtectionRefused

_MAX_ACTIVE = 32
_MAX_INVALIDATORS = 4
# Maximum one metadata snapshot: two depth-64 material/key chains, one
# checklist read-lock, one index, one existing frame-verification key,
# at most1024 shards, one context-map. Other intake/hash/target-guess reads
# have separate scopes and smaller bounds. This bounded source profile is
# not runtime/resource qualification.
_MAX_RECORDS = 2 * (64 + 3) + 1 + 1 + 1 + 1024 + 1
_ACTIVE: set[DescriptorScope] = set()
_UNCERTAIN = False
_HOOK_READY = False
_HOOK_ATTEMPTED = False
_FORK_CHILD = False
_CHILD_RETIRE_COMPLETE = False
_CHILD_FORK_ARMED = False
_CHILD_OWNER_THREAD = None
_INSTALL_LOCK = threading.RLock()
_MUTATION_DEPTH = 0
_FORK_DEPTH = 0
_FORK_LOCKED = False
_FORK_UNSAFE = False
_FORK_THREAD = None


class _ForkTurn(threading.local):
    """Per thread: how many of its current forks hold the launch lock."""
    depth = 0


_FORK_TURN = _ForkTurn()
# A fork that cannot get that lock in time goes ahead, but its child stops.
_FORK_TURN_LIMIT_S = 30.0
# Complete/capture the stdlib task dependency BEFORE any descriptor opens.
# Its source/import/platform profile still needs qualification; unavailable
# capability is an import failure, never invented proof that no task exists.
_CURRENT_TASK = _asyncio.current_task


class DescriptorCustodyRefused(JournalProtectionRefused):
    """Original descriptor transaction cannot be established or retired."""


class _Descriptor:
    def __init__(self, scope):
        self.scope = scope
        self.fd = None
        self.state = "opening"
        self.close_attempted = False
        self.adopted = False
        self.owner = (threading.get_ident(), _task())


class _MutationLock:
    """Keep the original ledger stable between Python fork callbacks.

    This is not a native-fork interceptor. A child refuses before touching
    the copied parent RLock, even when called outside DescriptorScope.
    """
    def __enter__(self):
        global _MUTATION_DEPTH, _UNCERTAIN
        if _FORK_CHILD:
            raise DescriptorCustodyRefused("fork child cannot acquire parent transaction lock")
        held = _INSTALL_LOCK._recursion_count()
        try:
            _INSTALL_LOCK.acquire()
            if _FORK_DEPTH:
                _UNCERTAIN = True
                raise DescriptorCustodyRefused("descriptor mutation during fork preparation")
            _MUTATION_DEPTH += 1
        except BaseException:
            # Also after an interrupt that arrived just after the lock was taken.
            while _INSTALL_LOCK._recursion_count() > held:
                _INSTALL_LOCK.release()
            raise
        return self

    def __exit__(self, kind, value, traceback):
        global _MUTATION_DEPTH
        _MUTATION_DEPTH -= 1
        _INSTALL_LOCK.release()


_MUTATION_LOCK = _MutationLock()


def _retired_child_registry():
    """Only the original, quiescent child can continue trusted setup forks.

    This is no new descriptor owner or permission to launch. Original key
    allocation remains forbidden by _FORK_CHILD; native transient descriptors
    still require their own original close/sweep protocol before exec.
    """
    return (_FORK_CHILD and _CHILD_RETIRE_COMPLETE and _HOOK_READY
            and not _UNCERTAIN and not _ACTIVE and _CURRENT.get() is None
            and not _MUTATION_DEPTH
            and threading.get_ident() == _CHILD_OWNER_THREAD)


def _before_fork():
    """Serialize published ledger mutations with the admitted Python fork.

    Other threads finish their allocation transactions before this lock is
    acquired. Reentrant fork from inside an opener cannot wait for itself:
    mark the copied snapshot unsafe, so the child exits without guess-close.
    Callback failures cannot veto fork; the child independently checks state.
    """
    global _FORK_DEPTH, _FORK_LOCKED, _FORK_UNSAFE, _FORK_THREAD, _UNCERTAIN
    global _CHILD_FORK_ARMED
    if _FORK_CHILD:
        # Never acquire the copied parent's lock. At this point every original
        # token must already be retired; reentrant/foreign state quarantines
        # continuation instead of recreating parent descriptor ownership.
        try:
            ready = not _CHILD_FORK_ARMED and _retired_child_registry()
        except BaseException:
            ready = False
        _CHILD_FORK_ARMED = ready
        if not ready:
            _UNCERTAIN = True
        return
    # Launches overlap, so another thread may be reading a key right now under
    # the launch lock. Its descriptors and bytes must not be copied here. The
    # lock order is always launch lock first, then this ledger's lock.
    lock, depth, thread = _mac_key._NORMAL_DENIAL_LOCK, _FORK_TURN.depth, threading.get_ident()
    held, installed = lock._recursion_count(), _INSTALL_LOCK._recursion_count()
    try:
        turn = lock.acquire(timeout=_FORK_TURN_LIMIT_S)
        _INSTALL_LOCK.acquire()
        if turn:
            _FORK_TURN.depth = depth + 1
    except BaseException:
        # An interrupt may arrive after a lock was taken and before that was noted.
        _FORK_TURN.depth = depth
        while _INSTALL_LOCK._recursion_count() > installed:
            _INSTALL_LOCK.release()
        while lock._recursion_count() > held:
            lock.release()
        _UNCERTAIN = True
        return
    _FORK_UNSAFE = True
    # Concurrent fork callers serialize here. Only the same thread can
    # reenter the RLock while an earlier fork callback is still armed.
    _FORK_DEPTH += 1
    _FORK_LOCKED = True
    if _FORK_DEPTH != 1:
        _UNCERTAIN = True
        _FORK_UNSAFE = True
        return
    _FORK_THREAD = thread  # No call from here on: an interrupt could stop at one.
    _FORK_UNSAFE = bool(not turn or _MUTATION_DEPTH or not _HOOK_READY or _UNCERTAIN)


def _after_parent():
    global _FORK_DEPTH, _FORK_LOCKED, _FORK_UNSAFE, _FORK_THREAD, _UNCERTAIN
    global _CHILD_FORK_ARMED
    if _FORK_CHILD:
        try:
            ready = _CHILD_FORK_ARMED and _retired_child_registry()
        except BaseException:
            ready = False
        _CHILD_FORK_ARMED = False
        if not ready:
            _UNCERTAIN = True
        return
    try:
        _finish_parent_fork()
    finally:
        if _FORK_TURN.depth:
            _FORK_TURN.depth -= 1
            _mac_key._NORMAL_DENIAL_LOCK.release()


def _after_parent_again():
    """Finish a fork whose _after_parent was interrupted at its first steps.

    Python only reports such an interrupt; both locks would stay held.
    """
    if not _FORK_CHILD and not _UNCERTAIN and _FORK_THREAD == threading.get_ident():
        _after_parent()


def _finish_parent_fork():
    global _FORK_DEPTH, _FORK_LOCKED, _FORK_UNSAFE, _FORK_THREAD, _UNCERTAIN
    if (_FORK_DEPTH < 1 or not _FORK_LOCKED
            or _FORK_THREAD != threading.get_ident()):
        _UNCERTAIN = True
        return
    # Publish parent disarm while still holding the lock. A waiting fork
    # thread must not observe the previous thread's armed depth after release.
    _FORK_DEPTH -= 1
    if not _FORK_DEPTH:
        _FORK_LOCKED = False
        _FORK_UNSAFE = False
        _FORK_THREAD = None
    try:
        _INSTALL_LOCK.release()
    except BaseException:
        _UNCERTAIN = True


def _after_child(_close=os.close, _exit=os._exit):
    """No LOCK_UN/import/logging/parent-lock acquisition in a child.

    Python ignores callback exceptions; every uncertainty therefore stops
    child continuation. Closing a copied flock FD does not explicitly unlock
    the parent's shared open-file description. No memory zeroization claim.
    """
    global _UNCERTAIN, _FORK_CHILD
    global _CHILD_RETIRE_COMPLETE, _CHILD_FORK_ARMED, _CHILD_OWNER_THREAD
    if _FORK_CHILD:
        try:
            ready = _CHILD_FORK_ARMED and _retired_child_registry()
        except BaseException:
            ready = False
        _CHILD_FORK_ARMED = False
        if not ready:
            _UNCERTAIN = True
            _exit(126)
            raise DescriptorCustodyRefused("fork child exit did not terminate")
        return
    _FORK_CHILD = True
    _CHILD_RETIRE_COMPLETE = False
    _CHILD_FORK_ARMED = False
    failed = bool(_UNCERTAIN or not _HOOK_READY or _FORK_DEPTH != 1
                  or not _FORK_LOCKED or _FORK_UNSAFE)
    try:
        for scope in tuple(_ACTIVE):
            for record in scope.records:
                if record.state == "open":
                    record.state = "closing"
                    try:
                        _close(record.fd)
                        record.state = "closed"
                    except BaseException:
                        record.state = "uncertain"
                        failed = True
                elif record.state != "closed":
                    # No guess-close or retry of opening/closing/unknown
                    # numbers: process exit closes its copied fd table.
                    failed = True
            for invalidate in scope.child_invalidators:
                try:
                    if invalidate() is not None:
                        failed = True
                except BaseException:
                    failed = True
            scope.child_invalidators.clear()
            scope.closed = True
        _CURRENT.set(None)
        _ACTIVE.clear()
        _CHILD_OWNER_THREAD = threading.get_ident()
    except BaseException:
        failed = True
    failed = bool(failed or _UNCERTAIN)
    _CHILD_RETIRE_COMPLETE = not failed
    if failed:
        _exit(126)
        # Captured os._exit does not return. Unit adapters that return must
        # not make the hook look like successful retirement.
        raise DescriptorCustodyRefused("fork child exit did not terminate")


def _ensure_hook():
    # Original enter holds _MUTATION_LOCK. A child never acquires that copied
    # lock: new scopes refuse at _FORK_CHILD before lock acquisition.
    global _HOOK_READY, _HOOK_ATTEMPTED
    if _HOOK_READY:
        return
    if _HOOK_ATTEMPTED:
        raise DescriptorCustodyRefused("fork hook installation effect uncertain")
    if sys.platform != "linux" or not hasattr(os, "register_at_fork") or not hasattr(os, "O_CLOEXEC"):
        raise DescriptorCustodyRefused("reviewed Python Linux fork backend required")
    _HOOK_ATTEMPTED = True
    if os.register_at_fork(before=_before_fork, after_in_parent=_after_parent,
                           after_in_child=_after_child) is not None:
        raise DescriptorCustodyRefused("original hook registration acknowledgement refused")
    os.register_at_fork(after_in_parent=_after_parent_again)
    _HOOK_READY = True


def ensure_fork_hook():
    """Install the fork hook before the first guarded launch is live.

    Installing it later could fall inside another thread's fork, whose child
    would then see half of the fork protocol and stop.
    """
    if not _HOOK_READY:
        with _MUTATION_LOCK:
            _ensure_hook()


def _task():
    try:
        return _CURRENT_TASK()
    except RuntimeError:
        return None


class DescriptorScope:
    """Mechanical original scope; never a supplied owner/grant receipt."""
    def __init__(self):
        self.pid = os.getpid()
        self.thread = threading.get_ident()
        self.task = _task()
        self.records = []
        self.closed = False
        self.token = None
        self._flush_faults = None
        self._flush_started = False
        self.child_invalidators = []
        self._allocation_partition = None

    def require_cleanup_owner(self):
        # Captured original resource ownership permits cleanup even when
        # allocation/current-role state failed. A wrong task must not consume
        # the original owner's close ledger or release its material lock.
        if (_FORK_CHILD or os.getpid() != self.pid
                or threading.get_ident() != self.thread or _task() is not self.task):
            raise DescriptorCustodyRefused("original descriptor cleanup owner unavailable")

    def _owner(self):
        self.require_cleanup_owner()
        if self.closed:
            raise DescriptorCustodyRefused("original descriptor scope unavailable")

    def _begin_allocation_partition(self):
        """Reserve cleanup only for subsequent allocations, not authority.

        The original outer scope stays active and owns its earlier tokens.
        A genuine material reader must independently establish its origin,
        root and lease before using this private bookkeeping partition.
        """
        self.require_active()
        with _MUTATION_LOCK:
            if self._allocation_partition is not None:
                raise DescriptorCustodyRefused("one original allocation partition required")
            partition = _AllocationPartition(self, tuple(self.records))
            self._allocation_partition = partition
        return partition

    def enter(self):
        self._owner()
        if _FORK_CHILD:
            raise DescriptorCustodyRefused("original parent descriptor owner required")
        with _MUTATION_LOCK:
            if _UNCERTAIN:
                raise DescriptorCustodyRefused("prior descriptor effect uncertain; fresh owner process required")
            if self in _ACTIVE or self.token is not None or _CURRENT.get() is not None:
                raise DescriptorCustodyRefused("one original descriptor scope required")
            if len(_ACTIVE) >= _MAX_ACTIVE:
                raise DescriptorCustodyRefused("descriptor scope resource bound exceeded")
            _ensure_hook()
            _ACTIVE.add(self)
            self.token = _CURRENT.set(self)
        return self

    def _association_is_current(self):
        return self in _ACTIVE and _CURRENT.get() is self

    def open(self, name, flags, mode=0o600, *, dir_fd=None, opener=None):
        global _UNCERTAIN
        self._owner()
        with _MUTATION_LOCK:
            if _UNCERTAIN:
                raise DescriptorCustodyRefused("prior descriptor effect uncertain")
            if self._flush_started:
                raise DescriptorCustodyRefused("descriptor allocation phase retired")
            if not self._association_is_current():
                raise DescriptorCustodyRefused("original active descriptor scope required")
            if len(self.records) >= _MAX_RECORDS:
                raise DescriptorCustodyRefused("descriptor ledger resource bound exceeded")
            record = _Descriptor(self)
            self.records.append(record)  # intent before actual open
            try:
                record.fd = (os.open if opener is None else opener)(
                    name, flags | os.O_CLOEXEC, mode, dir_fd=dir_fd)
                if type(record.fd) is not int or record.fd < 0:
                    record.fd = None
                    raise DescriptorCustodyRefused("positive original allocation required")
                record.state = "open"
                return record
            except BaseException:
                record.state = "uncertain"
                _UNCERTAIN = True
                raise

    def require_active(self):
        self._owner()
        if (_UNCERTAIN or self._flush_started
                or not self._association_is_current()):
            raise DescriptorCustodyRefused("original active descriptor association changed")

    def bind_child_invalidator(self, invalidate):
        """Capture actual original metadata cleanup, never a DATA receipt.

        The original source binds only known no-import/no-close/no-logging
        methods. Callback provenance is a source contract, not authentication
        of arbitrary Python or a promise to erase copied secret memory.
        """
        self._owner()
        with _MUTATION_LOCK:
            if self._flush_started or not self._association_is_current():
                raise DescriptorCustodyRefused("original active invalidation binding required")
            if not callable(invalidate) or len(self.child_invalidators) >= _MAX_INVALIDATORS:
                raise DescriptorCustodyRefused("bounded original invalidator required")
            self.child_invalidators.append(invalidate)

    def _record(self, record):
        if type(record) is not _Descriptor or record.scope is not self or record not in self.records:
            raise DescriptorCustodyRefused("original descriptor token required")

    def adopt(self, record):
        """Original consumer retained this token in its own close ledger.

        Mechanical FD transfer only, never a root/issuer/grant capability.
        The original consumer keeps its actual identity-validation policy.
        """
        self._owner()
        with _MUTATION_LOCK:
            self._record(record)
            if self._flush_started:
                raise DescriptorCustodyRefused("descriptor adoption phase retired")
            if record.state != "open" or record.adopted:
                raise DescriptorCustodyRefused("one original descriptor adoption required")
            record.adopted = True

    def begin_original_close(self, record):
        """Stage BEFORE original fstat/close validation, not after it.

        A child encountering this in-flight state exits; parent fallback
        must not override an original identity-unknown refusal or retry a
        possibly consumed descriptor number.
        """
        self.require_cleanup_owner()
        with _MUTATION_LOCK:
            self._record(record)
            if record.state != "open" or record.close_attempted:
                raise DescriptorCustodyRefused("one original retirement attempt required")
            record.adopted = True
            record.close_attempted = True
            record.state = "closing"

    def finish_original_close(self, record, *, error=None):
        global _UNCERTAIN
        self.require_cleanup_owner()
        with _MUTATION_LOCK:
            self._record(record)
            if record.state != "closing" or not record.close_attempted:
                raise DescriptorCustodyRefused("original retirement attempt unavailable")
            if error is not None:
                record.state = "uncertain"
                _UNCERTAIN = True
            else:
                record.state = "closed"

    def flush_unadopted(self):
        """Retire only still-allocator-owned positives BEFORE material unlock.

        Adopted records remain exclusively under their original consumer's
        validation/close authority. This sweep never repairs a refused close.
        Returned faults stay sticky; catching them cannot manufacture ACK.
        """
        global _UNCERTAIN
        self._owner()
        with _MUTATION_LOCK:
            if self._flush_started:
                if self._flush_faults is None:
                    raise DescriptorCustodyRefused("original allocator sweep in progress")
                return list(self._flush_faults)
            self._flush_started = True
            faults = []
            for record in reversed(self.records):
                if (record.fd is not None and not record.adopted
                        and not record.close_attempted):
                    faults.append(DescriptorCustodyRefused("unadopted original allocation remained live"))
                    try:
                        self._close_positive(record)
                    except BaseException as error:
                        faults.append(error)
                elif record.state not in {"open", "closed"}:
                    _UNCERTAIN = True
                    faults.append(DescriptorCustodyRefused("descriptor transaction effect uncertain"))
            self._flush_faults = tuple(faults)
            return list(faults)

    def _close_positive(self, record):
        global _UNCERTAIN
        # Original caller holds _INSTALL_LOCK; known acquisition is separate
        # from a previously attempted close with an unknown consumed effect.
        if record.adopted:
            raise DescriptorCustodyRefused("original consumer owns descriptor retirement")
        if record.fd is None or record.close_attempted:
            raise DescriptorCustodyRefused("single positive descriptor close required")
        record.close_attempted = True
        record.state = "closing"
        try:
            os.close(record.fd)
            record.state = "closed"
        except BaseException:
            record.state = "uncertain"
            _UNCERTAIN = True
            raise

    def close(self, record):
        self._owner()
        with _MUTATION_LOCK:
            self._record(record)
            if record.state != "open" or record.adopted:
                raise DescriptorCustodyRefused("original allocator-only descriptor close required")
            self._close_positive(record)

    def retire(self):
        """Report original cleanup faults without stealing its close authority."""
        global _UNCERTAIN
        self._owner()
        faults = self.flush_unadopted()
        with _MUTATION_LOCK:
            for record in self.records:
                if record.state != "closed":
                    _UNCERTAIN = True
                    faults.append(DescriptorCustodyRefused("original descriptor retirement incomplete"))
            try:
                if _CURRENT.get() is not self:
                    raise DescriptorCustodyRefused("original descriptor context changed")
                if self.token is None:
                    _CURRENT.set(None)
                    raise DescriptorCustodyRefused("descriptor context installation incomplete")
                _CURRENT.reset(self.token)
            except BaseException as error:
                faults.append(error)
            self.closed = True
            _ACTIVE.discard(self)
            self.child_invalidators.clear()
        return faults



class _ProcessMetadataScope(DescriptorScope):
    """Original process-lifetime denial bookkeeping, never key/root authority.

    This owner shares the original allocation tokens and atfork registry but
    does not install a lexical material association. Its consumer must still
    validate identity, adopt each token, and retire it through the original
    begin/finish protocol. A live scope grants no read, launch or enrollment
    permission. Original installation precedes lexical material use.

    Launches from any thread register metadata here, one at a time under the
    process-wide launch lock. Another thread may therefore use the scope only
    while it holds that lock, and never from an asyncio task. Each token still
    belongs to whoever opened it: nobody else can adopt or close it, lock or no
    lock. Retiring the scope itself stays with the thread that installed it, and
    refuses while someone else's token is not adopted yet.

    Limits:
    - An asyncio task other than the installer cannot use the scope. If it is
      the first to use a key, the process is still marked as failed.
    - After a launch, a key not used before loads only under the launch custody
      (``mac_key._original_normal_custody``), on the thread that launched last,
      and only if every earlier child is proven gone. Most key loaders do not
      take that custody, so they are refused on every thread. A refusal from
      ``_normal_register_consumed_key`` marks the process as failed.
    - Launches overlap, but each is admitted and completed under the lock, so
      their descriptors are opened and closed one launch at a time.
    """
    def require_cleanup_owner(self):
        if _FORK_CHILD or os.getpid() != self.pid:
            raise DescriptorCustodyRefused("original descriptor cleanup owner unavailable")
        if _task() is not None or not _mac_key._NORMAL_DENIAL_LOCK._is_owned():
            super().require_cleanup_owner()

    def _record(self, record):
        super()._record(record)
        if record.owner[0] != threading.get_ident() or record.owner[1] is not _task():
            raise DescriptorCustodyRefused("original descriptor token owner required")

    def flush_unadopted(self):
        DescriptorScope.require_cleanup_owner(self)
        with _MUTATION_LOCK:  # Reentrant: check and sweep are one step.
            if any(record.state != "closed" and not record.adopted
                   and (record.owner[0] != threading.get_ident()
                        or record.owner[1] is not _task())
                   for record in self.records):
                raise DescriptorCustodyRefused("original descriptor token owner required")
            return super().flush_unadopted()

    def enter(self):
        self._owner()
        with _MUTATION_LOCK:
            if _UNCERTAIN:
                raise DescriptorCustodyRefused("prior descriptor effect uncertain; fresh owner process required")
            if self in _ACTIVE or self.token is not None or _CURRENT.get() is not None:
                raise DescriptorCustodyRefused("original process metadata installation phase required")
            if len(_ACTIVE) >= _MAX_ACTIVE:
                raise DescriptorCustodyRefused("descriptor scope resource bound exceeded")
            _ensure_hook()
            _ACTIVE.add(self)
        return self

    def _begin_allocation_partition(self):
        raise DescriptorCustodyRefused("process metadata cannot borrow material cleanup")

    def _association_is_current(self):
        # Ownership is checked per token and by the launch lock. A
        # concurrently active lexical scope keeps its CURRENT association;
        # neither scope borrows, transfers or closes the other's tokens.
        return self in _ACTIVE

    def finish_original_close(self, record, *, error=None):
        # Reject foreign/fork owners before touching the parent mutation lock.
        self.require_cleanup_owner()
        with _MUTATION_LOCK:
            super().finish_original_close(record, error=error)
            if error is None and record.state == "closed":
                # Process metadata spans many completed operations. Keep its
                # bound on unretired records rather than closed history.
                # Old token references stay closed and fail membership checks.
                self.records.remove(record)

    def retire(self):
        """Retire registry membership only after original consumer cleanup.

        An incomplete/uncertain token remains a failure, never a guess-close
        or retry. This deliberately does not reset another scope's context.
        """
        global _UNCERTAIN
        self._owner()
        faults = self.flush_unadopted()  # Refuses every other thread first.
        with _MUTATION_LOCK:
            for record in self.records:
                if record.state != "closed":
                    _UNCERTAIN = True
                    faults.append(DescriptorCustodyRefused("original metadata retirement incomplete"))
            self.closed = True
            _ACTIVE.discard(self)
            self.child_invalidators.clear()
        return faults


def active_scope():
    """Mechanical current association, not original caller authentication."""
    return _CURRENT.get()


_mac_key._ORIGINAL_DESCRIPTOR_GETTER = active_scope


class _AllocationPartition:
    """Owned metadata for a lexical borrow of the original FD registry.

    This grants no root, key, read permission, lease or process authority.
    Only records appended after the captured prefix belong to this cleanup.
    No parent token is adopted, closed or otherwise transferred here.
    """
    def __init__(self, scope, prefix):
        self._scope = scope
        self._prefix = prefix
        self._flush_started = False
        self._flush_faults = None
        self._finish_started = False
        self._finish_faults = None

    def _records(self):
        self._scope._owner()
        records = self._scope.records
        if (len(records) < len(self._prefix)
                or any(records[i] is not record
                       for i, record in enumerate(self._prefix))):
            raise DescriptorCustodyRefused("original partition prefix changed")
        return records[len(self._prefix):]

    def flush_unadopted(self):
        """Attempt only new allocator-owned positives before material unlock.

        Original consumer-adopted tokens retain their exclusive close duty.
        Failed/uncertain closes are not retried. Raw errors are retained;
        no foreign exception metadata is inspected during retirement.
        """
        global _UNCERTAIN
        self._scope._owner()
        with _MUTATION_LOCK:
            if self._flush_started:
                if self._flush_faults is None:
                    raise DescriptorCustodyRefused("original partition cleanup incomplete")
                return list(self._flush_faults)
            if self._scope._allocation_partition is not self:
                raise DescriptorCustodyRefused("original allocation partition changed")
            records = self._records()
            faults = []
            self._flush_started = True
            for record in reversed(records):
                if (record.fd is not None and not record.adopted
                        and not record.close_attempted):
                    try:
                        self._scope._close_positive(record)
                    except BaseException as error:
                        faults.append(error)
                    faults.append(DescriptorCustodyRefused(
                        "unadopted original partition allocation remained live"))
                elif record.state not in {"open", "closed"}:
                    _UNCERTAIN = True
                    faults.append(DescriptorCustodyRefused(
                        "partition descriptor transaction effect uncertain"))
            self._flush_faults = tuple(faults)
            return list(faults)

    def finish(self):
        """Check new records AFTER original consumers and lease retire.

        The outer scope, context and its prior records stay active. This
        check never performs a consumer close or retries an attempted close.
        A remaining new record is failure, not a clean acknowledgement.
        """
        global _UNCERTAIN
        self._scope._owner()
        if self._finish_started:
            if self._finish_faults is None:
                raise DescriptorCustodyRefused("original partition finish incomplete")
            return list(self._finish_faults)
        faults = []
        self._finish_started = True
        # A caller that flushed before lease retirement already collected
        # those faults. Finish returns only new completion faults, so a
        # single close fault is not duplicated or reordered behind unlock.
        if not self._flush_started:
            try:
                faults.extend(self.flush_unadopted())
            except BaseException as error:
                faults.append(error)
        elif self._flush_faults is None:
            faults.append(DescriptorCustodyRefused("original partition cleanup incomplete"))
        with _MUTATION_LOCK:
            try:
                records = self._records()
                if self._scope._allocation_partition is not self:
                    raise DescriptorCustodyRefused("original allocation partition changed")
                for record in records:
                    if record.state != "closed":
                        _UNCERTAIN = True
                        faults.append(DescriptorCustodyRefused(
                            "original partition retirement incomplete"))
            except BaseException as error:
                _UNCERTAIN = True
                faults.append(error)
            if self._scope._allocation_partition is self:
                self._scope._allocation_partition = None
            self._finish_faults = tuple(faults)
        return list(faults)
