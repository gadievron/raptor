"""Original-dispatch native retirement and original publication bookkeeping.

Private source only: full source/kernel coupling requires separate admission
and qualification. No caller bool/name/status supplies a proof. Unknown history
never resets. This module is not a root, key, selected-origin or launch issuer.
Cooperative source ownership only, not hostile in-process authentication.
"""

import asyncio
from contextvars import ContextVar
import errno
import os
import select
import signal
import stat
import sys
import threading
import time

from core.security._retirement_exception import exception_state

_PID = os.getpid()
_CURRENT = ContextVar("original_native_retirement_dispatch", default=None)
_DISPATCHES: set["_Dispatch"] = set()
_NATIVES: set["_Native"] = set()
_GENERATION = 0
_UNKNOWN_HISTORY = False
_LAST_CLOSED_FACTS = None
_NATIVE_CAP = 64
_LATEST_RETIRED = None
_PROOFS: set["_RetiredProof"] = set()
_ENTRIES: set["_DispatchEntry"] = set()
_SEAL = object()
# The first tracked launch began before the process was sealed. Together with
# _UNKNOWN_HISTORY, which every uncovered or untracked launch sets for good,
# this says whether all launches so far, live ones included, are accounted for.
_HISTORY_ANCHORED = False


class NativeRetirementRefused(RuntimeError):
    pass


def _require(value, reason):
    if not value:
        raise NativeRetirementRefused(reason)


def _identity():
    # Refuse before touching an inherited mutex or ContextVar owner.
    _require(os.getpid() == _PID, "foreign retirement process")
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    credentials = (os.getuid(), os.geteuid(), os.getgid(), os.getegid())
    return (_PID, threading.get_ident(), task, credentials)


def _lock():
    """The launch lock. Call only after _identity() refused a fork child."""
    from core.security import mac_key
    return mac_key._NORMAL_DENIAL_LOCK


def _fd_identity(fd):
    info = os.fstat(fd)
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))


def _proc_fd_text(path, terminal_type):
    # Metadata only; a fixed, bounded procfs observation, never key contents.
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    primary = cleanup = None
    raw = None
    try:
        raw = os.read(fd, 4097)
        _require(len(raw) <= 4096, "pidfd metadata exceeded bound")
    except BaseException as error:
        primary = error
    # One attempted close; no retry even when the effect is unknown.
    try:
        os.close(fd)
    except BaseException as error:
        cleanup = error
    _finish(primary, [cleanup] if cleanup is not None else [], terminal_type)
    return raw.decode("ascii")


def _parent_pid(pid, terminal_type):
    # The name field may hold anything, so read behind its last bracket.
    return int(_proc_fd_text(f"/proc/{pid}/stat", terminal_type).rpartition(")")[2].split()[1])


def _pidfd_current(fd, identity, *, live_init=False, live_helper_of=None,
                   terminal=False, terminal_type=None):
    _require(type(fd) is int and fd >= 0, "actual pidfd required")
    _require(_fd_identity(fd) == identity, "pidfd identity changed")
    _require(os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[pidfd]",
             "kernel pidfd descriptor required")
    # The kernel independently validates the descriptor's pidfd operations.
    live = live_init or live_helper_of is not None

    def check_alive():
        try:
            signal.pidfd_send_signal(fd, 0, None, 0)
        except OSError as error:
            if error.errno != errno.ESRCH:
                raise
            _require(not live, "process already retired before attachment")

    check_alive()
    if live:
        fields = {}
        for line in _proc_fd_text(f"/proc/self/fdinfo/{fd}", terminal_type).splitlines():
            name, sep, value = line.partition(":")
            if sep and name in ("Pid", "NSpid"):
                _require(name not in fields, "duplicate pidfd metadata")
                fields[name] = tuple(int(part) for part in value.split())
        _require(len(fields.get("Pid", ())) == 1 and fields["Pid"][0] > 0,
                 "live pidfd target required")
        ns = fields.get("NSpid", ())
        if live_init:
            _require(len(ns) >= 2 and ns[-1] == 1,
                     "nested namespace init pidfd required")
        else:
            _require(ns == fields["Pid"], "helper outside the namespace required")
            _require(_parent_pid(ns[0], terminal_type) == live_helper_of,
                     "helper of this launch required")
            check_alive()  # So the number still named this very process.
    if terminal:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        events = poller.poll(0)
        _require(len(events) == 1 and events[0][0] == fd
                 and events[0][1] & select.POLLIN
                 and not events[0][1] & (select.POLLNVAL | select.POLLERR),
                 "process has no kernel terminal observation")
    _require(_fd_identity(fd) == identity, "pidfd changed during observation")


def _finish(primary, faults, terminal_type):
    def protected(error):
        return (not isinstance(error, Exception)
                or terminal_type is not None and isinstance(error, terminal_type))
    selected = primary
    for error in faults:
        if error is not None and (selected is None
                or protected(error) and not protected(selected)):
            selected = error
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)


class _Dispatch:
    def __init__(self, seal, epoch, credentials, generation, terminal_type, history_known):
        _require(seal is _SEAL, "original dispatch constructor required")
        self.identity = _identity()
        _require(self.identity[3] == credentials, "dispatch credentials differ")
        self.epoch = epoch
        self.environment = tuple(os.environ.get(name) for name in
                                 ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
        self.generation = generation
        self.terminal_type = terminal_type
        self.alive = True
        self.records = []
        self.original_native_entries = 0
        self.non_native_execution = False
        self.coverage = "UNKNOWN"
        self.history_known = history_known
        self.uncertain = not history_known
        self.overlapped = False  # Another launch was live at some point.
        self.proven_end = None  # The time-out whose native end was proven.

    def ended_as_proven(self, error):
        """Whether *error* is that very time-out, with every clean-up done.

        A clean-up that failed on the way out left a note on it.
        """
        return (error is not None and error is self.proven_end
                and not getattr(error, "__notes__", None))

    def require_cleanup_owner(self):
        current = _identity()
        _require(type(self) is _Dispatch and self in _DISPATCHES
                 and self.alive and _CURRENT.get() is self
                 and current[:2] == self.identity[:2]
                 and current[2] is self.identity[2],
                 "original live dispatch owner required")
        return current

    def require_current(self):
        current = self.require_cleanup_owner()
        _require(current[3] == self.identity[3], "dispatch credentials changed")
        _require(tuple(os.environ.get(name) for name in
                       ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == self.environment,
                 "dispatch purpose environment changed")
        from core.security import mac_key
        with _lock():  # Another launch's admission is never seen half done.
            _require(mac_key._own_normal_launch() is self.epoch,
                     "dispatch epoch changed")
            mac_key._normal_key_launch_exclusions(self.epoch)
            _require(not mac_key._NORMAL_DENIAL_PREPARING,
                     "dispatch metadata preparation is incomplete")

    def require_metadata_current(self):
        self.require_current()
        from core.security import mac_key
        from core.security._private_key_store import selected_store_launch_exclusions
        for record in mac_key._NORMAL_DENIAL_RECORDS.values():
            _require(type(record) is mac_key._NormalKeyDenialRecord,
                     "original normal denial record required")
            record.require_current()  # Original same-FD/root/name metadata only.
        _require(set(selected_store_launch_exclusions()).issubset(self.epoch.identities),
                 "selected store differs from original epoch")
        # Live retained material require_current rereads secret bytes; this
        # metadata-only leaf does not add that operation or assume its proof.
        if tuple(mac_key._RETAINED_KEYS):
            self.uncertain = True


class _Native:
    def __init__(self, seal, dispatch):
        _require(seal is _SEAL, "original native constructor required")
        self.dispatch = dispatch
        self.alive = True
        self.fd = None
        self.fd_identity = None
        # Processes of this launch outside the namespace, by role. A missing
        # or live one leaves the whole launch unproven.
        self.helpers = {}
        self.expected_helpers = set()
        self.close_attempted = False
        self.cleanup_complete = False
        self.subtree_terminal = False
        self.failure = None

    def require_current(self):
        _require(type(self) is _Native and self in _NATIVES and self.alive,
                 "original live native record required")
        self.dispatch.require_current()
        _require(any(item is self for item in self.dispatch.records),
                 "native record detached from dispatch")

    def attach_namespace_init_fd(self, fd):
        """Transfer this caller-owned FD ONLY after all validation succeeds."""
        self.require_current()
        _require(self.fd is None and not self.close_attempted
                 and not self.cleanup_complete and self.failure is None,
                 "native pidfd attachment is not fresh")
        with _lock():
            _require(not any(item.fd == fd for item in _NATIVES),
                     "pidfd already owned by another native record")
        identity = _fd_identity(fd)
        _pidfd_current(fd, identity, live_init=True,
                       terminal_type=self.dispatch.terminal_type)
        self.require_current()
        # No fallible operation follows transfer. Caller retains on any error.
        self.fd_identity = identity
        self.fd = fd

    def expect_helper(self, role):
        """Before the fork: this launch starts *role* outside its namespace."""
        self.require_current()
        _require(not self.close_attempted and role not in self.expected_helpers,
                 "helper announcement is not fresh")
        self.expected_helpers.add(role)

    def attach_helper_fd(self, role, fd, parent_pid):
        """Transfer the pidfd of a helper that can no longer create processes."""
        self.require_current()
        _require(role in self.expected_helpers and role not in self.helpers
                 and not self.close_attempted and not self.cleanup_complete
                 and self.failure is None, "helper pidfd attachment is not fresh")
        with _lock():
            _require(not any(item.fd == fd or fd in (held for held, _ in item.helpers.values())
                             for item in _NATIVES),
                     "pidfd already owned by another native record")
        identity = _fd_identity(fd)
        _pidfd_current(fd, identity, live_helper_of=parent_pid,
                       terminal_type=self.dispatch.terminal_type)
        self.require_current()
        # No fallible operation follows transfer. Caller retains on any error.
        self.helpers[role] = (fd, identity)

    def helpers_retired(self):
        """Whether every announced helper is proven gone, without consuming it.

        A helper that outlives its launch costs the proof, not the result.
        """
        self.require_current()
        if set(self.helpers) != self.expected_helpers:
            return False
        try:
            for fd, identity in self.helpers.values():
                _pidfd_current(fd, identity, terminal=True,
                               terminal_type=self.dispatch.terminal_type)
        except (NativeRetirementRefused, OSError):
            return False
        return True

    def end_and_wait(self, budget_s):
        """Kill what is left of this launch by its own handles; True once all is gone.

        For a time-out, after the ordinary teardown. A handle cannot name
        another process, and the kernel reports the namespace's first process
        as ended only when no other process is left in the namespace.
        """
        self.require_current()
        if self.fd is None or set(self.helpers) != self.expected_helpers:
            return False
        waiting = select.poll()
        left = set()
        for fd, identity in ((self.fd, self.fd_identity), *self.helpers.values()):
            _require(_fd_identity(fd) == identity, "pidfd identity changed")
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL, None, 0)
            except ProcessLookupError:
                pass
            waiting.register(fd, select.POLLIN)
            left.add(fd)
        deadline = time.monotonic() + budget_s
        while left:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            for fd, events in waiting.poll(remaining * 1000):
                if events & (select.POLLNVAL | select.POLLERR) or not events & select.POLLIN:
                    return False
                waiting.unregister(fd)
                left.discard(fd)
        return True

    def _close_once(self):
        """Close every pidfd of this launch, each attempted exactly once."""
        faults = []
        while self.helpers:
            _role, (fd, identity) = self.helpers.popitem()
            try:
                _require(_fd_identity(fd) == identity,
                         "owned pidfd identity changed before close")
                os.close(fd)
            except BaseException as error:
                faults.append(error)
        try:
            self._close_init_once()
        except BaseException as error:
            faults.append(error)
        _finish(None, faults, self.dispatch.terminal_type)

    def _close_init_once(self):
        if self.fd is None:
            return
        fd = self.fd
        # On identity drift the numeric FD is not ours to close. Sticky
        # uncertainty survives; never guess that a reused FD is still owned.
        _require(_fd_identity(fd) == self.fd_identity,
                 "owned pidfd identity changed before close")
        self.close_attempted = True
        self.fd = None
        os.close(fd)

    def complete_native_cleanup(self, *, timed_out=None):
        """Called by original native owner AFTER all its actual cleanup.

        *timed_out* is the exception with which a launch that reached its
        time-out is about to end. The proof is the same.
        """
        self.require_current()
        _require(not self.cleanup_complete and self.failure is None
                 and self.fd is not None and not self.close_attempted,
                 "native cleanup cannot establish terminal fact")
        primary = cleanup = None
        try:
            _require(set(self.helpers) == self.expected_helpers,
                     "a helper of this launch was never accounted for")
            for fd, identity in ((self.fd, self.fd_identity), *self.helpers.values()):
                _pidfd_current(fd, identity, terminal=True,
                               terminal_type=self.dispatch.terminal_type)
        except BaseException as error:
            primary = error
        try:
            self._close_once()
        except BaseException as error:
            cleanup = error
        if primary is not None or cleanup is not None:
            self.failure = primary if primary is not None else cleanup
            self.dispatch.uncertain = True
            _finish(primary, [cleanup] if cleanup is not None else [],
                    self.dispatch.terminal_type)
        # Consumed terminal facts occur only AFTER successful one-shot close.
        self.cleanup_complete = True
        self.subtree_terminal = True
        if timed_out is not None:
            self.dispatch.proven_end = timed_out
        self.alive = False
        with _lock():
            _NATIVES.remove(self)

    def fail_native_cleanup(self, error):
        _require(type(self) is _Native and self in _NATIVES and self.alive,
                 "original live native record required")
        self.dispatch.require_cleanup_owner()
        _require(isinstance(error, BaseException), "original cleanup fault required")
        self.failure = error
        self.dispatch.uncertain = True
        cleanup = None
        try:
            self._close_once()
        except BaseException as fault:
            cleanup = fault
        self.alive = False
        with _lock():
            _NATIVES.remove(self)
        # Record the caller's primary without raising it a second time; only
        # an additional close fault is propagated to original owner selection.
        if cleanup is not None:
            _finish(error, [cleanup], self.dispatch.terminal_type)


class _DispatchEntry:
    def __init__(self, dispatch, token, owned):
        self.dispatch = dispatch
        self.token = token
        self.owned = owned
        self.closed = False
        self.lease_acknowledged = False
        _ENTRIES.add(self)

    def close(self, body_error=None):
        global _UNKNOWN_HISTORY, _LAST_CLOSED_FACTS
        _require(type(self) is _DispatchEntry and self in _ENTRIES
                 and not self.closed, "original dispatch entry already retired")
        self.dispatch.require_cleanup_owner()
        self.closed = True
        if body_error is not None:
            _require(isinstance(body_error, BaseException), "original body fault required")
            if not self.dispatch.ended_as_proven(body_error):
                self.dispatch.uncertain = True
                _UNKNOWN_HISTORY = True
        if not self.owned:
            self.dispatch.require_current()
            return  # Nested wrappers borrow the exact original outer owner.
        faults = []
        try:
            self.dispatch.require_metadata_current()
        except BaseException as error:
            faults.append(error)
            self.dispatch.uncertain = True
        for record in self.dispatch.records:
            if record.alive:
                # Missing native terminal/cleanup proof cannot be excused by
                # a later verified subtree. Retire only our own tracked FD.
                self.dispatch.uncertain = True
                try:
                    record._close_once()
                except BaseException as error:
                    faults.append(error)
                record.alive = False
                _NATIVES.discard(record)
        # Context/route hooks are necessary alongside EVERY native record;
        # a later verified subtree cannot erase earlier untracked execution.
        fully_covered = (
            self.dispatch.history_known and not _UNKNOWN_HISTORY
            and not self.dispatch.uncertain
            and not self.dispatch.non_native_execution
            and self.dispatch.original_native_entries == len(self.dispatch.records)
            and len(self.dispatch.records) > 0
            and not faults
            and all(record.subtree_terminal and record.cleanup_complete
                    and record.failure is None and not record.alive
                    and record.fd is None and record.close_attempted
                    and not record.helpers
                    for record in self.dispatch.records)
        )
        try:
            _CURRENT.reset(self.token)
        except BaseException as error:
            faults.append(error)
            fully_covered = False
        self.dispatch.coverage = "PENDING_LEASE" if fully_covered else "UNKNOWN"
        if not fully_covered:
            self.dispatch.uncertain = True
            _UNKNOWN_HISTORY = True
        # Descriptive metadata only: not a receipt consumed by any key gate.
        _LAST_CLOSED_FACTS = {
            "generation": self.dispatch.generation,
            "subtrees": tuple((record.subtree_terminal, record.cleanup_complete,
                               record.failure is not None)
                              for record in self.dispatch.records),
            "original_native_entries": self.dispatch.original_native_entries,
            "native_attempts": len(self.dispatch.records),
            "non_native_execution": self.dispatch.non_native_execution,
            "coverage": self.dispatch.coverage,
            "uncertain": self.dispatch.uncertain,
            "outer_lease_acknowledged": False,
        }
        self.dispatch.alive = False
        _DISPATCHES.discard(self.dispatch)
        _finish(None, faults, self.dispatch.terminal_type)


def _abandon_own_dispatches(*, interrupted):
    """Retire what an interrupt left of this thread's launch; its outcome is unknown.

    The launch lock is held and the thread's outermost launch has returned.
    After an ordinary launch there is nothing here and nothing changes.
    """
    global _UNKNOWN_HISTORY, _LATEST_RETIRED
    left = [item for item in _DISPATCHES if item.identity[1] == threading.get_ident()]
    if not left and not interrupted:
        return
    _UNKNOWN_HISTORY = True
    _PROOFS.clear()
    _LATEST_RETIRED = None
    for owner in left:
        owner.uncertain = True
        owner.alive = False
        for record in owner.records:
            if record.alive:
                record.alive = False
                try:
                    record._close_once()
                except (NativeRetirementRefused, OSError):
                    pass  # No longer ours to close; the outcome is unknown already.
                _NATIVES.discard(record)
        _DISPATCHES.discard(owner)
        if _CURRENT.get() is owner:
            _CURRENT.set(None)


def _begin_original_dispatch(epoch, credentials, terminal_type):
    global _GENERATION, _LATEST_RETIRED, _HISTORY_ANCHORED
    _identity()
    from core.security import mac_key
    _require(mac_key._NORMAL_DENIAL_LOCK._is_owned(), "launch lock required")
    mac_key._normal_key_launch_exclusions(epoch)
    _require(credentials == mac_key._normal_launch_credentials(),
             "original dispatch credentials required")
    current = _CURRENT.get()
    if current is not None:
        _require(type(current) is _Dispatch, "original dispatch context required")
        current.require_current()
        _require(current.epoch is epoch and current.identity[3] == credentials,
                 "nested dispatch cannot borrow another epoch")
        return _DispatchEntry(current, None, False)
    # This capture is installed by the original mac guard BEFORE its seal
    # write, while holding the same original epoch/NORMAL lock. Missing or
    # foreign capture cannot retroactively attest a previously sealed process.
    capture = getattr(epoch, "_normal_retirement_guard_start", None)
    identity = _identity()
    captured = (
        type(capture) is tuple and len(capture) == 5
        and capture[0] is epoch
        and type(capture[1]) is tuple and len(capture[1]) == 4
        and capture[1][:2] == identity[:2]
        and capture[1][2] is identity[2]
        and capture[1][3] == identity[3]
        and type(capture[2]) is bool
        and type(capture[3]) is int and capture[3] == epoch.generation
        and capture[4] is epoch.identities
    )
    prior_sealed = capture[2] if captured else True
    # Source-owned selected coupling may begin BEFORE its original seal write.
    # This observes actual global state, never a caller-provided permission.
    if capture is None and mac_key._NORMAL_DENIAL_SEALED is False:
        captured = True
        prior_sealed = False
    # Every earlier launch is either live and tracked here or closed as covered.
    tracked_previous = _HISTORY_ANCHORED and all(
        live.history_known and not live.uncertain for live in _DISPATCHES)
    history_known = (captured and not _UNKNOWN_HISTORY
                     and not mac_key._NORMAL_DENIAL_FAILURE
                     and (not prior_sealed or tracked_previous))
    epoch._normal_retirement_guard_start = None  # One original capture only.
    if _LATEST_RETIRED is not None:
        _PROOFS.discard(_LATEST_RETIRED)
        _LATEST_RETIRED = None
    _GENERATION += 1
    owner = _Dispatch(_SEAL, epoch, credentials, _GENERATION, terminal_type,
                      history_known)
    _HISTORY_ANCHORED = _HISTORY_ANCHORED or history_known
    if _DISPATCHES:
        owner.overlapped = True
        for live in _DISPATCHES:
            live.overlapped = True
    _DISPATCHES.add(owner)
    token = _CURRENT.set(owner)
    return _DispatchEntry(owner, token, True)


def _current_native_owner():
    _identity()
    current = _CURRENT.get()
    if current is None:
        return None
    _require(type(current) is _Dispatch, "original dispatch context required")
    current.require_current()
    _require(len(current.records) < _NATIVE_CAP, "native record bound exceeded")
    value = _Native(_SEAL, current)
    with _lock():
        current.records.append(value)
        _NATIVES.add(value)
    return value


def note_original_native_context_entry():
    """Record a source-validated context entry, never caller DATA authority.

    Original route code must validate its actual context CodeType/caller before
    calling. No owner means untracked coverage; later native proof cannot
    retroactively account for this entry. This hook cannot create an owner.
    """
    global _UNKNOWN_HISTORY
    _identity()
    current = _CURRENT.get()
    if current is None:
        _UNKNOWN_HISTORY = True
        return False
    _require(type(current) is _Dispatch, "original dispatch context required")
    current.require_current()
    if current.original_native_entries >= _NATIVE_CAP:
        _UNKNOWN_HISTORY = True
        current.uncertain = True
        raise NativeRetirementRefused("original native entry bound exceeded")
    current.original_native_entries += 1
    return True


def note_non_native_execution():
    """Before original non-native Popen: sticky negative coverage only.

    Never creates a dispatch, attributes a foreign owner, resets history, or
    grants a launch. A later successful native subtree cannot pardon it.
    """
    global _UNKNOWN_HISTORY
    _identity()
    _UNKNOWN_HISTORY = True
    current = _CURRENT.get()
    if current is None:
        return
    _require(type(current) is _Dispatch, "original dispatch context required")
    current.require_current()
    current.non_native_execution = True
    current.uncertain = True


def _normal_metadata_current():
    """Original metadata only, under the original NORMAL mutex."""
    from core.security import mac_key
    from core.security._private_key_store import selected_store_launch_exclusions
    for value in mac_key._NORMAL_DENIAL_RECORDS.values():
        _require(type(value) is mac_key._NormalKeyDenialRecord,
                 "original normal denial record required")
        value.require_current()
    selected_store_launch_exclusions()
    _require(not tuple(mac_key._RETAINED_KEYS),
             "retained material lacks metadata-only retirement proof")
    return tuple(mac_key._NORMAL_DENIAL_RECORDS.items())


class _RetiredProof:
    def __init__(self, seal, entry, records, mac_generation):
        _require(seal is _SEAL, "original retired proof constructor required")
        self.entry = entry
        self.identity = entry.dispatch.identity
        self.generation = _GENERATION
        self.mac_generation = mac_generation
        self.records = records


def _closed_entry_owner(entry):
    identity = _identity()
    _require(type(entry) is _DispatchEntry and entry in _ENTRIES and entry.closed,
             "original closed dispatch entry required")
    owner = entry.dispatch
    _require(identity[:2] == owner.identity[:2]
             and identity[2] is owner.identity[2], "foreign retired dispatch owner")
    return identity


def _acknowledge_original_lease_retirement(entry):
    """Only original guard's successful outer lease-exit branch calls this."""
    identity = _closed_entry_owner(entry)
    from core.security import mac_key
    _require(entry.owned and not entry.dispatch.alive
             and identity[3] == entry.dispatch.identity[3]
             and not entry.dispatch.epoch.active
             and entry.dispatch.epoch not in mac_key._NORMAL_LIVE_LAUNCHES.values(),
             "actual original outer epoch retirement required")
    entry.lease_acknowledged = True


def _finish_original_dispatch(entry, primary, cleanup):
    """No positive fact before body, dispatch AND outer lease succeeded."""
    global _UNKNOWN_HISTORY, _LATEST_RETIRED
    identity = _closed_entry_owner(entry)
    if not entry.owned:
        _ENTRIES.remove(entry)
        return  # Nested borrower never acknowledges/finalizes outer lease.
    owner = entry.dispatch
    from core.security import mac_key
    with mac_key._NORMAL_DENIAL_LOCK:
        valid = (
            (primary is None or owner.ended_as_proven(primary))
            and not cleanup and entry.lease_acknowledged
            and identity[3] == owner.identity[3] and not owner.alive
            and owner.coverage == "PENDING_LEASE" and not owner.uncertain
            and not _UNKNOWN_HISTORY and _CURRENT.get() is None
            and owner not in _DISPATCHES
            and not any(record in _NATIVES for record in owner.records)
            and not owner.epoch.active
            and owner.epoch not in mac_key._NORMAL_LIVE_LAUNCHES.values()
            and not mac_key._NORMAL_DENIAL_FAILURE
            and not mac_key._NORMAL_DENIAL_IMPORT_PENDING
            and not mac_key._NORMAL_DENIAL_PREPARING
            and mac_key._NORMAL_DENIAL_CALLBACK is None
            and tuple(os.environ.get(name) for name in
                      ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == owner.environment
        )
        try:
            if valid:
                records = _normal_metadata_current()
                # A proof speaks for every launch so far, so none may be live.
                # An uncovered one would have left the history unknown. The
                # last to finish need not be the last to have started.
                if (not _DISPATCHES and not _NATIVES
                        and mac_key._NORMAL_DENIAL_ACTIVE is None):
                    proof = _RetiredProof(_SEAL, entry, records,
                                          mac_key._NORMAL_DENIAL_GENERATION)
                    _PROOFS.add(proof)
                    _LATEST_RETIRED = proof
                owner.coverage = "FULLY_COVERED"
                if (_LAST_CLOSED_FACTS is not None
                        and _LAST_CLOSED_FACTS["generation"] == owner.generation):
                    _LAST_CLOSED_FACTS["coverage"] = "FULLY_COVERED"
                    _LAST_CLOSED_FACTS["outer_lease_acknowledged"] = True
                return
        except BaseException:
            valid = False
            raise
        finally:
            _ENTRIES.discard(entry)
            owner.proven_end = None  # Keep no frames or output alive.
            if not valid:
                _UNKNOWN_HISTORY = True
                owner.uncertain = True
                owner.coverage = "UNKNOWN"
                if _LATEST_RETIRED is not None:
                    _PROOFS.discard(_LATEST_RETIRED)
                    _LATEST_RETIRED = None
                if (_LAST_CLOSED_FACTS is not None
                        and _LAST_CLOSED_FACTS["generation"] == owner.generation):
                    _LAST_CLOSED_FACTS["coverage"] = "UNKNOWN"
                    _LAST_CLOSED_FACTS["uncertain"] = True


def _history_is_lost():
    """Whether some launch can never be proven gone. That includes a live one
    that is already uncertain: when it ends, the history is unknown for good."""
    return _UNKNOWN_HISTORY or any(
        live.uncertain or not live.history_known for live in tuple(_DISPATCHES))


def _publication_custody():
    """Require authentic current NORMAL custody, never a caller flag."""
    identity = _identity()
    from core.security import mac_key
    custody = mac_key._NORMAL_MATERIAL_CUSTODY.get()
    if (type(custody) is not mac_key._original_normal_custody
            or custody.closed or not custody.locked or custody.metadata_epoch is not None):
        return None
    custody.require_owner()
    if custody.owner[3] != tuple(os.environ.get(name) for name in
                                ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")):
        return None
    if not mac_key._NORMAL_DENIAL_LOCK._is_owned():
        return None
    if (mac_key._NORMAL_DENIAL_ACTIVE is not None
            or mac_key._NORMAL_DENIAL_FAILURE or mac_key._NORMAL_DENIAL_IMPORT_PENDING
            or mac_key._NORMAL_DENIAL_PREPARING or mac_key._NORMAL_DENIAL_CALLBACK is not None
            or _CURRENT.get() is not None or _DISPATCHES or _NATIVES or _UNKNOWN_HISTORY):
        return None
    return identity


def _proof_covers_caller(proof, identity):
    """Who may load a new key once every launch is proven gone.

    Only the thread whose launch completed the proof, and only if nothing ran
    beside that launch: after an overlap, which thread finishes last is chance.
    The proof itself holds for the whole process, so admitting another thread
    would change this rule alone.
    """
    return (not proof.entry.dispatch.overlapped
            and identity[:2] == proof.identity[:2]
            and identity[2] is proof.identity[2])


def _publication_owner():
    identity = _publication_custody()
    if identity is None:
        return None
    proof = _LATEST_RETIRED
    if (type(proof) is not _RetiredProof or proof not in _PROOFS
            or proof.generation != _GENERATION
            or not _proof_covers_caller(proof, identity)
            or identity[3] != proof.identity[3]
            or proof.entry.dispatch.epoch.active
            or not proof.entry.lease_acknowledged):
        return None
    return proof


def _no_parser_worker():
    """End the proxy's parser worker, the one process that serves many launches.

    A launch counts as over only once a worker that read its bytes is gone. The
    proxy may still hold bytes of a finished launch and hand them to the next
    worker, so none may be left when a new key loads.
    """
    module = sys.modules.get("core.sandbox.parser_jail")
    return module is None or module.retire_worker(idle=True)


def _publication_window_available():
    from core.security import mac_key
    if _publication_custody() is None:
        return False
    if mac_key._NORMAL_DENIAL_SEALED is False:
        _normal_metadata_current()
        return True  # Actual initial source state, not a caller admission bit.
    proof = _publication_owner()
    if proof is None or not _no_parser_worker():
        return False
    _require(mac_key._NORMAL_DENIAL_GENERATION == proof.mac_generation,
             "untracked key publication generation")
    records = _normal_metadata_current()
    _require(len(records) == len(proof.records)
             and all(key == old_key and value is old_value
                     for (key, value), (old_key, old_value) in zip(records, proof.records)),
             "untracked key publication records")
    return True


def _commit_original_publication(identity, value):
    """After original pin/register/generation increment, before payload IO."""
    proof = _publication_owner()
    _require(proof is not None, "original retired publication owner required")
    from core.security import mac_key
    # The proxy may have started a worker since the check before the publication.
    # No byte of the key has been read or written yet, and until the custody
    # ends no other worker starts.
    mac_key._NORMAL_MATERIAL_CUSTODY.get().forbid_parser_starts()
    _require(_no_parser_worker(), "a parser worker outlived the publication check")
    _require(mac_key._NORMAL_DENIAL_GENERATION == proof.mac_generation + 1,
             "original publication generation did not advance once")
    _require(identity not in dict(proof.records)
             and type(value) is mac_key._NormalKeyDenialRecord
             and value.identity == identity
             and mac_key._NORMAL_DENIAL_RECORDS.get(identity) is value,
             "original newly pinned record required")
    records = _normal_metadata_current()
    expected = (*proof.records, (identity, value))
    _require(len(records) == len(expected)
             and all(key == old_key and current is old_value
                     for (key, current), (old_key, old_value) in zip(records, expected)),
             "additional untracked publication detected")
    proof.records = records
    proof.mac_generation = mac_key._NORMAL_DENIAL_GENERATION
