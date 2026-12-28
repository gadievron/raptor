"""Cooperative journal-material lock, not artifact serialisation.

Original material load/create/change/read-retirement participants must join
this protocol. The primitive does not authenticate callers, enforce child
path/FD grants or exclude hostile same-UID mutation. Optional descriptor
tracking preserves the original consumer's validation/retirement authority.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
import threading
import time

from core.security.file_policy import FilePermissionRefused, validate_file_permissions
from core.security.private_folder import open_folder_remedy
from core.security._journal_refusal import JournalProtectionRefused

_MAX_PATH_BYTES = 4096
_MAX_DEPTH = 64
_WAIT_SECONDS = 0.25
_TRY_LIMIT = 64


class JournalMaterialLockRefused(JournalProtectionRefused):
    """The stable cooperating material-lock namespace is unavailable."""


_warned_folders: set[str] = set()


def warn_refused_folder(error: BaseException) -> None:
    """Say once why no signing key is used, where a caller goes on without one.

    Only for a folder the user can repair; the refusal itself is unchanged.
    """
    remedy = getattr(error, "folder_remedy", None)
    if not remedy or remedy in _warned_folders:
        return
    _warned_folders.add(remedy)
    from core.logging import get_logger
    from core.security.log_sanitisation import sanitise_for_terminal
    get_logger(__name__).warning(
        "RAPTOR cannot use its signing keys, so records of this run stay unsigned: %s",
        sanitise_for_terminal(remedy, max_len=600))


class JournalMaterialLockBusy(JournalMaterialLockRefused):
    """The lock was not obtained in time. Only the time was short: a caller may
    close this owner and start a new acquisition, which repeats every check."""


def _late(elapsed):
    if elapsed < 0:  # The clock is not usable, so waiting cannot help.
        return JournalMaterialLockRefused("material lock acquisition deadline")
    return JournalMaterialLockBusy("material lock acquisition deadline")


def _identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _try_lock(fd):
    import fcntl

    return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd):
    import fcntl

    return fcntl.flock(fd, fcntl.LOCK_UN)


class JournalMaterialLock:
    """One positive acquisition and retirement ledger for a selected PATH.

    A reader opens an EXISTING sidecar only. A genuine writer may create the
    sidecar and missing directories on the selected path, preserving genuine
    creator first-use semantics. It never selects another root or reads keys.
    The stable sidecar is never unlinked/replaced by this protocol; locking
    the replaceable key inode would not fence a cooperating reset.
    """

    def __init__(self, data_home, *, writer=False, descriptor_scope=None):
        raw = os.fspath(data_home)
        if type(raw) is not str:
            raise JournalMaterialLockRefused("explicit selected data root required")
        if len(raw) > _MAX_PATH_BYTES:
            raise JournalMaterialLockRefused("selected path resource bound exceeded")
        if (not raw.startswith("/") or raw == "/"
                or "\x00" in raw or any(p in {"", ".", ".."} for p in raw.split("/")[1:])):
            raise JournalMaterialLockRefused("explicit selected data root required")
        if type(writer) is not bool:
            raise JournalMaterialLockRefused("original operation mode required")
        try:
            path_bytes = raw.encode("utf-8", errors="strict")
        except UnicodeError as error:
            raise JournalMaterialLockRefused("supported selected path encoding required") from error
        if len(path_bytes) > _MAX_PATH_BYTES or len(raw.split("/")) - 1 > _MAX_DEPTH:
            raise JournalMaterialLockRefused("selected path resource bound exceeded")
        self._root = raw
        self._writer = writer
        self._uid = os.getuid()
        self._gid = os.getgid()
        self._pid = os.getpid()
        self._thread = threading.get_ident()
        self._records = []
        self._links = []
        self._root_fd = None
        self._journal_fd = None
        self._lock_fd = None
        self._locked = False
        self._state = "new"
        self._failure = None
        self._retirement_faults = None
        self._partial_close_faults = []
        self._descriptor_scope = descriptor_scope
        if descriptor_scope is not None:
            descriptor_scope.bind_child_invalidator(self._invalidate_child_reference)

    def __repr__(self):
        return "<cooperative journal material lock>"

    def _owner(self):
        if (os.getpid() != self._pid or threading.get_ident() != self._thread
                or os.getuid() != self._uid or os.geteuid() != self._uid
                or os.getgid() != self._gid or os.getegid() != self._gid):
            raise JournalMaterialLockRefused("original lock owner changed")

    def _fail(self, error):
        if self._failure is None:
            self._failure = error
        self._state = "faulted"
        raise self._failure

    def _invalidate_child_reference(self):
        if os.getpid() == self._pid:
            raise JournalMaterialLockRefused("fork-child invalidation required")
        self._state = "inherited-child"
        self._locked = False
        self._root_fd = self._journal_fd = self._lock_fd = None
        for record in self._records:
            record["attempted"] = True
        # Registry owns child closes. No LOCK_UN or second descriptor close.

    def _open(self, name, flags, *, parent=None, mode=0o600):
        # Allocate the consumer ledger BEFORE creating a native resource.
        # The positive FD is unpublished until return. Registered allocations
        # stay allocator-owned until their initial identity has been captured.
        # Neither path protects against external in-process close/reuse.
        record = {"fd": None, "identity": None, "attempted": False, "child_token": None}
        self._records.append(record)
        try:
            if self._descriptor_scope is None:
                child = None
                fd = os.open(name, flags, mode, dir_fd=parent)
            else:
                child = self._descriptor_scope.open(name, flags, mode, dir_fd=parent, opener=os.open)
                self._descriptor_scope._record(child)  # invalid ACK: allocator retains its own ledger
                fd = child.fd
        except BaseException:
            record["attempted"] = True  # No positive consumer handoff; no raw-FD fallback.
            raise
        record["fd"] = fd
        record["child_token"] = child
        try:
            record["identity"] = _identity(os.fstat(fd))
        except BaseException:
            # Retire HERE once while acquisition is still private. A registered
            # token is not adopted yet, so only its allocator may close it.
            # Do not retry if close consumed the number before raising.
            record["attempted"] = True
            try:
                if child is None:
                    os.close(fd)
                else:
                    child.scope.close(child)
            except BaseException as close_error:
                self._partial_close_faults.append(close_error)
            raise
        if child is not None:
            try:
                child.scope.adopt(child)
            except BaseException:
                # Adoption may fail before OR after its single state change.
                # An unadopted token remains allocator-owned: the caller's
                # earlier flush retires it, never this consumer ledger.
                # An adopted token remains our identity-bound close duty.
                if not child.adopted:
                    record["attempted"] = True
                raise
        return fd

    def _directory_open(self, name, flags, *, parent):
        # Only metadata absence permits directory creation. Once presence
        # was observed, actual open failures propagate without mkdir/retry.
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            if not self._writer:
                raise
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        return self._open(name, flags, parent=parent)

    def _directory(self, fd, path=None):
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, self._uid}:
            raise JournalMaterialLockRefused("safe original directory required")
        try:
            validate_file_permissions(info, forbidden_mode_bits=0o6022)
        except FilePermissionRefused as error:
            if path is not None:
                shared = path != self._root + "/raptor"
                remedy = open_folder_remedy(path, info, shared=shared)
                error.args = (f"{error}: {remedy}",)
                error.folder_remedy = remedy  # For warn_refused_folder.
            raise

    def _lock_file(self):
        info = os.fstat(self._lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != 0:
            raise JournalMaterialLockRefused("empty regular material lock required")
        validate_file_permissions(info, owner_uid=self._uid, forbidden_mode_bits=0o7177,
                                  require_single_link=True)
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise JournalMaterialLockRefused("private material lock required")

    def acquire(self):
        """Acquire without blocking flock; finite wait/retry work only.

        Bytecode deadlines do not bound blocked filesystem/kernel syscalls.
        Supported trusted local-filesystem admission is still a prerequisite.
        The original owner must retain this ledger before calling acquire and
        call close_owned on partial failure as well as successful use.
        """
        if self._state != "new":
            raise JournalMaterialLockRefused("single original acquisition required")
        self._state = "acquiring"
        try:
            self._owner()
            if sys.platform != "linux":
                raise JournalMaterialLockRefused("reviewed Linux lock backend required")
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            parent = self._open("/", flags)
            self._directory(parent, "/")
            path = ""
            for name in self._root.split("/")[1:]:
                child = self._directory_open(name, flags, parent=parent)
                path += "/" + name
                self._directory(child, path)
                self._links.append((parent, name, child))
                parent = child
            self._root_fd = parent
            if os.fstat(parent).st_uid != self._uid:
                raise JournalMaterialLockRefused("account-owned selected root required")
            self._journal_fd = self._directory_open("raptor", flags, parent=parent)
            self._directory(self._journal_fd, self._root + "/raptor")
            if os.fstat(self._journal_fd).st_uid != self._uid:
                raise JournalMaterialLockRefused("account-owned journal directory required")
            self._links.append((parent, "raptor", self._journal_fd))
            lock_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            # Bootstrap precedes flock acquisition. Atomic O_CREAT lets
            # cooperating first writers share the same empty sidecar without
            # an expected negative FD allocation or an O_EXCL loser. Never
            # truncate/replace it; validate actual uid/type/600/singlelink.
            if self._writer:
                lock_flags |= os.O_CREAT
            if not self._writer:
                os.stat(".journal-mac.lock", dir_fd=self._journal_fd, follow_symlinks=False)
            self._lock_fd = self._open(
                ".journal-mac.lock", lock_flags, parent=self._journal_fd)
            self._links.append((self._journal_fd, ".journal-mac.lock", self._lock_fd))
            self._lock_file()
            started = time.monotonic()
            for _attempt in range(_TRY_LIMIT):
                elapsed = time.monotonic() - started
                if elapsed < 0 or elapsed >= _WAIT_SECONDS:
                    raise _late(elapsed)
                try:
                    if _try_lock(self._lock_fd) is not None:
                        raise JournalMaterialLockRefused("original lock acknowledgement refused")
                except OSError as error:
                    if error.errno not in {errno.EACCES, errno.EAGAIN}:
                        raise
                    elapsed = time.monotonic() - started
                    if elapsed < 0 or elapsed >= _WAIT_SECONDS:
                        raise _late(elapsed) from error
                    time.sleep(min(0.005, _WAIT_SECONDS - elapsed))
                else:
                    # Record the acquired effect BEFORE any later clock or
                    # validation fault, so retirement still attempts unlock.
                    self._locked = True
                    elapsed = time.monotonic() - started
                    if elapsed < 0 or elapsed >= _WAIT_SECONDS:
                        raise _late(elapsed)
                    self._state = "active"
                    self.require_current()
                    elapsed = time.monotonic() - started
                    if elapsed < 0 or elapsed >= _WAIT_SECONDS:
                        raise _late(elapsed)
                    return
            raise JournalMaterialLockBusy("material lock acquisition attempt bound")
        except BaseException as error:
            self._fail(error)

    def require_current(self):
        try:
            self._owner()
            if self._failure is not None:
                raise self._failure
            if self._state != "active" or not self._locked:
                raise JournalMaterialLockRefused("original material lock not active")
            for record in self._records:
                info = os.fstat(record["fd"])
                if record["identity"] != _identity(info):
                    raise JournalMaterialLockRefused("retained lock descriptor changed")
                if stat.S_ISDIR(info.st_mode):
                    self._directory(record["fd"])
            if (os.fstat(self._root_fd).st_uid != self._uid
                    or os.fstat(self._journal_fd).st_uid != self._uid):
                raise JournalMaterialLockRefused("original lock root ownership changed")
            self._lock_file()
            for parent, name, fd in self._links:
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if _identity(named) != _identity(os.fstat(fd)):
                    raise JournalMaterialLockRefused("material lock namespace changed")
        except BaseException as error:
            self._fail(error)

    def close_owned(self):
        """Attempt unlock and each positively owned close once, return faults.

        The original journal scope selects protected-terminal precedence.
        No retry repairs an unknown unlock/close effect. A copied process or
        thread must not close the original owner's descriptor numbers.
        """
        if os.getpid() != self._pid or threading.get_ident() != self._thread:
            return [JournalMaterialLockRefused("original cleanup owner unavailable")]
        if self._descriptor_scope is not None:
            try:
                self._descriptor_scope.require_cleanup_owner()
            except BaseException as error:
                return [error]  # No mutation/unlock; original task can still retire.
        if self._retirement_faults is not None:
            return list(self._retirement_faults)
        # A caller catching a validation/acquisition fault cannot turn it
        # into a clean retirement acknowledgement by closing or retrying.
        errors = ([] if self._failure is None else [self._failure]) + self._partial_close_faults
        try:
            self._owner()
        except BaseException as error:
            errors.append(error)
        if self._state == "active":
            try:
                self.require_current()
            except BaseException as error:
                errors.append(error)
        if self._locked:
            self._locked = False
            try:
                expected = next(r for r in self._records if r["fd"] == self._lock_fd)
                if (expected["identity"] is None
                        or expected["identity"] != _identity(os.fstat(self._lock_fd))):
                    raise JournalMaterialLockRefused("owned lock descriptor identity unknown")
                if _unlock(self._lock_fd) is not None:
                    raise JournalMaterialLockRefused("original unlock acknowledgement refused")
            except BaseException as error:
                errors.append(error)
        for record in reversed(self._records):
            if record["attempted"]:
                continue
            record["attempted"] = True
            child = record.get("child_token")
            try:
                if child is not None:
                    child.scope.begin_original_close(child)
                if (record["identity"] is None
                        or record["identity"] != _identity(os.fstat(record["fd"]))):
                    raise JournalMaterialLockRefused("owned material descriptor identity unknown")
                ack = os.close(record["fd"])
                if child is not None:
                    if ack is not None:
                        raise JournalMaterialLockRefused("original close acknowledgement refused")
                    child.scope.finish_original_close(child)
            except BaseException as error:
                errors.append(error)
                if child is not None and child.state == "closing":
                    try:
                        child.scope.finish_original_close(child, error=error)
                    except BaseException as marker_error:
                        errors.append(marker_error)
        self._state = "closed"
        self._retirement_faults = tuple(errors)
        return errors
