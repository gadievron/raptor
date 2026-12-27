"""Mechanical fixed-store custody for the original first-party parent.

Account-home input MUST come from the separately reviewed account backend.
This primitive does not establish that origin, perform NSS, create a store,
or authorise a child policy. It samples namespace/content association; it
cannot exclude hostile same-UID mutation between observations.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import threading
from pathlib import Path

from core.security.file_policy import FilePermissionRefused, validate_file_permissions
from core.security.private_folder import open_folder_remedy


class RootStoreRefused(RuntimeError):
    """The fixed operator registration or retained root is unavailable."""


def _task():
    # Match the existing journal custody inspection without importing asyncio.
    module = sys.modules.get("asyncio")
    if module is None:
        return None
    try:
        return module.current_task()
    except RuntimeError:
        return None


def _environment_absolute(raw):
    if type(raw) is not str or not raw.startswith("/") or "\x00" in raw:
        raise RootStoreRefused("explicit absolute HOME and XDG required")
    return raw


def _absolute(raw):
    if type(raw) is not str or not raw.startswith("/") or raw == "/":
        raise RootStoreRefused("explicit absolute path required")
    if "\x00" in raw or any(part in {"", ".", ".."} for part in raw.split("/")[1:]):
        raise RootStoreRefused("normalised explicit path required")
    return raw


def _identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _stamp(info):
    return (_identity(info), info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise RootStoreRefused("duplicate registration field")
        value[key] = item
    return value


class RetainedRootStore:
    """Mechanical custody only; no public root/FD authority constructor."""

    def __init__(self, account_home, owner_uid, *, owner_gid):
        # Kept private to the proposed parent module in the integration step.
        # Merely constructing this class cannot authenticate account origin.
        if type(owner_uid) is not int or owner_uid < 0:
            raise RootStoreRefused("valid original account UID required")
        if type(owner_gid) is not int or owner_gid < 0:
            raise RootStoreRefused("valid original account GID required")
        self._account_home = _absolute(account_home)
        self._uid = owner_uid
        self._pid = os.getpid()
        self._thread = threading.get_ident()
        self._task = _task()
        self._gid = owner_gid
        self._records = []
        self._partial_close_faults = []
        self._links = []
        self._config_parent_fd = None
        self._config_fd = None
        self._config_stamp = None
        self._config_bytes = None
        self._root = None
        self._selected_fd = None
        self._leaf_fd = None
        self._state = "new"
        self._environment = None

    def __repr__(self):
        return "<retained operator journal root>"

    @property
    def selected_data_home(self):
        self.require_current()
        return Path(self._root)

    @property
    def initial_policy_origin(self):
        """Capture fixed-origin metadata while active; no bytes/FD escape.

        The original selector publishes this ONLY after all retirement.
        This initial sample is not later configuration/alias freshness.
        """
        self.require_current()
        return (self._root,
                self._account_home + "/.config/raptor/journal-owner.json",
                self._uid, self._gid, self._pid, self._thread, self._task,
                self._environment)

    def _owner(self):
        if (os.getpid() != self._pid or threading.get_ident() != self._thread
                or _task() is not self._task
                or os.getuid() != self._uid or os.geteuid() != self._uid
                or os.getgid() != self._gid or os.getegid() != self._gid):
            raise RootStoreRefused("original account/process/thread changed")

    def _open(self, name, flags, parent=None):
        # Allocate the ownership ledger BEFORE creating a native resource.
        # The original FD remains unpublished until this function returns:
        # no caller receives it and no supplied callback/await intervenes.
        # Under that exclusive local ownership contract a failed first fstat
        # does not transfer or consume it, so close it HERE, exactly once.
        # This cannot protect against hostile in-process close/reuse.
        self._owner()
        record = {"fd": None, "identity": None, "attempted": False}
        self._records.append(record)
        try:
            fd = os.open(name, flags, dir_fd=parent)
        except BaseException:
            record["attempted"] = True  # No positive native acquisition.
            raise
        record["fd"] = fd
        try:
            record["identity"] = _identity(os.fstat(fd))
        except BaseException:
            # Never revisit this number after a close that may have consumed
            # it. Retain any fault for the parent's original terminal policy
            # AFTER all other owned resources have had retirement attempted.
            record["attempted"] = True
            try:
                os.close(fd)
            except BaseException as close_error:
                self._partial_close_faults.append(close_error)
            raise
        return fd

    def _directory(self, raw):
        raw = _absolute(raw)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent = self._open("/", flags)
        self._check_directory(parent)
        for component in raw.split("/")[1:]:
            child = self._open(component, flags, parent)
            info = os.fstat(child)
            self._check_directory(child)
            self._links.append((parent, component, child, _identity(info)))
            parent = child
        return parent

    def _check_directory(self, fd):
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, self._uid}:
            raise RootStoreRefused("unsafe registration/root ancestor")
        validate_file_permissions(info, forbidden_mode_bits=0o6022)

    def _read_config(self):
        expected = os.fstat(self._config_fd).st_size
        chunks = []
        offset = 0
        while offset <= 16384:
            part = os.pread(self._config_fd, 16385 - offset, offset)
            if not part:
                break
            chunks.append(part)
            offset += len(part)
        value = b"".join(chunks)
        if not value or len(value) > 16384 or len(value) != expected:
            raise RootStoreRefused("bounded registration required")
        return value

    def _check_config(self):
        info = os.fstat(self._config_fd)
        if not stat.S_ISREG(info.st_mode):
            raise RootStoreRefused("regular registration required")
        validate_file_permissions(
            info, owner_uid=self._uid, forbidden_mode_bits=0o7177,
            require_single_link=True,
        )
        # Exactly0600, not merely absence of group/other bits.
        if stat.S_IMODE(info.st_mode) != 0o600 or not 1 <= info.st_size <= 16384:
            raise RootStoreRefused("private bounded registration required")
        return _stamp(info)

    def acquire(self):
        """Open fixed registration and root, with no create/mkdir/fallback.

        The original parent must retain this object BEFORE calling acquire,
        and attempt close_owned even when acquisition fails part-way.
        """
        if self._state != "new":
            raise RootStoreRefused("single original acquisition required")
        self._state = "acquiring"
        try:
            self._owner()
            home = os.environ.get("HOME")
            xdg = os.environ.get("XDG_DATA_HOME")
            _environment_absolute(home)
            _environment_absolute(xdg)
            self._environment = (home, xdg)
            directory = self._directory(self._account_home + "/.config/raptor")
            self._config_parent_fd = directory
            if (os.fstat(directory).st_uid != self._uid
                    or stat.S_IMODE(os.fstat(directory).st_mode) != 0o700):
                raise RootStoreRefused(
                    "private account registration parent required: " + open_folder_remedy(
                        self._account_home + "/.config/raptor", os.fstat(directory)))
            self._config_fd = self._open(
                "journal-owner.json",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                directory,
            )
            self._links.append((directory, "journal-owner.json", self._config_fd,
                                _identity(os.fstat(self._config_fd))))
            before = self._check_config()
            content = self._read_config()
            if self._check_config() != before:
                raise RootStoreRefused("registration changed during read")
            try:
                registration = json.loads(content.decode("utf-8"), object_pairs_hook=_object)
            except (UnicodeError, ValueError, RecursionError) as error:
                raise RootStoreRefused("invalid registration schema") from error
            if (type(registration) is not dict or set(registration) != {"version", "journal_data_home"}
                    or type(registration["version"]) is not int or registration["version"] != 1):
                raise RootStoreRefused("registration version and root required")
            self._root = _absolute(registration["journal_data_home"])
            if xdg != self._root:
                raise RootStoreRefused("configured journal root and explicit XDG disagree")
            selected = self._directory(self._root)
            self._selected_fd = selected
            if os.fstat(selected).st_uid != self._uid:
                raise RootStoreRefused("account-owned data root required")
            # Bootstrap does not create even the journal directory.
            leaf = self._directory(self._root + "/raptor")
            self._leaf_fd = leaf
            info = os.fstat(leaf)
            try:
                validate_file_permissions(info, owner_uid=self._uid, forbidden_mode_bits=0o6077)
            except FilePermissionRefused as error:
                error.args = (f"{error}: {open_folder_remedy(self._root + '/raptor', info)}",)
                raise
            self._config_stamp = before
            self._config_bytes = content
            self._state = "active"
            self.require_current()
        except BaseException:
            self._state = "faulted"
            raise

    def require_current(self):
        try:
            self._owner()
            if self._state != "active":
                raise RootStoreRefused("original root is not active")
            if (os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME")) != self._environment:
                raise RootStoreRefused("invocation environment changed")
            for record in self._records:
                opened = os.fstat(record["fd"])
                if record["identity"] != _identity(opened):
                    raise RootStoreRefused("retained descriptor changed")
                if stat.S_ISDIR(opened.st_mode):
                    self._check_directory(record["fd"])
            for parent, name, fd, identity in self._links:
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if _identity(named) != identity or _identity(os.fstat(fd)) != identity:
                    raise RootStoreRefused("retained namespace association changed")
                if stat.S_ISDIR(named.st_mode):
                    self._check_directory(fd)
            validate_file_permissions(
                os.fstat(self._leaf_fd), owner_uid=self._uid, forbidden_mode_bits=0o6077,
            )
            if os.fstat(self._selected_fd).st_uid != self._uid:
                raise RootStoreRefused("account-owned data root changed")
            parent_info = os.fstat(self._config_parent_fd)
            if parent_info.st_uid != self._uid or stat.S_IMODE(parent_info.st_mode) != 0o700:
                raise RootStoreRefused("private account registration parent changed")
            if (self._check_config() != self._config_stamp
                    or self._read_config() != self._config_bytes
                    or self._check_config() != self._config_stamp):
                raise RootStoreRefused("registration changed")
        except BaseException:
            self._state = "faulted"
            raise

    def close_owned(self):
        """Attempt positively owned closes once; return all faults.

        A first-metadata failure retires its positive, unpublished FD within
        _open. Unknown published identities are not guess-closed or retried.
        The original parent selects terminal precedence after all other
        resource retirement attempts; a close fault may mean effects persist.
        """
        # A copied process/thread must never close another owner's numbers.
        if (os.getpid() != self._pid or threading.get_ident() != self._thread
                or _task() is not self._task):
            return [*self._partial_close_faults,
                    RootStoreRefused("original cleanup process/thread unavailable")]
        errors, self._partial_close_faults = self._partial_close_faults, []
        try:
            self._owner()
        except BaseException as error:
            errors.append(error)
        for record in reversed(self._records):
            if record["attempted"]:
                continue
            record["attempted"] = True
            try:
                if (record["identity"] is None
                        or record["identity"] != _identity(os.fstat(record["fd"]))):
                    raise RootStoreRefused("owned root descriptor identity unknown")
                os.close(record["fd"])
            except BaseException as error:
                errors.append(error)
        self._state = "closed"
        self._config_bytes = None
        return errors
