"""Original selected private-store DENIAL, never a caller root permission.

Initial bootstrap resources must already be retired before installation.
These are new metadata-only denial owners, not retained bootstrap resources.
"""
from __future__ import annotations

import os
import stat
import sys

from core.security import mac_key as _mac
from core.security._journal_refusal import JournalProtectionRefused
from core.security.private_folder import open_folder_remedy

_STORE = None
_FAILURE = False
_ENTRY_CAP = 128
_DIRECTORY_CAP = 64
_DEPTH_CAP = 8
_COMPONENT_CAP = 32


def _deny(message):
    raise _mac.ExistingKeyRefused(message)


def _identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _directory_stamp(info):
    return (_identity(info), info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _normalized_absolute(raw):
    if (type(raw) is not str or not raw.startswith("/") or raw == "/"
            or "\x00" in raw
            or any(part in ("", ".", "..") for part in raw.split("/")[1:])):
        _deny("explicit original private-store path required")
    return raw


class _SelectedStoreDenial:
    """Private implementation record; only original origin installer creates it."""
    def __init__(self, origin, registration):
        self.data_home = _normalized_absolute(origin.data_home)
        self.store_path = self.data_home + "/raptor"
        self.registration = registration
        self.uid, self.gid, self.pid = origin.uid, origin.gid, origin.pid
        self.environment = origin.environment
        self.records, self.links, self.directories, self.files = [], [], [], []
        self.root_fd = None
        self.store_fd = None

    def _open(self, name, flags, parent=None):
        return _mac._acquire_key_fd_record(
            self.records, lambda: os.open(name, flags, dir_fd=parent))

    def _process(self):
        _mac._normal_denial_process()
        if (self.pid != os.getpid() or self.uid != os.getuid()
                or self.uid != os.geteuid() or self.gid != os.getgid()
                or self.gid != os.getegid()
                or self.environment != (os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME"))):
            _deny("selected private-store owner/environment changed")

    def _ancestor(self, info, path=None):
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, self.uid)
                or stat.S_IMODE(info.st_mode) & 0o6022):
            _deny("unsafe selected private-store ancestor"
                  + self._remedy(path, info, shared=path != self.store_path))

    @staticmethod
    def _remedy(path, info, *, shared=False):
        if path is None or not stat.S_ISDIR(info.st_mode):
            return ""
        return ": " + open_folder_remedy(path, info, shared=shared)

    def _private_directory(self, info, path=None):
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) & 0o6077):
            _deny("selected private-store directory is not private" + self._remedy(path, info))

    def _private_file(self, info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) & 0o6077 or info.st_nlink != 1):
            _deny("selected private-store leaf is unsafe or aliased")

    def _invalidate_child_reference(self):
        # Original child registry already owns every native copied-FD close.
        self.root_fd = self.store_fd = None
        for record in self.records:
            record["attempted"] = True

    def acquire(self):
        self._process()
        scope = _mac._original_process_metadata_scope()
        scope.bind_child_invalidator(self._invalidate_child_reference)
        if sys.platform != "linux" or not all(hasattr(os, n) for n in
                ("O_PATH", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK")):
            _deny("selected private-store metadata backend unsupported")
        parts = self.store_path.split("/")[1:]
        if len(parts) > _COMPONENT_CAP:
            _deny("selected private-store namespace exceeds bound")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent = self._open("/", flags)
        self.root_fd = parent
        self._ancestor(os.fstat(parent), "/")
        path = ""
        for name in parts:
            child = self._open(name, flags, parent)
            info = os.fstat(child)
            path += "/" + name
            self._ancestor(info, path)
            self.links.append((parent, name, child, _identity(info)))
            parent = child
        self._private_directory(os.fstat(parent), self.store_path)
        self.store_fd = parent
        self._inventory(parent)
        self.require_current()

    def _inventory(self, parent):
        """Metadata walk only; enrollment still requires original acquire()."""
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        pending = [(parent, 0, self.store_path)]
        entries = directories = 0
        scheduled_directories = 1  # Includes the store root already queued.
        while pending:
            directory, depth, path = pending.pop()
            if depth > _DEPTH_CAP:
                _deny("selected private-store depth exceeds bound")
            before = os.fstat(directory)
            self._private_directory(before, path)
            directories += 1
            if directories > _DIRECTORY_CAP:
                _deny("selected private-store directory count exceeds bound")
            # Streaming enumeration: never allocate an unbounded listdir.
            with os.scandir(directory) as stream:
                for entry in stream:
                    entries += 1
                    if entries > _ENTRY_CAP:
                        _deny("selected private-store entry count exceeds bound")
                    name = entry.name
                    if (type(name) is not str or not name or name in (".", "..")
                            or "/" in name or "\x00" in name):
                        _deny("selected private-store entry name refused")
                    fd = self._open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, directory)
                    info = os.fstat(fd)
                    self.links.append((directory, name, fd, _identity(info)))
                    if stat.S_ISDIR(info.st_mode):
                        self._private_directory(info, path + "/" + name)
                        # Charge before acquiring a second directory FD or
                        # adding pending work, not only when work is popped.
                        scheduled_directories += 1
                        if scheduled_directories > _DIRECTORY_CAP:
                            _deny("selected private-store directory count exceeds bound")
                        child = self._open(name, flags, directory)
                        if _identity(os.fstat(child)) != _identity(info):
                            _deny("selected private-store directory changed during pin")
                        self.links.append((directory, name, child, _identity(info)))
                        pending.append((child, depth + 1, path + "/" + name))
                    else:
                        self._private_file(info)
                        self.files.append((fd, _identity(info)))
            after = os.fstat(directory)
            if _directory_stamp(after) != _directory_stamp(before):
                _deny("selected private-store directory changed during enumeration")
            self.directories.append((directory, _directory_stamp(after)))

    def require_current(self):
        self._process()
        if self.root_fd is None or _identity(os.stat("/", follow_symlinks=False)) != _identity(os.fstat(self.root_fd)):
            _deny("selected private-store root changed")
        for record in self.records:
            if (record["attempted"] or record["unknown"] or record["identity"] is None
                    or _identity(os.fstat(record["fd"])) != record["identity"]):
                _deny("selected private-store descriptor changed")
            info = os.fstat(record["fd"])
            if stat.S_ISDIR(info.st_mode):
                self._ancestor(info)
        for parent, name, fd, identity in self.links:
            if (_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity
                    or _identity(os.fstat(fd)) != identity):
                _deny("selected private-store namespace changed")
        self._require_inventory_current()
        return frozenset(record["identity"] for record in self.records)

    def _require_inventory_current(self):
        """Membership/leaf check; never a standalone enrollment authority."""
        for fd, stamp in self.directories:
            info = os.fstat(fd)
            self._private_directory(info)
            if _directory_stamp(info) != stamp:
                _deny("selected private-store membership changed")
        for fd, identity in self.files:
            info = os.fstat(fd)
            self._private_file(info)
            if _identity(info) != identity:
                _deny("selected private-store leaf changed")


def install_original_private_store_denial():
    """No arguments: authority comes ONLY from original published selection.

    Call at the original main seam AFTER select_original_record_owner returned;
    its origin exists only after all bootstrap close attempts succeeded.
    No account lookup/config reread/key content read/creation occurs here.
    """
    global _STORE, _FAILURE
    _mac._normal_denial_process()
    with _mac._NORMAL_DENIAL_LOCK:
        try:
            if (_FAILURE or _mac._NORMAL_DENIAL_ACTIVE is not None
                    or _mac._NORMAL_DENIAL_IMPORT_PENDING or _mac._NORMAL_DENIAL_PREPARING
                    or _mac._NORMAL_DENIAL_CALLBACK is not None
                    or (_STORE is None and _mac._NORMAL_DENIAL_SEALED)):
                _deny("original private-store installation is unavailable")
            try:
                from core.startup._journal_initial_origin import (
                    require_initial_journal_origin,
                )
            except ImportError as error:
                _FAILURE = True
                raise _mac.ExistingKeyRefused("original closed-bootstrap origin is not integrated") from error
            _mac._original_process_metadata_scope()
            origin = _selected_origin()
            if origin is None:
                _FAILURE = True
                _deny("original selected private-store origin required")
            registration = require_initial_journal_origin(origin.data_home)
            if _STORE is not None:
                if _STORE.data_home != origin.data_home or _STORE.registration != registration:
                    _FAILURE = True
                    _deny("original private-store selection changed")
                return _STORE.require_current()
            from core.llm.budget_errors import LLMBudgetExceededError
            owner = _SelectedStoreDenial(origin, registration)
            primary = None
            try:
                owner.acquire()
                # Bootstrap is closed. Pin a NEW metadata denial owner for its
                # original fixed registration; models config may live elsewhere.
                _mac._normal_register_configuration_path(
                    lambda: registration, label="original root registration cannot be protected")
                identities = owner.require_current()
                _STORE = owner  # Publish only a fully validated metadata owner.
                return identities
            except BaseException as error:
                _FAILURE = True
                primary = error
            faults = _mac._retire_key_fd_records(owner.records)
            protected = lambda error: (not isinstance(error, Exception)
                                       or isinstance(error, LLMBudgetExceededError))
            selected = (primary if protected(primary) else
                        next((error for error in faults if protected(error)), primary))
            raise selected
        except BaseException:
            _FAILURE = True
            raise


def require_private_store_exclusions():
    """Strict missing/uncertain state sticks denial, never optional absence."""
    global _FAILURE
    _mac._normal_denial_process()
    if _FAILURE:
        _deny("original private-store denial is uncertain")
    try:
        _require_matching_origin()
        if _STORE is None:
            _deny("original private-store denial has not been installed")
        return _STORE.require_current()
    except BaseException:
        _FAILURE = True
        raise  # Same original terminal; no diagnostic hooks or cleanup skipped.


def require_selected_key_path_if_installed(path):
    """Bind shared key IO to original selected store, never caller tuple approval.

    Before original installation this preserves unowned MAC compatibility;
    strict child execution still refuses absent installed store. No protection
    label is granted to that unowned compatibility route.
    """
    if _STORE is None and not _FAILURE:
        if _selected_origin() is not None:
            _deny("original selected private-store denial has not been installed")
        return
    require_private_store_exclusions()
    raw = _normalized_absolute(os.fspath(path))
    if _mac._RetainedPath(raw).parent != _mac._RetainedPath(_STORE.store_path):
        _deny("shared key path differs from original selected private store")
    name = _mac._RetainedPath(raw).name
    identities = {item[1] for item in _STORE.files}
    if not any(parent == _STORE.store_fd and entry == name and identity in identities
               for parent, entry, _fd, identity in _STORE.links):
        _deny("new key publication requires provisioning before store enrollment")


def _selected_origin():
    # Convert ordinary origin failures to the original key refusal family;
    # the budget terminal and BaseException retain their exact identity.
    global _FAILURE
    from core.llm.budget_errors import LLMBudgetExceededError
    try:
        from core.startup._journal_initial_origin import _initial_journal_origin_if_present
        return _initial_journal_origin_if_present()
    except (LLMBudgetExceededError, JournalProtectionRefused):
        _FAILURE = True
        raise
    except Exception as error:
        _FAILURE = True
        raise _mac.ExistingKeyRefused("original store selection is unavailable") from error

    except BaseException:
        _FAILURE = True
        raise


def _require_matching_origin():
    origin = _selected_origin()
    if (_STORE is None or origin is None or origin.data_home != _STORE.data_home
            or origin.registration != _STORE.registration):
        _deny("original selected private-store lifetime is unavailable")
    return origin


def selected_store_launch_exclusions():
    """Original selected invocations must install denial before any launch.

    No selection and no prior installation is legacy compatibility only. It
    does not establish protection for unread or arbitrary credential stores.
    """
    origin = _selected_origin()
    if origin is None and _STORE is None and not _FAILURE:
        return frozenset()
    return require_private_store_exclusions()


def require_selected_key_descriptor_if_installed(fd):
    if _STORE is None and not _FAILURE:
        # An attempted/failed original selection must never become unowned.
        if _selected_origin() is not None:
            _deny("original selected private-store denial has not been installed")
        return False
    require_private_store_exclusions()
    identity = _identity(os.fstat(fd))
    if identity not in {item[1] for item in _STORE.files}:
        _deny("actual key descriptor is outside the enrolled private-store inventory")
    return True  # Fact derived from original enrollment and this actual FD.


def require_original_artifact_directory(path):
    """Refuse DATA destinations in the installed secret inventory pre-mkdir.

    This is a conservative cooperative-namespace preflight, not admission of
    the later opened artifact or a namespace-atomic guarantee. Original
    writers retain their same-FD managed-key exclusion at the actual open.
    Selected output ancestors must be direct directories, never symlinks;
    unknown metadata faults propagate rather than becoming optional absence.
    Unowned callers retain their existing destination behavior.
    """
    if _STORE is None and not _FAILURE and _selected_origin() is None:
        return
    require_private_store_exclusions()
    raw = os.fspath(path)
    if type(raw) is not str or not raw or "\x00" in raw:
        _deny("original artifact directory spelling refused")
    if not os.path.isabs(raw):
        raw = os.path.join(os.getcwd(), raw)
    parts = raw.split("/")
    if len(parts) > 256 or ".." in parts:
        _deny("original artifact ancestry exceeds supported direct path")
    protected = {stamp[0] for _fd, stamp in _STORE.directories}
    current = "/"
    for part in parts:
        if part in ("", "."):
            continue
        current = os.path.join(current, part)
        try:
            info = os.stat(current, follow_symlinks=False)
        except FileNotFoundError:
            # Missing descendants cannot already contain an inventoried
            # inode. All existing parents were checked before this point.
            break
        if not stat.S_ISDIR(info.st_mode):
            _deny("original artifact ancestors must be direct directories")
        if _identity(info) in protected:
            _deny("original artifacts must remain outside the selected private store")
    require_private_store_exclusions()
