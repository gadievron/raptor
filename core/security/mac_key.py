"""Shared load-or-create discipline for per-purpose HMAC key files.

Several integrity surfaces (SAGE row MACs, the LLM response cache, the
scorecard sidecar, review-journal rows, the IRIS spec store, witness
provenance) each mint HMAC-SHA256 tokens under a 32-byte key file in
the per-user XDG data dir. They previously each carried a private copy
of the same read/create loop, and the copies drifted: some tolerated
the benign key-creation race, others mis-flagged the winner's mid-write
key as suspect. This module owns the one hardened discipline; callers
keep their own key path, warning voice, and mint/verify semantics.

The contract
    * Reading an existing key uses fd-fstat discipline: refuse symlinks
      (``O_NOFOLLOW`` at open, fstat on the actually-opened inode),
      non-regular files, foreign owners, and any group/other permission
      bits. A refused key is never used and never replaced — silently
      re-keying would mask tampering.
    * Creation is atomic: 0700 parent dir, ``O_EXCL`` 0600 file, and
      the key bytes are written to completion (a short ``os.write``
      would leave a torn key that every later load refuses). A
      PRE-EXISTING parent directory is held to the file's own posture
      before any key is minted into it — a real directory (not a
      symlink), owned by this euid, no group/other write bits — so a
      foreign-writable ancestor cannot host (and later replace) the
      key path wholesale.
    * The loser of a creation race polls through the winner's write
      window: between the winner's ``O_EXCL`` create and its write the
      file legitimately reads short or empty, so the loser retries for
      a bounded budget and only reports a suspect key once the budget
      is exhausted. No warning fires on the benign race.
    * A wrong-length key observed on the initial read routes on file
      age: freshly-modified content may be a concurrent cold-start's
      winner mid-write, so it takes the create path (and its bounded
      poll); STALE content is a torn/truncated key from a past crash
      and refuses immediately with a wrong-length warning — spinning
      the race budget there would cost the full retry stall (plus a
      misleading race-window message) on every call against a key
      only an operator ``rm`` can heal.

Per-purpose keys are deliberate: both functions take the key *path*
and must never grow a default location or unify key files. Deleting
one subsystem's key is that subsystem's documented reset semantics and
must not reset any other's trust surface. Callers keep their keys
OUTSIDE every LLM-writable and sandbox-readable tree (the per-user XDG
data dir): several sandbox profiles grant children repo-root read, and
a scanned target that could read an in-repo key could mint valid
tokens for forged records.

What a token proves — the inherent bound
    These are symmetric MACs: a verified token proves the record was
    minted by code that could read the key file, nothing stronger.
    Forgery under a VALID key is inherent to the design — any same-uid
    process that can read a subsystem's key mints tokens that
    subsystem will verify, so key confidentiality is the trust anchor
    and compromise of the operator's own account is out of threat
    model. What the keys buy is raising forgery from "edit a
    sandbox-writable artifact" to "exfiltrate a 0600 key outside every
    sandbox-readable tree"; they are provenance relative to the key,
    not unforgeability. Consumer docstrings describing a stamp should
    state this bound rather than imply signature-grade provenance.

``core/sandbox/telemetry_mac.py`` deliberately does NOT consume this
module: its policy quarantines same-uid metadata-tampered keys and
re-keys (recording a tamper marker) instead of refusing forever. Keep
the shared mechanics here aligned with its read/race handling when
editing either.
"""

from __future__ import annotations

import errno
import os
import secrets
import stat
import sys
import threading as _retained_threading
import time
import weakref as _retained_weakref
from functools import partial as _partial
from contextlib import contextmanager as _contextmanager
from contextvars import ContextVar as _ParentContextVar
from types import ModuleType as _OriginalModuleType
from pathlib import Path as _RetainedPath
from typing import TYPE_CHECKING, Final

# One original lexical association exists before registry imports can publish a
# partial module. These are negative identity checks, not scope/read authority.
_ORIGINAL_DESCRIPTOR_CURRENT: _ParentContextVar[object | None] = _ParentContextVar(
    "original_journal_descriptor_scope", default=None)
_ORIGINAL_DESCRIPTOR_MODULE: _OriginalModuleType | None = None
_ORIGINAL_DESCRIPTOR_GETTER: object | None = None

from core.security.file_policy import FilePermissionRefused, validate_file_permissions
from core.security.private_folder import ensure_private_folder, open_folder_remedy
from core.security._retirement_exception import exception_state

if TYPE_CHECKING:
    from typing import NoReturn as NoReturn
    from collections.abc import Callable, Iterator
    from pathlib import Path

class Refused:
    """Sentinel type: a key file EXISTS but is unusable (symlink,
    foreign owner, group/other-readable). Distinct from "absent" — an
    unusable key must never be silently replaced and must never mint
    or verify."""


#: The singleton :class:`Refused` instance returned by
#: :func:`read_existing_key`. Compare with ``is``.
REFUSED: Final[Refused] = Refused()

# Race-loser retry budget: total wait = _RACE_RETRIES * _RACE_RETRY_S.
# Larger tolerates slower winners (loaded hosts, network filesystems)
# but stalls longer on a genuinely torn key that reaches the race
# branch; smaller returns faster there but mis-flags honest slow
# winners as suspect keys. 20 x 10 ms was too short: a cold winner imports
# modules between creating the file and writing it, which took more than
# 800 ms on a loaded host. Both directions are pinned by tests
# (test_mac_key.py: loser tolerance and budget-exhaustion warning).
_RACE_RETRIES = 200
_RACE_RETRY_S = 0.01

# Freshness window for wrong-length content observed on the INITIAL
# read (no O_EXCL loss yet, so no positive evidence of a concurrent
# creator). Within the window the content may be a mid-write file from
# a concurrent cold-start, so the create path (and its bounded poll)
# is taken; beyond it the content is stable torn/truncated and refuses
# immediately. Larger keeps stalling on a genuinely torn key for
# longer after the tear; smaller risks refusing an honest concurrent
# creator on filesystems with coarse mtime granularity (classic NFS
# rounds to 1 s, so anything under ~2 s can mis-age a brand-new file).
# Both directions are pinned by tests (fresh converges, stale refuses
# without a poll).
_FRESH_WINDOW_S = 5.0


def _recently_modified(path: Path) -> bool:
    """Whether *path* was modified within :data:`_FRESH_WINDOW_S`.

    Fails toward "fresh": a vanished or unstatable file routes to the
    create path, which resolves every shape safely — O_EXCL either
    wins on the vanished file or loses into the bounded poll.

    Mtime skew is bounded in BOTH directions: a slightly-future mtime
    (NFS / clock skew inside the window) still reads fresh so a
    racing peer's mid-write isn't misdiagnosed, but a FAR-future
    mtime cannot be a peer writing "just now" on this clock — treat
    it stale so a torn key with corrupt timestamps refuses loudly
    (operator-visible warning) instead of re-entering the race poll
    on every call forever.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return abs(time.time() - st.st_mtime) < _FRESH_WINDOW_S


@_contextmanager
def _owned_key_fd(fd: int) -> Iterator[int]:
    """Close a key descriptor once, retaining an active operation error."""
    failed = False
    try:
        yield fd
    except BaseException:
        failed = True
        raise
    finally:
        try:
            os.close(fd)
        except BaseException:
            if not failed:
                raise


def _serialize_normal_key_operation(execute, *, creates=False):
    """Keep key FD acquisition/publication apart from launches that lack it.

    A registered key is already excluded from every live child, so it may be
    used beside them. A new one needs all launches finished: beside a live one
    it refuses before touching the key, and nothing becomes uncertain.
    """
    from functools import wraps

    @wraps(execute)
    def serialized(*args, **kwargs):
        global _NORMAL_DENIAL_FAILURE
        if sys.platform != "linux":
            return execute(*args, **kwargs)  # Ordinary unowned platform compatibility.
        _normal_denial_process()
        subject = args[0] if args else kwargs.get("path")
        path = getattr(subject, "_path", subject)
        with _NORMAL_DENIAL_LOCK:
            if _own_normal_launch() is not None or _NORMAL_DENIAL_IMPORT_PENDING:
                _NORMAL_DENIAL_FAILURE = True
                raise ExistingKeyRefused("key operation during protected child lifetime")
            if _NORMAL_DENIAL_ACTIVE is not None and _key_path_is_new(path, creates):
                # Waiting could not help: a launch has sealed this process, and only
                # the custody, which holds the lock, may add a key after that.
                _refuse_new_key_beside_launch()
            if _NORMAL_DENIAL_SEALED and _NORMAL_DENIAL_FAILURE:
                raise ExistingKeyRefused("sealed key publication is uncertain")
            return execute(*args, **kwargs)
    return serialized


def _refuse_new_key_beside_launch():
    """Refuse at once and mark nothing. A later try cannot help in either case.

    The caller holds the lock, so no launch begins or ends meanwhile.
    """
    from core.security import _normal_launch_retirement as retirement
    if _NORMAL_DENIAL_FAILURE or retirement._history_is_lost():
        raise ExistingKeyRefused("new key identity requires verified child retirement")
    raise NewKeyBusyRefused()


def _key_path_is_new(path, creates):
    """Whether using this path would register an object no child excludes yet.

    The caller holds the lock. Metadata only, and never an approval: the
    registration checks the opened object itself.
    """
    try:
        identity = _retained_fd_identity(os.stat(path, follow_symlinks=False))
    except FileNotFoundError:
        return creates  # A plain read finds no key and registers nothing.
    except (OSError, TypeError, ValueError):
        return True
    if identity in _NORMAL_DENIAL_RECORDS:
        return False
    from core.security._private_key_store import selected_store_launch_exclusions
    return identity not in selected_store_launch_exclusions()


@_contextmanager
def _launches_finished():
    """Hold the lock with no launch live, or refuse with nothing changed."""
    from core.sandbox.errors import SandboxBusyError
    from core.security._launch_turn import alone
    turn = alone(_NORMAL_DENIAL_LOCK, _NORMAL_LIVE_LAUNCHES.values)
    try:
        turn.__enter__()
    except SandboxBusyError as error:
        raise ExistingKeyRefused(f"new key registration {error}") from error
    try:
        yield
    finally:
        turn.__exit__(None, None, None)


def _serialize_retained_acquisition(execute):
    from functools import wraps
    serialized = _serialize_normal_key_operation(execute)

    @wraps(execute)
    def acquire(self, *args, **kwargs):
        # Foreign process/thread calls refuse before a potentially held lock.
        _RetainedExistingKey._owner(self)
        from core.security._private_key_store import require_selected_key_path_if_installed
        require_selected_key_path_if_installed(self._path)
        return serialized(self, *args, **kwargs)
    return acquire


def _legacy_read_existing_key(
    path: Path,
    *,
    key_len: int,
    warn: Callable[[Path, str, str], None],
) -> bytes | Refused | None:
    """Read an EXISTING key with fd-fstat discipline.

    Returns the key bytes (possibly short/over-length — the caller
    length-checks), ``None`` when the file is absent, or :data:`REFUSED`
    when the file exists but is unusable. Refuses symlinks
    (``O_NOFOLLOW`` at open, fstat on the actually-opened inode),
    non-regular files, foreign owners, and any group/other permission
    bits — an exposed or substituted key would let anyone mint valid
    tokens. Creation (``O_EXCL`` + 0600) needs no such check; this
    guard covers only the read-existing branch.
    """
    try:
        # Keep metadata reads inside the key's ownership/error-policy guard.
        # Nonblocking open lets that guard reject a FIFO before any read.
        fd = os.open(
            str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        # ELOOP: symlink at the key path. Other OSErrors are equally
        # unusable — never fall back to a follow-the-link read.
        warn(
            path, f"open refused ({exc})",
            "if the key is a symlink, remove it and investigate how it "
            "got there; a fresh key is created on the next stamp",
        )
        return REFUSED
    with _owned_key_fd(fd):
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                warn(
                    path, "not a regular file",
                    "remove the object at that path and investigate",
                )
                return REFUSED
            try:
                validate_file_permissions(st, owner_uid=os.geteuid(), forbidden_mode_bits=0o077)
            except FilePermissionRefused as refusal:
                if refusal.reason == "owner":
                    warn(
                        path,
                        f"owned by uid={st.st_uid}, expected uid={os.geteuid()}",
                        "investigate the foreign-owned key; restore your own "
                        "0600 key file",
                    )
                else:
                    warn(
                        path,
                        f"mode {stat.S_IMODE(st.st_mode):04o} grants group/other "
                        "access",
                        f"chmod 600 {path}",
                    )
                return REFUSED
            # A single os.read may return fewer bytes than requested
            # (network filesystems); a short read would land a healthy key
            # in the wrong-length refusal, so loop to EOF. The cap stays at
            # key_len * 4 — genuinely oversized files still fail-close in
            # the caller's length check.
            _normal_register_consumed_key(path, fd)
            chunks: list[bytes] = []
            remaining = key_len * 4
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)
        except OSError:
            return None



def _register_created_key(path, fd):
    """Register a key file this call just created; remove it if refused.

    Registration comes before any key byte is written, so a refused creation
    is an empty file, which every later run would refuse as a bad key. Only
    that file may go: still empty, and still the object behind *fd*. Anything
    else at *path*, including an empty key from an earlier run, stays for the
    operator. The refusal itself is raised unchanged.
    """
    try:
        _normal_register_consumed_key(path, fd)
    except BaseException as refusal:
        try:
            created = os.fstat(fd)
            current = os.stat(path, follow_symlinks=False)
            if (created.st_size == 0
                    and _retained_fd_identity(created) == _retained_fd_identity(current)):
                os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as error:
            refusal.add_note(f"the empty key file at {path} could not be removed: {error}")
        raise


def _legacy_load_or_create_key(
    path: Path,
    *,
    key_len: int,
    warn: Callable[[Path, str, str], None],
    read_existing: Callable[[Path], bytes | Refused | None] | None = None,
    recreate_hint: str = "a fresh key is created on the next stamp",
) -> bytes | None:
    """Read the key at *path*, lazily creating it (0700 dir, 0600 file,
    ``O_EXCL``) if absent.

    Returns ``None`` when a key file exists but is unusable (refused
    metadata, wrong length) — the suspect key is never used, never
    replaced, and the caller refuses to mint/verify. ``OSError`` from
    key creation (e.g. an unwritable data dir) propagates; callers'
    ``key_usable()`` wrappers historically catch it.

    *read_existing* overrides the read step (default:
    :func:`read_existing_key` with the same *key_len*/*warn*) — the
    seam consumers route through their module-level ``_read_existing_key``
    so tests can script read sequences. *recreate_hint* is the
    "how a fresh key appears" clause of the remedy text (e.g.
    "a fresh key is created on the next store").
    """

    def _read(p: Path) -> bytes | Refused | None:
        if read_existing is not None:
            return _normal_call_original_reader(p, read_existing)
        return read_existing_key(p, key_len=key_len, warn=warn)

    data = _read(path)
    if isinstance(data, Refused):
        return None
    if isinstance(data, bytes):
        if len(data) == key_len:
            return data
        if not _recently_modified(path):
            # STALE wrong-length content (torn write from ENOSPC or a
            # kill between a past creator's O_EXCL create and its
            # write): refuse immediately. Routing it through the create
            # path would spin the full race-retry budget — and emit a
            # race-window diagnosis — on every call against a key only
            # an operator rm can heal.
            warn(
                path,
                f"wrong length ({len(data)} bytes, expected {key_len})",
                f"remove the suspect key and investigate; {recreate_hint}",
            )
            return None
        # FRESH wrong-length content can be a concurrent cold-start's
        # winner mid-write (its O_EXCL create landed; its key bytes
        # haven't). Fall through to the creation attempt: losing the
        # O_EXCL race routes into the bounded poll below, which reads
        # the winner's completed key with no suspect-key warning. A
        # genuinely torn FRESH key exhausts that poll and refuses with
        # the same wrong-length warning (and refuses without the poll
        # once it ages past the window).

    ensure_private_folder(path.parent)
    # A PRE-EXISTING leaf directory is accepted here with no owner or
    # mode check. The key FILE defends its own content (O_EXCL 0600
    # create, O_NOFOLLOW + fstat read), but a foreign-owned or
    # group/other-WRITABLE parent lets another uid delete the key file
    # and re-plant the path wholesale — so hold the leaf directory to
    # the posture the read path enforces on the file: a real directory
    # (an lstat'd symlink leaf refuses — a link retargets the key path
    # silently), owned by this euid, with no group/other write bits.
    # Group/other READ stays legal: listing the directory leaks no key
    # bytes, and refusing it would break shared data-home layouts the
    # file policy already tolerates.
    parent_st = os.lstat(path.parent)
    if not stat.S_ISDIR(parent_st.st_mode):
        warn(
            path,
            "key directory is not a directory "
            f"({stat.filemode(parent_st.st_mode)})",
            f"remove the object at {path.parent} and investigate; "
            f"{recreate_hint}",
        )
        return None
    try:
        validate_file_permissions(
            parent_st,
            owner_uid=os.geteuid(),
            forbidden_mode_bits=stat.S_IWGRP | stat.S_IWOTH,
        )
    except FilePermissionRefused as refusal:
        if refusal.reason == "owner":
            warn(
                path,
                f"key directory owned by uid={parent_st.st_uid}, "
                f"expected uid={os.geteuid()}",
                "investigate the foreign-owned directory; restore a "
                f"0700 directory you own at {path.parent}",
            )
        else:
            warn(
                path,
                "key directory mode "
                f"{stat.S_IMODE(parent_st.st_mode):04o} grants "
                "group/other write",
                f"chmod 700 {path.parent}",
            )
        return None
    key = secrets.token_bytes(key_len)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Lost the creation race — re-read the winner's key (an
        # attacker pre-placing a symlink also lands here: O_EXCL
        # refuses to create through one, and the re-read refuses it).
        # A short or empty read is a TRANSIENT race shape too: the
        # winner has O_EXCL-created the file but not yet written the
        # key bytes, so keep polling alongside the vanished-file case
        # and only report a suspect key once the retries are exhausted.
        raced: bytes | Refused | None = None
        for _ in range(_RACE_RETRIES):
            raced = _read(path)
            if isinstance(raced, Refused):
                return None
            if isinstance(raced, bytes) and len(raced) == key_len:
                return raced
            time.sleep(_RACE_RETRY_S)
        if isinstance(raced, bytes):
            warn(
                path,
                f"wrong length ({len(raced)} bytes, expected {key_len})",
                f"remove the suspect key and investigate; {recreate_hint}",
            )
        return None
    with _owned_key_fd(fd):
        _register_created_key(path, fd)
        # Write to completion: os.write may legally write fewer bytes
        # than asked, and an unchecked short write would leave a torn
        # key that every later load refuses until an operator rm.
        view = memoryview(key)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    return key


# Explicit existing-only custody. These observations are NOT an issuer,
# writer-exclusion primitive, immutable-file guarantee or migration authority.
# A trusted caller must separately exclude hostile mutation for its lifetime.
class ExistingKeyRefused(RuntimeError):
    """Existing-only custody is absent, changed, unsupported or uncertain."""


class NewKeyBusyRefused(ExistingKeyRefused):
    """A key that only loads before the first launch was asked for beside one.

    Nothing was opened, created or marked: later launches go on. No later try in
    this process can succeed. An uncertain history, a failed state and the
    launch's own thread never raise it.
    """

    def __init__(self):
        super().__init__(
            "this key can only be loaded before the first sandboxed command, and one is "
            "running; no later try in this process can succeed. Start RAPTOR again to use it")


_RETAINED_SEAL = object()
_RETAINED_KEYS: _retained_weakref.WeakSet = _retained_weakref.WeakSet()


def _retained_fd_identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _retained_file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class _RetainedExistingKey:
    """Original owned descriptors and private material; never public DATA.

    Revalidation samples path/object/content before and after use. Mutation
    restored between observations, hostile in-process descriptor reuse to the
    same object, and privileged metadata forgery are not excluded by this API.
    An unsupported platform or unknown descriptor identity is refused, never
    repaired. Python-private material is not cryptographically non-exportable.
    """

    def __init__(self, seal, path, key_len, *, descriptor_scope=None):
        if seal is not _RETAINED_SEAL:
            raise ExistingKeyRefused("original existing-key construction required")
        _require_explicit_original_descriptor_scope(descriptor_scope)
        self._path = path
        self._key_len = key_len
        self._pid = os.getpid()
        self._thread = _retained_threading.get_ident()
        self._uid = os.geteuid()
        self._state = "new"
        self._failure = None
        self._records = []
        self._links = []
        self._material = None
        self._stamp = None
        self._key_fd = None
        self._parent_fd = None

        self._descriptor_scope = descriptor_scope
        if descriptor_scope is not None:
            from core.security._journal_child_descriptors import DescriptorScope
            if type(descriptor_scope) is not DescriptorScope:
                raise ExistingKeyRefused("original descriptor scope required")
            descriptor_scope.require_active()
            descriptor_scope.bind_child_invalidator(self._invalidate_child_reference)

    def __repr__(self):
        return "<original retained existing-key custody>"

    def _fail(self, error):  # type: (BaseException) -> NoReturn
        if self._failure is None:
            self._failure = error
        self._state = "faulted"
        raise self._failure

    def _owner(self):
        if (type(self) is not _RetainedExistingKey or self not in _RETAINED_KEYS
                or os.getpid() != self._pid
                or _retained_threading.get_ident() != self._thread
                or os.geteuid() != self._uid):
            raise ExistingKeyRefused("original key process/thread custody unavailable")

    def _invalidate_child_reference(self):
        if os.getpid() == self._pid:
            raise ExistingKeyRefused("fork-child invalidation required")
        self._state = "inherited-child"
        self._material = None  # Reference retirement, not memory zeroization.
        self._key_fd = self._parent_fd = None
        for record in self._records:
            record["attempted"] = True
        _RETAINED_KEYS.discard(self)


    def _open_owned(self, name, flags, *, directory_fd=None):
        # Reserve bookkeeping before allocation; positive identities transfer
        # only after capture. No raw FD fallback for tracked allocation faults.
        record = {"fd": None, "identity": None, "attempted": True,
                  "unknown": False, "retirement_fault": None, "child_token": None}
        self._records.append(record)
        fd = None
        child = None
        try:
            if self._descriptor_scope is None:
                fd = os.open(name, flags, dir_fd=directory_fd)
            else:
                child = self._descriptor_scope.open(
                    name, flags, dir_fd=directory_fd, opener=os.open)
                self._descriptor_scope._record(child)
                fd = child.fd
            record["fd"] = fd
            record["child_token"] = child
            record["identity"] = _retained_fd_identity(os.fstat(fd))
        except BaseException:
            if fd is not None:
                try:
                    if child is None:
                        os.close(fd)
                    else:
                        child.scope.close(child)  # Still allocator-owned.
                except BaseException as fault:
                    record["unknown"] = True
                    record["retirement_fault"] = fault
            raise
        record["attempted"] = False
        if child is not None:
            try:
                child.scope.adopt(child)
            except BaseException:
                if not child.adopted:
                    record["attempted"] = True  # Allocator keeps close duty.
                raise
        return fd

    def _read_exact(self):
        _normal_require_retained_key_descriptor(self._path, self._key_fd)
        chunks = []
        offset = 0
        while offset <= self._key_len:
            value = os.pread(self._key_fd, self._key_len + 1 - offset, offset)
            if not value:
                break
            chunks.append(value)
            offset += len(value)
        material = b"".join(chunks)
        if len(material) != self._key_len:
            raise ExistingKeyRefused("existing key length refused")
        return material

    def _check_file(self):
        info = os.fstat(self._key_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self._uid
                or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1
                or info.st_size != self._key_len):
            raise ExistingKeyRefused("existing key metadata refused")
        return _retained_file_stamp(info)

    def _check_names(self):
        root = self._records[0]
        if _retained_fd_identity(os.stat("/", follow_symlinks=False)) != root["identity"]:
            raise ExistingKeyRefused("existing key root namespace changed")
        for parent, name, fd, identity in self._links:
            actual = os.fstat(fd)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (_retained_fd_identity(actual) != identity
                    or _retained_fd_identity(named) != identity):
                raise ExistingKeyRefused("existing key path association changed")
        parent = os.fstat(self._parent_fd)
        if parent.st_uid != self._uid or stat.S_IMODE(parent.st_mode) & 0o077:
            raise ExistingKeyRefused("existing key private parent changed")

    @_serialize_retained_acquisition
    def acquire(self) -> object:
        """Acquire once; caller already owns this object for failure cleanup."""
        try:
            self._owner()
            if self._state != "new":
                raise ExistingKeyRefused("existing key acquisition cannot repeat")
            self._state = "acquiring"
            needed = ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK", "pread")
            if os.name != "posix" or any(not hasattr(os, name) for name in needed):
                raise ExistingKeyRefused("retained existing-key platform unsupported")
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            parent = self._open_owned("/", flags)
            parts = self._path.parts[1:]
            for name in parts[:-1]:
                fd = self._open_owned(name, flags, directory_fd=parent)
                identity = _retained_fd_identity(os.fstat(fd))
                self._links.append((parent, name, fd, identity))
                parent = fd
            info = os.fstat(parent)
            if info.st_uid != self._uid or stat.S_IMODE(info.st_mode) & 0o077:
                raise ExistingKeyRefused(
                    "existing key private parent refused: "
                    + open_folder_remedy(self._path.parent, info))
            self._parent_fd = parent
            self._key_fd = self._open_owned(
                parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                directory_fd=parent)
            identity = _retained_fd_identity(os.fstat(self._key_fd))
            self._links.append((parent, parts[-1], self._key_fd, identity))
            before = self._check_file()
            material = self._read_exact()
            self._check_names()
            if self._check_file() != before:
                raise ExistingKeyRefused("existing key changed during acquisition")
            self._stamp = before
            self._material = material
            self._state = "active"
            return None
        except BaseException as error:
            self._fail(error)

    def require_current(self) -> object:
        try:
            self._owner()
            if self._descriptor_scope is not None:
                self._descriptor_scope.require_active()
            if self._failure is not None:
                raise self._failure
            if self._state != "active":
                raise ExistingKeyRefused("existing key custody is not active")
            self._check_names()
            if self._check_file() != self._stamp:
                raise ExistingKeyRefused("existing key metadata changed")
            material = self._read_exact()
            if (not secrets.compare_digest(material, self._material)
                    or self._check_file() != self._stamp):
                raise ExistingKeyRefused("existing key content changed")
            self._check_names()
            return None
        except BaseException as error:
            self._fail(error)

    def _verification_material(self):
        if self.require_current() is not None:
            self._fail(ExistingKeyRefused("invalid original key acknowledgement"))
        return self._material

    def close_owned(self):
        """Attempt every known owned close once; expose actual cleanup faults.

        A fresh unreturned fd is retired by _open_owned before escape if
        metadata capture fails. Validated/adopted identity uncertainty still
        refuses takeover; no destructor or later retry repairs uncertainty.
        """
        self._owner()
        if self._descriptor_scope is not None:
            self._descriptor_scope.require_cleanup_owner()
        errors = []
        for record in reversed(self._records):
            if record["attempted"]:
                fault = record.get("retirement_fault")
                if fault is not None:
                    errors.append(fault)
                    record["retirement_fault"] = None
                continue
            record["attempted"] = True
            child = record.get("child_token")
            try:
                if child is not None:
                    child.scope.begin_original_close(child)
                if (record["identity"] is None
                        or _retained_fd_identity(os.fstat(record["fd"])) != record["identity"]):
                    raise ExistingKeyRefused("owned key descriptor identity unknown")
                acknowledgement = os.close(record["fd"])
                if child is not None:
                    if acknowledgement is not None:
                        raise ExistingKeyRefused("original key close acknowledgement refused")
                    child.scope.finish_original_close(child)
            except BaseException as error:
                record["unknown"] = True
                errors.append(error)
                if child is not None and child.state == "closing":
                    try:
                        child.scope.finish_original_close(child, error=error)
                    except BaseException as marker_error:
                        errors.append(marker_error)
        self._state = "closed"
        self._material = None  # Does not promise Python buffer zeroization.
        _RETAINED_KEYS.discard(self)
        return errors


def prepare_existing_key(path: Path, *, key_len: int, descriptor_scope=None):
    """Prepare original mechanical custody, NOT an issuer or exclusion grant.

    This preparation does no key IO. The owning journal context must retain
    the object before acquire(), then reconcile all cleanup faults itself.
    Only explicit absolute paths without lexical traversal are supported.
    """
    raw = os.fspath(path)
    if (type(raw) is not str or not raw.startswith("/") or raw == "/"
            or any(part in ("", ".", "..") for part in raw.split("/")[1:])
            or type(key_len) is not int or not 1 <= key_len <= 4096):
        raise ExistingKeyRefused("explicit existing key path/length required")
    value = (_RetainedExistingKey(_RETAINED_SEAL, _RetainedPath(raw), key_len)
             if descriptor_scope is None else _RetainedExistingKey(
                 _RETAINED_SEAL, _RetainedPath(raw), key_len, descriptor_scope=descriptor_scope))
    _RETAINED_KEYS.add(value)
    return value


def is_original_existing_key(value) -> bool:
    """Implementation provenance only; never original-owner authentication."""
    return type(value) is _RetainedExistingKey and value in _RETAINED_KEYS


@_contextmanager
def _strict_owned_key_fd(fd: int, *, terminal_type=None, child_token=None) -> Iterator[int]:
    """Close once; strict callers supply their original protected type.

    None retains the legacy primary-before-close policy. A supplied class
    belongs to the original caller, never request/config DATA; generic key
    mechanics do not import provider/budget modules while holding a key FD.
    """
    primary = None
    faults = []
    try:
        try:
            if child_token is not None:
                child_token.scope.adopt(child_token)
            yield fd
        except BaseException as error:
            primary = error
    finally:
        try:
            if child_token is not None:
                child_token.scope.begin_original_close(child_token)
            close_fd: Callable[[int], object] = os.close
            ack = close_fd(fd)
            if child_token is not None:
                if ack is not None:
                    raise ExistingKeyRefused("original key close acknowledgement refused")
                child_token.scope.finish_original_close(child_token)
        except BaseException as error:
            faults.append(error)
            if child_token is not None and child_token.state == "closing":
                try:
                    child_token.scope.finish_original_close(child_token, error=error)
                except BaseException as marker_error:
                    faults.append(marker_error)
    # Metadata cannot interrupt this resource's single retirement attempt.
    primary_state = exception_state(primary) if primary is not None else None
    fault_states = [exception_state(error) for error in faults]
    selected = primary_state or (fault_states[0] if fault_states else None)
    if terminal_type is not None:
        def protected(error):
            return not isinstance(error, Exception) or isinstance(error, terminal_type)
        if primary_state is None or not protected(primary_state[0]):
            selected = next((item for item in fault_states if protected(item[0])), selected)
    if selected is not None:
        if primary_state is not None and selected[0] is primary_state[0]:
            raise BaseException.with_traceback(selected[0], selected[1])
        raise BaseException.with_traceback(selected[0], selected[1]) from (primary_state[0] if primary_state else None)


def _strict_read_existing_key(
    path: Path,
    *,
    key_len: int,
    warn: Callable[[Path, str, str], None],
    terminal_type=None,
    strict_io: bool = False,
    probe_absence: bool = False,
    descriptor_scope=None,
    require_single_link: bool = False,
) -> bytes | Refused | None:
    """Read an EXISTING key with fd-fstat discipline.

    Returns the key bytes (possibly short/over-length — the caller
    length-checks), ``None`` when the file is absent, or :data:`REFUSED`
    when the file exists but is unusable. Refuses symlinks
    (``O_NOFOLLOW`` at open, fstat on the actually-opened inode),
    non-regular files, foreign owners, and any group/other permission
    bits — an exposed or substituted key would let anyone mint valid
    tokens. Creation (``O_EXCL`` + 0600) needs no such check; this
    guard covers only the read-existing branch. strict_io preserves original
    open/read OSError instances (except genuine absence), rather than invoking
    the legacy best-effort absence/race handling. It grants no caller authority.
    """
    if type(strict_io) is not bool:
        raise ValueError("strict_io must be a bool")
    if type(require_single_link) is not bool:
        raise ValueError("require_single_link must be a bool")
    if type(probe_absence) is not bool:
        raise ValueError("probe_absence must be a bool")
    if probe_absence:
        # Original selected writer invokes this only AFTER its material
        # flock. Absence is a no-FD metadata result, never permission to trust
        # another root; actual later nofollow FD validation remains required.
        try:
            os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            return None
    try:
        # Keep metadata reads inside the key's ownership/error-policy guard.
        # Nonblocking open lets that guard reject a FIFO before any read.
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        if descriptor_scope is None:
            child = None
            fd = os.open(str(path), flags)
        else:
            child = descriptor_scope.open(str(path), flags, opener=os.open)
            descriptor_scope._record(child)  # invalid tracked return cannot downgrade
            fd = child.fd
    except FileNotFoundError:
        if probe_absence:
            # The no-FD probe observed presence. Unexpected namespace loss
            # at allocation refuses; it cannot authorize creation/rekey.
            raise
        return None
    except OSError as exc:
        if strict_io:
            raise
        # ELOOP: symlink at the key path. Other OSErrors are equally
        # unusable — never fall back to a follow-the-link read.
        warn(
            path, f"open refused ({exc})",
            "if the key is a symlink, remove it and investigate how it "
            "got there; a fresh key is created on the next stamp",
        )
        return REFUSED
    owner_options = {} if terminal_type is None else {"terminal_type": terminal_type}
    if child is not None:
        owner_options["child_token"] = child
    with _strict_owned_key_fd(fd, **owner_options):
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                warn(
                    path, "not a regular file",
                    "remove the object at that path and investigate",
                )
                return REFUSED
            try:
                validate_file_permissions(
                    st, owner_uid=os.geteuid(), forbidden_mode_bits=0o077,
                    require_single_link=require_single_link)
            except FilePermissionRefused as refusal:
                if refusal.reason == "owner":
                    warn(
                        path,
                        f"owned by uid={st.st_uid}, expected uid={os.geteuid()}",
                        "investigate the foreign-owned key; restore your own "
                        "0600 key file",
                    )
                elif refusal.reason == "links":
                    warn(path, "key has multiple links",
                         "investigate and remove untrusted aliases; no automatic replacement")
                else:
                    warn(
                        path,
                        f"mode {stat.S_IMODE(st.st_mode):04o} grants group/other "
                        "access",
                        f"chmod 600 {path}",
                    )
                return REFUSED
            # A single os.read may return fewer bytes than requested
            # (network filesystems); a short read would land a healthy key
            # in the wrong-length refusal, so loop to EOF. The cap stays at
            # key_len * 4 — genuinely oversized files still fail-close in
            # the caller's length check.
            _normal_register_consumed_key(path, fd)
            chunks: list[bytes] = []
            remaining = key_len * 4
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)
        except OSError:
            if strict_io:
                raise
            return None


def _strict_load_or_create_key(
    path: Path,
    *,
    key_len: int,
    warn: Callable[[Path, str, str], None],
    read_existing: Callable[[Path], bytes | Refused | None] | None = None,
    recreate_hint: str = "a fresh key is created on the next stamp",
    terminal_type=None,
    cooperative_material: bool = False,
    descriptor_scope=None,
) -> bytes | None:
    """Read the key at *path*, lazily creating it (0700 dir, 0600 file,
    ``O_EXCL``) if absent.

    Returns ``None`` when a key file exists but is unusable (refused
    metadata, wrong length) — the suspect key is never used, never
    replaced, and the caller refuses to mint/verify. ``OSError`` from
    key creation (e.g. an unwritable data dir) propagates; callers'
    ``key_usable()`` wrappers historically catch it.

    *read_existing* overrides the read step (default:
    :func:`read_existing_key` with the same *key_len*/*warn*) — the
    seam consumers route through their module-level ``_read_existing_key``
    so tests can script read sequences. *recreate_hint* is the
    "how a fresh key appears" clause of the remedy text (e.g.
    "a fresh key is created on the next store").
    """

    if type(cooperative_material) is not bool:
        raise ValueError("cooperative_material must be a bool")

    def _read(p: Path) -> bytes | Refused | None:
        if read_existing is not None:
            # A selected original caller must supply its strict same-key
            # callback; arbitrary caller callbacks confer no IO authority.
            return _normal_call_original_reader(p, read_existing)
        if cooperative_material:
            return read_existing_key(
                p, key_len=key_len, warn=warn, terminal_type=terminal_type,
                strict_io=True, probe_absence=True,
                descriptor_scope=descriptor_scope, require_single_link=True)
        if descriptor_scope is not None:
            return read_existing_key(p, key_len=key_len, warn=warn,
                                     terminal_type=terminal_type, descriptor_scope=descriptor_scope)
        if terminal_type is None:
            return read_existing_key(p, key_len=key_len, warn=warn)
        return read_existing_key(p, key_len=key_len, warn=warn, terminal_type=terminal_type)

    data = _read(path)
    if isinstance(data, Refused):
        return None
    if isinstance(data, bytes):
        if len(data) == key_len:
            return data
        if cooperative_material:
            warn(path, "existing key length refused under material custody",
                 "investigate the existing key; no automatic replacement")
            return None
        if not _recently_modified(path):
            # STALE wrong-length content (torn write from ENOSPC or a
            # kill between a past creator's O_EXCL create and its
            # write): refuse immediately. Routing it through the create
            # path would spin the full race-retry budget — and emit a
            # race-window diagnosis — on every call against a key only
            # an operator rm can heal.
            warn(
                path,
                f"wrong length ({len(data)} bytes, expected {key_len})",
                f"remove the suspect key and investigate; {recreate_hint}",
            )
            return None
        # FRESH wrong-length content can be a concurrent cold-start's
        # winner mid-write (its O_EXCL create landed; its key bytes
        # haven't). Fall through to the creation attempt: losing the
        # O_EXCL race routes into the bounded poll below, which reads
        # the winner's completed key with no suspect-key warning. A
        # genuinely torn FRESH key exhausts that poll and refuses with
        # the same wrong-length warning (and refuses without the poll
        # once it ages past the window).

    ensure_private_folder(path.parent)
    # A PRE-EXISTING leaf directory is accepted here with no owner or
    # mode check. The key FILE defends its own content (O_EXCL 0600
    # create, O_NOFOLLOW + fstat read), but a foreign-owned or
    # group/other-WRITABLE parent lets another uid delete the key file
    # and re-plant the path wholesale — so hold the leaf directory to
    # the posture the read path enforces on the file: a real directory
    # (an lstat'd symlink leaf refuses — a link retargets the key path
    # silently), owned by this euid, with no group/other write bits.
    # Group/other READ stays legal: listing the directory leaks no key
    # bytes, and refusing it would break shared data-home layouts the
    # file policy already tolerates.
    parent_st = os.lstat(path.parent)
    if not stat.S_ISDIR(parent_st.st_mode):
        warn(
            path,
            "key directory is not a directory "
            f"({stat.filemode(parent_st.st_mode)})",
            f"remove the object at {path.parent} and investigate; "
            f"{recreate_hint}",
        )
        return None
    try:
        validate_file_permissions(
            parent_st,
            owner_uid=os.geteuid(),
            forbidden_mode_bits=stat.S_IWGRP | stat.S_IWOTH,
        )
    except FilePermissionRefused as refusal:
        if refusal.reason == "owner":
            warn(
                path,
                f"key directory owned by uid={parent_st.st_uid}, "
                f"expected uid={os.geteuid()}",
                "investigate the foreign-owned directory; restore a "
                f"0700 directory you own at {path.parent}",
            )
        else:
            warn(
                path,
                "key directory mode "
                f"{stat.S_IMODE(parent_st.st_mode):04o} grants "
                "group/other write",
                f"chmod 700 {path.parent}",
            )
        return None
    key = secrets.token_bytes(key_len)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if descriptor_scope is None:
            child = None
            fd = os.open(path, flags, 0o600)
        else:
            child = descriptor_scope.open(path, flags, 0o600, opener=os.open)
            descriptor_scope._record(child)
            fd = child.fd
    except FileExistsError:
        if cooperative_material:
            # Original selected caller holds material custody. A creator
            # loser is unexpected namespace/epoch interference, not a
            # permission to poll/adopt/rekey under a different observation.
            raise
        # Lost the creation race — re-read the winner's key (an
        # attacker pre-placing a symlink also lands here: O_EXCL
        # refuses to create through one, and the re-read refuses it).
        # A short or empty read is a TRANSIENT race shape too: the
        # winner has O_EXCL-created the file but not yet written the
        # key bytes, so keep polling alongside the vanished-file case
        # and only report a suspect key once the retries are exhausted.
        raced: bytes | Refused | None = None
        for _ in range(_RACE_RETRIES):
            raced = _read(path)
            if isinstance(raced, Refused):
                return None
            if isinstance(raced, bytes) and len(raced) == key_len:
                return raced
            time.sleep(_RACE_RETRY_S)
        if isinstance(raced, bytes):
            warn(
                path,
                f"wrong length ({len(raced)} bytes, expected {key_len})",
                f"remove the suspect key and investigate; {recreate_hint}",
            )
        return None
    owner_options = {} if terminal_type is None else {"terminal_type": terminal_type}
    if child is not None:
        owner_options["child_token"] = child
    with _strict_owned_key_fd(fd, **owner_options):
        _register_created_key(path, fd)
        # Write to completion: os.write may legally write fewer bytes
        # than asked, and an unchecked short write would leave a torn
        # key that every later load refuses until an operator rm.
        view = memoryview(key)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("key material write made no progress")
            view = view[written:]
    return key



@_serialize_normal_key_operation
def read_existing_key(path: Path, *, key_len: int,
                      warn: Callable[[Path, str, str], None], terminal_type=None,
                      strict_io: bool = False, probe_absence: bool = False,
                      descriptor_scope=None, require_single_link: bool = False) -> bytes | Refused | None:
    """Keep default ordinary mechanics; explicit owner options select strict IO.

    New options are mechanical policy inputs, not root/caller authority. Only
    the original selected material scope supplies its protected exception type
    and descriptor scope. These helpers grant no execution or IO admission.
    """
    from core.security._private_key_store import require_selected_key_path_if_installed
    require_selected_key_path_if_installed(path)
    _require_explicit_original_descriptor_scope(descriptor_scope)
    if (terminal_type is None and strict_io is False and probe_absence is False
            and descriptor_scope is None and require_single_link is False):
        result = _legacy_read_existing_key(path, key_len=key_len, warn=warn)
        _normal_note_original_reader_result(path, result)
        return result
    result = _strict_read_existing_key(
        path, key_len=key_len, warn=warn, terminal_type=terminal_type,
        strict_io=strict_io, probe_absence=probe_absence,
        descriptor_scope=descriptor_scope, require_single_link=require_single_link)
    _normal_note_original_reader_result(path, result)
    return result


@_partial(_serialize_normal_key_operation, creates=True)
def load_or_create_key(path: Path, *, key_len: int,
                       warn: Callable[[Path, str, str], None],
                       read_existing: Callable[[Path], bytes | Refused | None] | None = None,
                       recreate_hint: str = "a fresh key is created on the next stamp",
                       terminal_type=None, cooperative_material: bool = False,
                       descriptor_scope=None) -> bytes | None:
    """Default original creator unchanged; explicit owner options join custody.

    Sidecar/selected-root participation belongs to the original journal caller,
    never to these shared per-purpose key mechanics or caller-supplied DATA.
    """
    from core.security._private_key_store import require_selected_key_path_if_installed
    require_selected_key_path_if_installed(path)
    _require_explicit_original_descriptor_scope(descriptor_scope)
    if (terminal_type is None and cooperative_material is False
            and descriptor_scope is None):
        return _legacy_load_or_create_key(
            path, key_len=key_len, warn=warn, read_existing=read_existing,
            recreate_hint=recreate_hint)
    return _strict_load_or_create_key(
        path, key_len=key_len, warn=warn, read_existing=read_existing,
        recreate_hint=recreate_hint, terminal_type=terminal_type,
        cooperative_material=cooperative_material, descriptor_scope=descriptor_scope)


def _require_explicit_original_descriptor_scope(descriptor_scope):
    """Deny untracked key FD operations while an original registry is active.

    This is no root/read/issuer authority. It does not import the private
    registry for unowned calls. Existing strict helpers still validate exact
    scope ownership and each actual FD. The active-scope interval includes
    outer artifact locks after a nested material reader has retired.
    """
    module = sys.modules.get("core.security._journal_child_descriptors")
    published = _ORIGINAL_DESCRIPTOR_MODULE
    if published is not None and module is not published:
        raise ExistingKeyRefused("original descriptor registry publication changed")
    if module is not None:
        if type(module) is not _OriginalModuleType:
            raise ExistingKeyRefused("original descriptor registry module required")
        namespace = vars(module)
        if "_CURRENT" in namespace:
            if namespace["_CURRENT"] is not _ORIGINAL_DESCRIPTOR_CURRENT:
                raise ExistingKeyRefused("original descriptor association changed")
        elif published is not None:
            raise ExistingKeyRefused("original descriptor association is missing")
        if (_ORIGINAL_DESCRIPTOR_GETTER is not None
                and namespace.get("active_scope") is not _ORIGINAL_DESCRIPTOR_GETTER):
            raise ExistingKeyRefused("original descriptor getter changed")
    elif _ORIGINAL_DESCRIPTOR_GETTER is not None:
        raise ExistingKeyRefused("original descriptor getter publication changed")
    # Read the actual shared association, even before registry definitions
    # finish. Never wait for their import while an original NORMAL lock is held.
    current = _ORIGINAL_DESCRIPTOR_CURRENT.get()
    if current is not None and descriptor_scope is not current:
        raise ExistingKeyRefused("active original registry requires explicit key FD participation")


def _normal_key_context_mount_required() -> bool:
    """Plan an own-ID attempt for registered material, never a launch grant.

    This snapshot reads no key or path and registers nothing. The actual run
    must still acquire its original epoch and validate its complete custody.
    Material first appearing after construction is not admitted by this plan.
    """
    _normal_denial_process()
    from core.security._launch_turn import launch_turn
    with launch_turn(_NORMAL_DENIAL_LOCK):
        if (_NORMAL_DENIAL_FAILURE or _NORMAL_DENIAL_IMPORT_PENDING
                or _NORMAL_DENIAL_PREPARING or _NORMAL_DENIAL_CALLBACK is not None):
            raise ExistingKeyRefused("normal key context planning is unavailable")
        own = _own_normal_launch()
        if own is not None:
            return bool(_normal_key_launch_exclusions(own))
        retained = tuple(_RETAINED_KEYS)
        for owner in retained:
            owner._owner()
        return bool(_NORMAL_DENIAL_RECORDS or retained)


def existing_key_launch_exclusions(*, normal_epoch=None) -> frozenset[tuple[int, int, int]]:
    """Snapshot objects that a child must never receive read authority over.

    Identities come from original selected-store inventory, configuration
    denial records, consumed-key records, and live retained custody. An empty
    unselected result says nothing about unread or arbitrary credentials.
    Directory ancestors are included because a grant or forwarded directory
    descriptor can otherwise reach the key with a relative open. The key's
    single-link check also refuses a pre-existing hardlink alias.

    No descriptor numbers or key bytes leave custody. Callers must still
    enforce the snapshot on their actual final objects and refuse unsupported
    backends; this metadata alone installs no sandbox policy.
    """
    if sys.platform != "linux":
        if normal_epoch is not None or tuple(_RETAINED_KEYS):
            raise ExistingKeyRefused("process key launch protection requires Linux")
        from core.security._private_key_store import selected_store_launch_exclusions
        if selected_store_launch_exclusions():
            raise ExistingKeyRefused("process key launch protection requires Linux")
        return frozenset()  # Legacy unowned mode, never a protection assertion.
    _normal_denial_process()  # Never touch an inherited mutex first.
    with _NORMAL_DENIAL_LOCK:
        if normal_epoch is None:
            normal_epoch = _own_normal_launch()
        identities = set(_normal_key_launch_exclusions(normal_epoch))
        absence = normal_epoch.absence
        if absence is not None and absence.missing is not None:
            absence.require_current()  # Setup only: never re-run once the child may run.
        for value in tuple(_RETAINED_KEYS):
            if (value._thread != normal_epoch.thread
                    and not any(value is held for held in normal_epoch.retained)):
                # Opened by another thread after this launch was admitted. That
                # needs a registered key, which this launch already excludes.
                continue
            # A foreign thread's scope is a launch refusal, not permission to
            # fault or otherwise mutate that thread's custody state.
            value._owner()
            value.require_current()
            for record in value._records:
                identity = record["identity"]
                if identity is None or record["attempted"] or record["unknown"]:
                    value._fail(ExistingKeyRefused("key launch custody is uncertain"))
                identities.add(identity)
        return frozenset(identities)


# Process-wide DENIAL metadata only. It never authenticates an owner, exposes
# material, discovers unused keys, or grants permission to launch a child.
_NORMAL_DENIAL_PID = os.getpid()
_NORMAL_DENIAL_LOCK = _retained_threading.RLock()
_NORMAL_DENIAL_RECORDS: dict[tuple[int, int, int], _NormalKeyDenialRecord] = {}
_NORMAL_DENIAL_FAILURE = False
# No native descendant-terminal acknowledgment is available yet. Once a
# guarded attempt begins, new key objects remain forbidden for this process.
_NORMAL_DENIAL_SEALED = False
_NORMAL_DENIAL_IMPORT_PENDING = False
_NORMAL_DENIAL_PREPARING = False
_NORMAL_DENIAL_CALLBACK = None
_NORMAL_DENIAL_GENERATION = 0
# Launches run side by side, one record per thread, changed only under the lock.
# ACTIVE is one of the live records, or None when there is none: it answers "is
# any launch live", never "which launch is mine".
_NORMAL_DENIAL_ACTIVE = None
_NORMAL_LIVE_LAUNCHES: dict[int, _NormalKeyLaunchEpoch] = {}
_NORMAL_DENIAL_SEAL = object()
_NORMAL_DENIAL_REMEDY = ""
_NORMAL_DENIAL_CAP = 16
_NORMAL_DENIAL_COMPONENT_CAP = 32


def _normal_denial_process():
    # Check before touching a possibly inherited, locked mutex. A fork child
    # cannot reset/discard inherited protection or silently start a new epoch.
    if os.getpid() != _NORMAL_DENIAL_PID:
        raise ExistingKeyRefused("fork child has no original key launch epoch")


def _own_normal_launch():
    """This thread's live launch record, never another thread's."""
    return _NORMAL_LIVE_LAUNCHES.get(_retained_threading.get_ident())


def _refuse_private_parent(path, info):
    """Refuse an exposed credential directory, keeping an actionable reason.

    Registration faults become a sticky generic refusal, so later launches
    would otherwise never say which directory the operator has to fix.
    """
    global _NORMAL_DENIAL_REMEDY
    import shlex
    directory = os.path.dirname(path)
    if info.st_uid != os.geteuid():
        remedy = f"{directory} holds a protected credential but belongs to another user"
    else:
        remedy = (f"{directory} holds a protected credential but is open to other users "
                  f"(mode {stat.S_IMODE(info.st_mode):04o}). "
                  f"Run: chmod 700 {shlex.quote(directory)}, then start RAPTOR again")
    _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or remedy
    raise ExistingKeyRefused("normal key private parent is unavailable: " + remedy)


def launch_refusal_remedy() -> str:
    """Operator action for the recorded refusal; empty when none is known."""
    return _NORMAL_DENIAL_REMEDY if _NORMAL_DENIAL_FAILURE else ""


def _live_launch_refusal():
    text = "live or uncertain launch cannot supply material custody"
    remedy = launch_refusal_remedy()
    return ParentDataExclusionRefused(f"{text}: {remedy}" if remedy else text)


def _note_open_file(path, info):
    """Keep the operator's action for a protected file that others can open.

    Only the text: the caller refuses it with or without this.
    """
    global _NORMAL_DENIAL_REMEDY
    import shlex
    if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) & 0o077):
        name = os.path.abspath(os.fspath(path))
        _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
            f"{name} holds a protected credential but is open to other users "
            f"(mode {stat.S_IMODE(info.st_mode):04o}). "
            f"Run: chmod 600 {shlex.quote(name)}, then start RAPTOR again")


def _normal_key_metadata(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
        raise ExistingKeyRefused("normal key denial metadata is uncertain")
    return _retained_fd_identity(info)


_NORMAL_METADATA_SCOPE = None


def _invalidate_normal_metadata_child():
    """Reference invalidation only; the original registry is sole FD closer."""
    global _NORMAL_DENIAL_FAILURE, _NORMAL_METADATA_SCOPE
    _NORMAL_DENIAL_FAILURE = True
    _NORMAL_METADATA_SCOPE = None
    _NORMAL_DENIAL_RECORDS.clear()


def _original_process_metadata_scope():
    """Mechanical allocation owner, never enrollment or launch permission.

    Initial installation must precede lexical material use. Later allocations
    retain that lexical CURRENT association and borrow no material close duty.
    """
    global _NORMAL_METADATA_SCOPE, _NORMAL_DENIAL_FAILURE
    _normal_denial_process()
    with _NORMAL_DENIAL_LOCK:
        if _NORMAL_DENIAL_FAILURE:
            raise ExistingKeyRefused("process metadata custody is uncertain")
        if _NORMAL_METADATA_SCOPE is None:
            from core.security._journal_child_descriptors import _ProcessMetadataScope
            scope = _ProcessMetadataScope().enter()
            try:
                scope.bind_child_invalidator(_invalidate_normal_metadata_child)
            except BaseException:
                _NORMAL_DENIAL_FAILURE = True
                scope.retire()  # No descriptor has been allocated yet.
                raise
            _NORMAL_METADATA_SCOPE = scope
        _NORMAL_METADATA_SCOPE.require_active()
        return _NORMAL_METADATA_SCOPE


def _acquire_key_fd_record(records, acquire):
    """Track original opens/dups before effects; adopt after first identity.

    The registry owns failed pre-adoption positives. Once adopted, only this
    original consumer may perform identity validation and one staged close.
    Cooperative code must not close/recycle an unreturned positive descriptor.
    """
    record = {"fd": None, "identity": None, "attempted": True,
              "unknown": False, "provisional_error": None, "child_token": None}
    records.append(record)
    scope = _original_process_metadata_scope()
    token = scope.open("original-metadata", 0,
                       opener=lambda name, flags, mode, dir_fd=None: acquire())
    record["child_token"] = token
    record["fd"] = token.fd
    try:
        os.set_inheritable(token.fd, False)
        record["identity"] = _retained_fd_identity(os.fstat(token.fd))
        scope.adopt(token)
    except BaseException:
        # An adoption effect before a fault leaves consumer close duty.
        record["attempted"] = not token.adopted
        if not token.adopted:
            try:
                scope.close(token)  # Known unreturned positive; no identity guess.
            except BaseException as error:
                record["unknown"] = True
                record["provisional_error"] = error
        raise
    record["attempted"] = False
    return token.fd


def _retire_key_fd_records(records):
    """Attempt every consumer retirement, retaining raw faults until finished."""
    errors = []
    for record in reversed(records):
        provisional = record.get("provisional_error")
        if provisional is not None:
            errors.append(provisional)
        if record["attempted"]:
            continue
        record["attempted"] = True
        token = record["child_token"]
        error = None
        started = False
        try:
            token.scope.begin_original_close(token)  # Before validation/close.
            started = True
            if (record["identity"] is None
                    or _retained_fd_identity(os.fstat(record["fd"])) != record["identity"]):
                raise ExistingKeyRefused("owned key descriptor identity unknown")
            os.close(record["fd"])
        except BaseException as caught:
            record["unknown"] = True
            error = caught
            errors.append(caught)
        if started:
            try:
                token.scope.finish_original_close(token, error=error)
            except BaseException as caught:
                record["unknown"] = True
                errors.append(caught)
    return errors


class _NormalKeyDenialRecord:
    """Strong process-lifetime metadata ownership; never key material."""

    def __init__(self):
        self.records = []
        self.links = []
        self.key_fd = None
        self.parent_fd = None
        self.identity = None
        self.path = None

    def pin(self, path, source_fd):
        raw = self.path = os.path.abspath(os.fspath(path))
        parts = _RetainedPath(raw).parts[1:]
        if (not parts or len(parts) > _NORMAL_DENIAL_COMPONENT_CAP
                or any(part in ("", ".", "..") for part in parts)):
            raise ExistingKeyRefused("normal key namespace cannot be pinned")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent = _acquire_key_fd_record(
            self.records, lambda: os.open("/", flags))
        for name in parts[:-1]:
            previous = parent
            parent = _acquire_key_fd_record(
                self.records, lambda n=name, p=previous: os.open(n, flags, dir_fd=p))
            self.links.append((previous, name, parent,
                               _retained_fd_identity(os.fstat(parent))))
        parent_info = os.fstat(parent)
        if parent_info.st_uid != os.geteuid() or stat.S_IMODE(parent_info.st_mode) & 0o077:
            _refuse_private_parent(raw, parent_info)
        self.parent_fd = parent
        # Duplicate the actual validated input/winner FD, not a path reopen.
        self.key_fd = _acquire_key_fd_record(self.records, lambda: os.dup(source_fd))
        os.set_inheritable(self.key_fd, False)
        self.identity = _normal_key_metadata(os.fstat(self.key_fd))
        if _normal_key_metadata(os.fstat(source_fd)) != self.identity:
            raise ExistingKeyRefused("normal key input object changed")
        self.links.append((parent, parts[-1], self.key_fd, self.identity))
        self.require_current()

    def require_current(self):
        # No thread/material-owner call: this is a deny-only process record.
        _normal_denial_process()
        for record in self.records:
            if (record["attempted"] or record["unknown"]
                    or record["identity"] is None
                    or _retained_fd_identity(os.fstat(record["fd"])) != record["identity"]):
                raise ExistingKeyRefused("normal key denial descriptor changed")
        if _normal_key_metadata(os.fstat(self.key_fd)) != self.identity:
            raise ExistingKeyRefused("normal key object changed")
        root = os.stat("/", follow_symlinks=False)
        if _retained_fd_identity(root) != self.records[0]["identity"]:
            raise ExistingKeyRefused("normal key root association changed")
        for parent, name, fd, identity in self.links:
            if (_retained_fd_identity(os.fstat(fd)) != identity
                    or _retained_fd_identity(os.stat(name, dir_fd=parent,
                                                    follow_symlinks=False)) != identity):
                raise ExistingKeyRefused("normal key namespace changed")
        parent_info = os.fstat(self.parent_fd)
        if parent_info.st_uid != os.geteuid() or stat.S_IMODE(parent_info.st_mode) & 0o077:
            raise ExistingKeyRefused("normal key private parent changed")

    def note_replaced(self):
        """Keep the operator's action if the path no longer names this file.

        Only the text: the caller refuses the launch with or without this.
        """
        global _NORMAL_DENIAL_REMEDY
        try:
            if _retained_fd_identity(os.stat(self.path, follow_symlinks=False)) == self.identity:
                return
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            return
        _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
            f"{self.path} was replaced or removed while RAPTOR was running. "
            "Start RAPTOR again")


def _normal_require_retained_key_descriptor(path, fd):
    """Revalidate only an already denied object during an original epoch.

    This permits the original retained consumer's consistency check; public
    read/create/acquire entrypoints remain serialized against child execution.
    No new identity or caller-supplied epoch can be enrolled here.
    """
    own = _own_normal_launch()
    if own is None:
        _normal_register_consumed_key(path, fd)
        return
    from core.security._private_key_store import require_selected_key_descriptor_if_installed
    require_selected_key_descriptor_if_installed(fd)
    identities = _normal_key_launch_exclusions(own)
    if _normal_key_metadata(os.fstat(fd)) not in identities:
        raise ExistingKeyRefused("retained descriptor is outside the original launch epoch")


def _normal_key_is_new(source_fd):
    """Whether registering this object would extend the protected set.

    Decides only whether to wait for live launches. The registration itself
    checks the object again and refuses a new one while any launch is live.
    """
    with _NORMAL_DENIAL_LOCK:
        try:
            return _normal_key_metadata(os.fstat(source_fd)) not in _NORMAL_DENIAL_RECORDS
        except (ExistingKeyRefused, OSError):
            return True


@_contextmanager
def _normal_registration_turn(source_fd, enrolled):
    if (enrolled or _NORMAL_DENIAL_LOCK._is_owned() or _own_normal_launch() is not None
            or not _normal_key_is_new(source_fd)):
        with _NORMAL_DENIAL_LOCK:
            yield
        return
    with _launches_finished():
        yield


def _normal_register_consumed_key(path, source_fd, *, selected_key=True):
    """Publish denial or sticky uncertainty before ordinary key bytes move.

    Ordinary metadata-registration failure leaves the existing MAC read/create
    result contract intact, but makes every later normal launch refuse.
    Protected terminals still propagate after all provisional retirement.
    """
    global _NORMAL_DENIAL_FAILURE, _NORMAL_DENIAL_GENERATION
    global _NORMAL_DENIAL_IMPORT_PENDING, _NORMAL_DENIAL_REMEDY

    if sys.platform != "linux":
        return  # No process-lifetime denial FDs in ordinary unowned mode.
    enrolled = False
    if selected_key:
        from core.security._private_key_store import require_selected_key_descriptor_if_installed
        enrolled = require_selected_key_descriptor_if_installed(source_fd)
    _normal_denial_process()
    with _normal_registration_turn(source_fd, enrolled):
        # A nested registration must not overwrite/clear the outer import's
        # pending flag. Refuse before any pending mutation or dependency import.
        if _NORMAL_DENIAL_IMPORT_PENDING:
            _NORMAL_DENIAL_FAILURE = True
            raise ExistingKeyRefused("key registration during an incomplete import")
        # A reentrant same-thread publication cannot race an already frozen
        # launch epoch. Other threads waited above, unless every live launch
        # already excludes the object.
        if _own_normal_launch() is not None:
            _NORMAL_DENIAL_FAILURE = True
            raise ExistingKeyRefused("key publication during a live launch epoch")
        if _NORMAL_DENIAL_FAILURE:
            if _NORMAL_DENIAL_SEALED:
                raise ExistingKeyRefused("sealed key registration is uncertain")
            return  # No later launch can treat this uncertainty as clean.
        if enrolled:
            # This exact object was denied BEFORE publication of any child.
            # Consumption is not new key publication, even after sealing.
            # The original store already owns strong O_PATH denial handles.
            return
        # Import no new dependency while holding an unrecorded resource.
        # The lock plus pending flag excludes both other-thread and reentrant
        # launch epochs; import failure sticks denial before it propagates.
        _NORMAL_DENIAL_IMPORT_PENDING = True
        try:
            from core.llm.budget_errors import LLMBudgetExceededError
        except BaseException:
            _NORMAL_DENIAL_FAILURE = True
            raise
        finally:
            _NORMAL_DENIAL_IMPORT_PENDING = False
        value = _NormalKeyDenialRecord()
        primary = None
        faults = []
        try:
            info = os.fstat(source_fd)
            _note_open_file(path, info)
            identity = _normal_key_metadata(info)
            if identity in _NORMAL_DENIAL_RECORDS:
                _NORMAL_DENIAL_RECORDS[identity].require_current()
                return
            if _NORMAL_DENIAL_ACTIVE is not None:
                # Live children were not told to exclude this object.
                raise ExistingKeyRefused("key publication during a live launch epoch")
            retired_publication = False
            if _NORMAL_DENIAL_SEALED:
                if not _normal_key_publication_available():
                    if selected_key:  # The models config names its own remedy.
                        _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
                            f"RAPTOR first needed the key {path} after a sandboxed tool had been called, and "
                            "it cannot confirm that no process of an earlier tool is left. An earlier tool may "
                            "be missing, may have been refused or ended with an error, may not have stopped in "
                            "time, or another thread ran it. To keep the key from such a process, no further "
                            "sandboxed tool can start in this process. Look above for a tool that failed, "
                            "correct that, then start RAPTOR again")
                    raise ExistingKeyRefused("new key identity requires verified child retirement")
                retired_publication = True
            if len(_NORMAL_DENIAL_RECORDS) >= _NORMAL_DENIAL_CAP:
                _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
                    f"RAPTOR protects at most {_NORMAL_DENIAL_CAP} key and config files in one process, "
                    f"and {path} is one more. No "
                    "further sandboxed tool can start in this process. Start RAPTOR again, and do not "
                    "replace its keys or models config while it runs")
                raise ExistingKeyRefused("normal key denial registry is full")
            value.pin(path, source_fd)
            # This publication precedes the caller's first os.read/os.write.
            _NORMAL_DENIAL_RECORDS[value.identity] = value
            _NORMAL_DENIAL_GENERATION += 1
            if retired_publication:
                from core.security import _normal_launch_retirement as retirement
                retirement._commit_original_publication(value.identity, value)
            return
        except BaseException as error:
            _NORMAL_DENIAL_FAILURE = True
            primary = error
        faults = _retire_key_fd_records(value.records)
        protected = lambda error: (not isinstance(error, Exception)
                                   or isinstance(error, LLMBudgetExceededError))
        selected = (primary if protected(primary) else
                    next((error for error in faults if protected(error)), None))
        if selected is None and _NORMAL_DENIAL_SEALED:
            selected = primary
        if selected is not None:
            raise selected
        # Ordinary registration/cleanup uncertainty is sticky. No descriptor
        # retry, destructor repair, hidden key read, or clean-child permission.


def _normal_register_configuration_path(resolve_path, *, label):
    """Deny the original current config's actual object, without reading bytes.

    Once this helper is invoked, missing config refuses too. The models
    caller may separately accept a verified absence; that cannot excuse a
    later publication. A pathname mask is insufficient for forwarded
    descriptors and hardlinks. Cached/previous configurations remain outside
    this bounded current-location contract.
    """
    global _NORMAL_DENIAL_FAILURE
    try:
        from core.llm.budget_errors import LLMBudgetExceededError
    except BaseException:
        _NORMAL_DENIAL_FAILURE = True
        raise

    records = []
    primary = None
    try:
        path = resolve_path()
        fd = _acquire_key_fd_record(
            records, lambda: os.open(path, os.O_RDONLY | os.O_NOFOLLOW
                                     | os.O_CLOEXEC | os.O_NONBLOCK))
        _normal_register_consumed_key(path, fd, selected_key=False)
        if _NORMAL_DENIAL_FAILURE:
            raise ExistingKeyRefused("models config denial registration is uncertain")
    except BaseException as error:
        _NORMAL_DENIAL_FAILURE = True
        primary = error
    faults = _retire_key_fd_records(records)
    if faults:
        _NORMAL_DENIAL_FAILURE = True
    protected = lambda error: (not isinstance(error, Exception)
                               or isinstance(error, LLMBudgetExceededError))
    selected = (primary if primary is not None and protected(primary) else
                next((error for error in faults if protected(error)), None))
    if selected is not None:
        raise selected
    if primary is not None or faults:
        raise ExistingKeyRefused(label) from primary


class _NormalConfigAbsence:
    """A verified missing config, held by the directories it would appear in.

    The descriptors join the launch exclusions, so no grant or forwarded
    descriptor can contain the location: a file created there while the child
    runs stays out of its reach. Only a missing name inside a directory we hold
    counts. An indirect path, permission error or any other fault refuses.

    Assumption: programs outside the sandbox that may change these directories
    are trusted. One that renames a directory already granted to the child into
    the location during the run leaves it readable there. RAPTOR's own grants
    and project moves refuse the location (``core.security.config_location``).
    """

    def __init__(self):
        self.records: list[dict] = []
        self.links: list[tuple] = []
        self.missing: tuple | None = None

    def pin(self, path, spelled):
        global _NORMAL_DENIAL_REMEDY
        # `path` was resolved earlier. All three spellings must name one place:
        # an indirect one can lead somewhere else by the time the file appears,
        # and a link swapped since then would leave the wrong place pinned.
        direct = os.path.abspath(spelled)
        if (".." in _RetainedPath(spelled).parts or os.path.realpath(spelled) != direct
                or os.fspath(path) != direct):
            _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
                f"the models config path {spelled} does not exist and goes through '..' or a "
                "symbolic link. Point HOME or RAPTOR_CONFIG at the real path, then start "
                "RAPTOR again")
            raise ExistingKeyRefused("absent models config path is indirect")
        parts = _RetainedPath(direct).parts[1:]
        if not parts or len(parts) > _NORMAL_DENIAL_COMPONENT_CAP:
            raise ExistingKeyRefused("absent models config namespace cannot be pinned")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent = _acquire_key_fd_record(self.records, lambda: os.open("/", flags))
        for name in parts:
            if self._is_missing(parent, name):
                self.missing = (parent, name)
                self.require_current()
                return
            child = _acquire_key_fd_record(
                self.records, lambda n=name, p=parent: os.open(n, flags, dir_fd=p))
            self.links.append((parent, name, _retained_fd_identity(os.fstat(child))))
            parent = child
        raise ExistingKeyRefused("models config appeared during its absence check")

    @staticmethod
    def _is_missing(parent, name):
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError as error:
            if error.errno != errno.ENOENT:
                raise
            return True
        return False

    def require_current(self):
        """Still missing, below the same directories. Call after pinning grants."""
        for record in self.records:
            if (record["attempted"] or record["unknown"] or record["identity"] is None
                    or _retained_fd_identity(os.fstat(record["fd"])) != record["identity"]):
                raise ExistingKeyRefused("absent models config descriptor changed")
        for parent, name, identity in self.links:
            if _retained_fd_identity(os.stat(
                    name, dir_fd=parent, follow_symlinks=False)) != identity:
                raise ExistingKeyRefused("absent models config namespace changed")
        if self.missing is None or not self._is_missing(*self.missing):
            raise ExistingKeyRefused("models config location appeared during launch setup")

    def identities(self):
        return {record["identity"] for record in self.records}

    def retire(self):
        """Release every descriptor; a fault is sticky and its worst error returned."""
        global _NORMAL_DENIAL_FAILURE
        faults = _retire_key_fd_records(self.records)
        if not faults:
            return None
        _NORMAL_DENIAL_FAILURE = True
        from core.llm.budget_errors import LLMBudgetExceededError
        return next((fault for fault in faults if not isinstance(fault, Exception)
                     or isinstance(fault, LLMBudgetExceededError)), None)


def _normal_register_models_configuration(*, absence=None):
    """Protect existing original current config even before first consumption.

    A genuine ENOENT observed before descriptor allocation is accepted. With
    ``absence`` (a launch that already protects other keys) the location is also
    pinned there, for the caller to exclude and retire. Existing/unsafe
    objects and every later allocation/metadata/namespace fault remain strict,
    with no payload read.
    """
    global _NORMAL_DENIAL_FAILURE, _NORMAL_DENIAL_REMEDY

    try:
        from core.llm.detection import _models_config_path
        path = _models_config_path()
    except BaseException:
        _NORMAL_DENIAL_FAILURE = True
        raise
    try:
        found = _retained_fd_identity(os.stat(path, follow_symlinks=False))
    except FileNotFoundError as error:
        try:
            if error.errno != errno.ENOENT:
                raise
            # No config descriptor intent/positive exists. Catching allocator
            # ENOENT instead could discard sticky descriptor-effect uncertainty.
            if absence is not None:
                absence.pin(path, os.environ.get("RAPTOR_CONFIG") or os.fspath(path))
            return
        except BaseException:
            _NORMAL_DENIAL_FAILURE = True
            raise
    except BaseException:
        _NORMAL_DENIAL_FAILURE = True
        raise
    # This first sample grants nothing. Register the actual opened FD through
    # original validation/pinning. An ensuing disappearance is strict drift.
    try:
        _normal_register_configuration_path(
            lambda: path, label="current models config cannot be protected")
    except BaseException:
        # Say so only of a file that was not protected before. Another fault,
        # such as a launch from a worker thread, must not be blamed on it.
        if _NORMAL_DENIAL_SEALED and all(
                found not in {record["identity"] for record in value.records}
                for value in _NORMAL_DENIAL_RECORDS.values()):
            _NORMAL_DENIAL_REMEDY = _NORMAL_DENIAL_REMEDY or (
                f"{path} was created or replaced after this run started sandboxed "
                "children. Start RAPTOR again")
        raise


def _normal_launch_credentials():
    identity = (os.getuid(), os.geteuid(), os.getgid(), os.getegid())
    if identity[0] != identity[1] or identity[2] != identity[3]:
        raise ExistingKeyRefused("protected launch real/effective credentials differ")
    return identity


class _NormalKeyLaunchEpoch:
    def __init__(self, seal, identities):
        if seal is not _NORMAL_DENIAL_SEAL:
            raise ExistingKeyRefused("original normal key launch epoch required")
        self.pid = os.getpid()
        self.thread = _retained_threading.get_ident()
        self.credentials = _normal_launch_credentials()
        self.generation = _NORMAL_DENIAL_GENERATION
        self.identities = identities
        self.absence = None
        self.retained = ()
        self.long_running = None
        self.active = True


def normal_key_launch_epoch():
    """Prepared original context that runs alone; revalidated on entry.

    Retained readers reread their key for consistency during preparation.

    The ORIGINAL synchronous/asynchronous launch owner must hold the context
    until every child is terminal and all final cleanup is complete. A Popen
    return is insufficient. No existing caller is silently migrated here.
    Ordinary guarded launches use _admit_normal_launch and may overlap.
    """
    return _normal_key_launch_epoch_context()


def _admit_normal_launch(credentials):
    """Freeze the protected set for one launch. The caller holds the lock.

    Live launches share one unchanging set of keys and config: preparation may
    confirm what is already registered, but a new object refuses while any of
    them is live. A missing config is pinned for each launch separately, and
    stays pinned until that launch has ended.
    """
    global _NORMAL_DENIAL_ACTIVE, _NORMAL_DENIAL_FAILURE, _NORMAL_DENIAL_PREPARING
    if not _NORMAL_DENIAL_LOCK._is_owned():
        raise ExistingKeyRefused("launch admission requires the launch lock")
    if (_NORMAL_DENIAL_FAILURE or _NORMAL_DENIAL_IMPORT_PENDING
            or _NORMAL_DENIAL_PREPARING or _NORMAL_DENIAL_CALLBACK is not None
            or _own_normal_launch() is not None):
        raise ExistingKeyRefused("normal key launch epoch is unavailable")
    identities = set()
    absence = _NormalConfigAbsence()
    retained = tuple(_RETAINED_KEYS)
    _NORMAL_DENIAL_PREPARING = True
    try:
        # The first admission installs the descriptor fork hook while no other
        # guarded launch can be forking.
        from core.security._journal_child_descriptors import ensure_fork_hook
        ensure_fork_hook()
        from core.security._launch_turn import long_running_name
        from core.security._private_key_store import selected_store_launch_exclusions
        identities.update(selected_store_launch_exclusions())
        for material_owner in retained:
            material_owner._owner()
            material_owner.require_current()
            _normal_register_consumed_key(material_owner._path, material_owner._key_fd)
        _normal_register_models_configuration(
            absence=(absence if identities or retained or _NORMAL_DENIAL_RECORDS
                     else None))
        if _NORMAL_DENIAL_FAILURE:
            raise ExistingKeyRefused("key launch registration is uncertain")
        for value in _NORMAL_DENIAL_RECORDS.values():
            try:
                value.require_current()
            except (ExistingKeyRefused, OSError):
                value.note_replaced()
                raise
            identities.update(record["identity"] for record in value.records)
        identities.update(absence.identities())
        epoch = _NormalKeyLaunchEpoch(_NORMAL_DENIAL_SEAL, frozenset(identities))
        epoch.retained = retained
        epoch.absence = absence
        epoch.long_running = long_running_name()
        if epoch.credentials != credentials:
            raise ExistingKeyRefused("protected launch credentials changed during preparation")
    except BaseException as error:
        _NORMAL_DENIAL_FAILURE = True
        fault = absence.retire()
        if fault is not None and isinstance(error, Exception):
            raise fault from error
        raise
    finally:
        _NORMAL_DENIAL_PREPARING = False
    _NORMAL_LIVE_LAUNCHES[epoch.thread] = epoch
    if _NORMAL_DENIAL_ACTIVE is None:
        _NORMAL_DENIAL_ACTIVE = epoch
    return epoch


def _end_normal_launch(epoch):
    """Retire one launch record, once its children are terminal. Lock held."""
    global _NORMAL_DENIAL_ACTIVE
    epoch.active = False
    if _NORMAL_LIVE_LAUNCHES.get(epoch.thread) is epoch:
        del _NORMAL_LIVE_LAUNCHES[epoch.thread]
    if _NORMAL_DENIAL_ACTIVE is epoch:
        _NORMAL_DENIAL_ACTIVE = next(iter(_NORMAL_LIVE_LAUNCHES.values()), None)
    # Never another launch's: each holds its own descriptors.
    fault = epoch.absence.retire()
    if fault is not None:
        raise fault


def _settle_interrupted_launch(depth, outer, borrowed):
    """Undo what an interrupt between two bookkeeping steps left behind.

    *depth*, *outer* and *borrowed* are this thread's lock depth, live record
    and native dispatch at its start. What happened to such a launch is unknown, so no new key loads
    afterwards. After an ordinary launch this changes nothing.
    """
    global _NORMAL_DENIAL_ACTIVE
    try:
        if outer is None or borrowed is None:  # Else both belong to an outer call.
            from core.security import _normal_launch_retirement as retirement
            with _NORMAL_DENIAL_LOCK:
                epoch = _own_normal_launch() if outer is None else None
                retirement._abandon_own_dispatches(interrupted=epoch is not None)
                if epoch is not None:
                    _end_normal_launch(epoch)
                stale = _NORMAL_DENIAL_ACTIVE
                if (type(stale) is _NormalKeyLaunchEpoch and not stale.active
                        and stale.thread == _retained_threading.get_ident()):
                    _NORMAL_DENIAL_ACTIVE = next(iter(_NORMAL_LIVE_LAUNCHES.values()), None)
    finally:
        while _NORMAL_DENIAL_LOCK._recursion_count() > depth:
            _NORMAL_DENIAL_LOCK.release()


@_contextmanager
def _normal_key_launch_epoch_context():
    if sys.platform != "linux":
        raise ExistingKeyRefused("process key launch protection requires Linux")
    _normal_denial_process()
    credentials = _normal_launch_credentials()
    from core.security._launch_turn import alone
    if _NORMAL_DENIAL_LOCK._is_owned() or _own_normal_launch() is not None:
        turn = _NORMAL_DENIAL_LOCK  # Waiting here would be waiting for itself.
    else:
        turn = alone(_NORMAL_DENIAL_LOCK, _NORMAL_LIVE_LAUNCHES.values)
    with turn:
        if _NORMAL_DENIAL_ACTIVE is not None:
            raise ExistingKeyRefused("normal key launch epoch is unavailable")
        from core.security import _normal_launch_retirement as retirement
        depth, borrowed = _NORMAL_DENIAL_LOCK._recursion_count(), retirement._CURRENT.get()
        try:
            epoch = _admit_normal_launch(credentials)
            try:
                yield epoch
            finally:
                _end_normal_launch(epoch)
        finally:
            _settle_interrupted_launch(depth, None, borrowed)


def _launch_would_register_config():
    """Whether admission would add the current config to the protected set.

    Metadata only. An unexpected fault answers yes: running alone is always
    allowed, and the registration itself then judges the config.
    """
    from core.llm.detection import _models_config_path
    try:
        info = os.stat(_models_config_path(), follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return _retained_fd_identity(info) not in _NORMAL_DENIAL_RECORDS


@_contextmanager
def _launch_admission_turn():
    """The launch lock for one admission, alone if it must register a config."""
    from core.security._launch_turn import alone, launch_turn
    with launch_turn(_NORMAL_DENIAL_LOCK):
        if (_NORMAL_DENIAL_ACTIVE is None or _NORMAL_DENIAL_FAILURE
                or not _launch_would_register_config()):
            yield
            return
    with alone(_NORMAL_DENIAL_LOCK, _NORMAL_LIVE_LAUNCHES.values):
        yield


def _normal_key_launch_exclusions(epoch):
    _normal_denial_process()
    # Never acquire a permission from an unleased frozenset snapshot. This
    # also refuses the empty-registry first-publication/fork race. The lock
    # keeps another launch's unfinished admission out of view.
    with _NORMAL_DENIAL_LOCK:
        if (type(epoch) is not _NormalKeyLaunchEpoch
                or epoch is not _own_normal_launch() or not epoch.active
                or epoch.pid != os.getpid()
                or epoch.thread != _retained_threading.get_ident()
                or epoch.credentials != _normal_launch_credentials()
                or epoch.generation != _NORMAL_DENIAL_GENERATION
                or _NORMAL_DENIAL_FAILURE or _NORMAL_DENIAL_IMPORT_PENDING
                or _NORMAL_DENIAL_CALLBACK is not None):
            raise ExistingKeyRefused("complete-lifetime normal key launch epoch required")
        return epoch.identities


def _normal_call_original_reader(path, reader):
    """Serialize one custom reader, proving original receipt participation.

    No function name/type/attribute can declare participation. While pending,
    launches and nested custom-reader invocations refuse. Only a synchronous
    result produced by the actual original reader, for the identical supplied
    path object, is accepted. Ordinary unsupported results still return as
    before, but make subsequent launch refusal sticky before releasing lock.
    """
    global _NORMAL_DENIAL_FAILURE, _NORMAL_DENIAL_CALLBACK
    if sys.platform != "linux":
        return reader(path)
    _normal_denial_process()
    with _NORMAL_DENIAL_LOCK:
        # Prior successful participation is not proof of a callback's future
        # branches. Once descendants may exist, do not invoke opaque readers.
        if _NORMAL_DENIAL_SEALED:
            raise ExistingKeyRefused(
                "custom key reader requires verified child retirement: this key can only be "
                "loaded before the first sandboxed command. Start RAPTOR again to use it")
        if (_NORMAL_DENIAL_ACTIVE is not None
                or _NORMAL_DENIAL_IMPORT_PENDING
                or _NORMAL_DENIAL_CALLBACK is not None):
            _NORMAL_DENIAL_FAILURE = True
            raise ExistingKeyRefused("custom key reader in an incomplete launch/reader epoch")
        token = {"pid": os.getpid(), "thread": _retained_threading.get_ident(),
                 "receipt": None}
        _NORMAL_DENIAL_CALLBACK = token  # Published BEFORE callback entry.
        try:
            result = reader(path)
            receipt = token["receipt"]
            if (receipt is None or receipt[0] is not path
                    or receipt[1] is not result):
                _NORMAL_DENIAL_FAILURE = True
            return result
        except BaseException:
            _NORMAL_DENIAL_FAILURE = True
            raise
        finally:
            # Raw result references are transient, never permanent metadata.
            token["receipt"] = None
            _NORMAL_DENIAL_CALLBACK = None


def _normal_note_original_reader_result(path, result):
    """Called only by the actual original reader after its original result.

    This is implementation provenance in the cooperative parent, not hostile
    in-process authentication. It logs/hashes no key material and never reopens
    a path after reading. Another thread's unrelated read cannot participate.
    """
    if sys.platform != "linux":
        return
    token = _NORMAL_DENIAL_CALLBACK
    if (token is None or token["pid"] != os.getpid()
            or token["thread"] != _retained_threading.get_ident()):
        return
    with _NORMAL_DENIAL_LOCK:
        if _NORMAL_DENIAL_CALLBACK is token:
            token["receipt"] = (path, result)


def _normal_key_publication_available():
    """Original NORMAL-custody query; absent/incomplete proof returns False."""
    global _NORMAL_DENIAL_FAILURE
    _normal_denial_process()
    if (_NORMAL_DENIAL_ACTIVE is not None or _NORMAL_DENIAL_FAILURE
            or _NORMAL_DENIAL_IMPORT_PENDING or _NORMAL_DENIAL_PREPARING
            or _NORMAL_DENIAL_CALLBACK is not None):
        return False
    try:
        from core.security import _normal_launch_retirement as retirement
        return retirement._publication_window_available()
    except BaseException:
        _NORMAL_DENIAL_FAILURE = True
        raise


def _normal_native_retirement_owner():
    """Original live dispatch bookkeeping only; no key publication grant.

    Outside a guarded original dispatch return None. The actual native owner
    alone attaches its validated namespace-init pidfd and cleanup facts.
    """
    _normal_denial_process()
    from core.security import _normal_launch_retirement as retirement
    return retirement._current_native_owner()


def _guard_key_launch(execute):
    """Hold an original lease through synchronous execution and its cleanup.

    Selected consumers return CompletedProcess, never a live Popen. Nested
    common/native dispatch reuses the same validated original epoch.
    """
    from functools import wraps
    from core.sandbox.errors import SandboxSetupError
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._journal_execution_policy import (
        refuse_unsupported_original_journal_execution,
    )

    trace = BaseException.__dict__["__traceback__"].__get__

    def terminal(error):
        return not isinstance(error, Exception) or isinstance(error, LLMBudgetExceededError)

    @wraps(execute)
    def guarded(*args, **kwargs):
        if sys.platform == "linux":
            try:
                _normal_denial_process()  # Refuse before any inherited mutex.
            except (ExistingKeyRefused, OSError) as error:
                raise SandboxSetupError("original key launch protection is unavailable") from error
        # A selected unsupported invocation must stop before epoch preparation
        # can reread retained material. Body checks remain as later boundaries.
        refuse_unsupported_original_journal_execution()
        if sys.platform != "linux" and not tuple(_RETAINED_KEYS):
            try:
                existing_key_launch_exclusions()  # Failed selected mode cannot become unowned.
            except (ExistingKeyRefused, OSError) as error:
                raise SandboxSetupError("original key launch protection is unavailable") from error
            return execute(*args, **kwargs)  # Ordinary unselected platform compatibility.
        from core.security import _normal_launch_retirement as retirement
        depth, outer = _NORMAL_DENIAL_LOCK._recursion_count(), _own_normal_launch()
        borrowed = retirement._CURRENT.get()
        try:
            return launch(*args, **kwargs)
        finally:
            _settle_interrupted_launch(depth, outer, borrowed)

    def unwind(turn):
        """End an interrupted turn now. Left suspended, it would be collected at
        any later time and release the lock under whoever holds it then."""
        steps = getattr(turn, "gen", None)  # None for the plain lock.
        if steps is not None:
            steps.close()

    def launch(*args, **kwargs):
        """Admit under the lock, run without it, complete under it."""
        global _NORMAL_DENIAL_SEALED
        from core.security import _launch_turn
        epoch = own = dispatch = result = primary = None
        cleanup = []
        # Everything a launch shares with others is changed in the two locked
        # steps. Nested calls reuse this thread's own record.
        turn = _launch_admission_turn()
        try:
            _normal_denial_process()
            own = _own_normal_launch()
            if own is not None:
                turn = _NORMAL_DENIAL_LOCK
            turn.__enter__()
        except (ExistingKeyRefused, OSError) as error:
            raise SandboxSetupError("original key launch protection is unavailable",
                                    launch_refusal_remedy()) from error
        except BaseException:
            unwind(turn)
            raise
        try:
            try:
                if own is not None:
                    _normal_key_launch_exclusions(own)
                else:
                    epoch = own = _admit_normal_launch(_normal_launch_credentials())
            except (ExistingKeyRefused, OSError) as error:
                raise SandboxSetupError("original key launch protection is unavailable",
                                        launch_refusal_remedy()) from error
            # A CompletedProcess is not an all-descendant terminal receipt. Do
            # not authorize new keys merely because this call later ends.
            retirement_prior_sealed = _NORMAL_DENIAL_SEALED
            _NORMAL_DENIAL_SEALED = True
            if epoch is not None:
                # Source-owned pre-seal history, never caller permission.
                epoch._normal_retirement_guard_start = (
                    epoch,
                    (*_parent_owner_state()[:3], _normal_launch_credentials()),
                    retirement_prior_sealed,
                    epoch.generation,
                    epoch.identities,
                )
            from core.security import _normal_launch_retirement as retirement
            dispatch = retirement._begin_original_dispatch(
                own, _normal_launch_credentials(), LLMBudgetExceededError)
        except BaseException as error:
            primary = error
            if own is None:  # Interrupted between admission and its return.
                epoch = _own_normal_launch()
        finally:
            # Children run side by side: nothing below needs the lock.
            try:
                turn.__exit__(None, None, None)
            except BaseException as error:
                primary = error if primary is None else primary
                unwind(turn)
        if primary is None:
            try:
                result = execute(*args, **kwargs)
            except BaseException as error:
                primary = error
        if epoch is not None or dispatch is not None:
            with _launch_turn.completion(_NORMAL_DENIAL_LOCK, cleanup):
                # Native facts retire while the original epoch is still alive.
                # This bookkeeping grants no late key publication.
                if dispatch is not None:
                    try:
                        dispatch.close(primary)
                    except BaseException as error:
                        cleanup.append(error)
                if epoch is not None:
                    try:
                        _end_normal_launch(epoch)
                    except BaseException as error:
                        cleanup.append(error)
                    else:
                        if dispatch is not None and dispatch.owned:
                            try:
                                retirement._acknowledge_original_lease_retirement(dispatch)
                            except BaseException as error:
                                cleanup.append(error)
                if dispatch is not None:
                    try:
                        retirement._finish_original_dispatch(dispatch, primary, cleanup)
                    except BaseException as error:
                        cleanup.append(error)
        # No foreign body traceback setter participates in retirement above.
        selected = primary
        for cleanup_error in cleanup:
            if selected is None or (terminal(cleanup_error) and not terminal(selected)):
                selected = cleanup_error
        if selected is not None:
            raise BaseException.with_traceback(selected, trace(selected))
        return result
    return guarded


# Source-owned lock ordering and negative DATA exclusions. No epoch/sealing,
# selected-root constructor or successful IO permission is issued here.
from core.security._journal_refusal import (
    JournalProtectionRefused as _ParentProtectionRefused,
    loaded_original_module,
    original_journal_protection_check as _parent_protection_check,
)

_NORMAL_MATERIAL_CUSTODY = _ParentContextVar("original_normal_material_custody", default=None)
_NORMAL_PARENT_DATA = _ParentContextVar("original_parent_data_exclusion", default=None)


class ParentDataExclusionRefused(_ParentProtectionRefused):
    """Negative exclusion is incomplete; never optional DATA/empty hash."""


class KeyBusyRefused(ParentDataExclusionRefused):
    """A tracked launch is live or being prepared; no key file was touched.

    The only refusal a caller may report as "unavailable for now". A later try
    succeeds only in the thread that launched last, after a launch that ran
    beside no other; in any other thread it is refused for good. Failed or
    uncertain state, a wrong owner and a surviving child never raise it.
    """


def _parent_owner_state():
    module = loaded_original_module("asyncio")
    task = None
    if module is not None:
        try:
            task = module.current_task()
        except RuntimeError:
            pass
    return (os.getpid(), _retained_threading.get_ident(), task,
            tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")))


def _parent_owner_identity_matches(owner):
    current = _parent_owner_state()
    return (owner[0] == current[0] and owner[1] == current[1]
            and owner[2] is current[2])


def _finish_parent_context(body, faults, budget_type):
    """After every context reset/mutex-release attempt, retain priority."""
    if not faults:
        return False
    protected = lambda error: (not isinstance(error, Exception)
                               or isinstance(error, budget_type))
    selected = body
    if selected is None or not protected(selected):
        fallback = faults[0] if selected is None else selected
        selected = next((error for error in faults if protected(error)), fallback)
    if selected is body:
        return False  # The with machinery propagates the same body object.
    error, traceback = exception_state(selected)
    raise BaseException.with_traceback(error, traceback) from body


class _original_normal_custody:
    """Acquire NORMAL before material/known descriptor-artifact custody.

    Private source ownership only. Nested original users borrow the exact
    marker; late material/descriptor callers cannot acquire in reverse order.
    """
    def __init__(self):
        from core.llm.budget_errors import LLMBudgetExceededError
        self.budget_type = LLMBudgetExceededError
        self.owner = _parent_owner_state()
        self.token = None
        self.borrowed = None
        self.metadata_epoch = None
        self.locked = False
        self.depth = 0  # This thread's hold on the mutex before entering.
        self.closed = False
        self.parser_starts = None  # Set while this custody forbids them.
        self.inert = sys.platform != "linux"

    def require_owner(self):
        if self.closed or not _parent_owner_identity_matches(self.owner):
            raise ParentDataExclusionRefused("original NORMAL custody owner changed")

    def forbid_parser_starts(self):
        """Let the proxy start no parser worker until this custody ends."""
        from core.security._launch_turn import PARSER_STARTS_ALLOWED
        self.require_owner()
        self.parser_starts = PARSER_STARTS_ALLOWED  # First, so that the exit undoes it.
        PARSER_STARTS_ALLOWED.clear()

    def allow_parser_starts(self):
        """Undo forbid_parser_starts, once. The caller still holds the mutex.

        After an interrupt a second call finishes it; once done, a call does
        nothing, so it cannot undo what a later custody forbids.
        """
        if self.parser_starts is not None:
            self.parser_starts.set()
            self.parser_starts = None

    def finish_exit(self):
        """End what an interrupted exit left. The caller still holds the mutex."""
        self.closed = True
        if _NORMAL_MATERIAL_CUSTODY.get() is self:
            _NORMAL_MATERIAL_CUSTODY.set(None)  # None was installed on entry.
        self.allow_parser_starts()

    def __enter__(self):
        if self.inert:
            return self
        _normal_denial_process()  # Never touch an inherited mutex first.
        current = _NORMAL_MATERIAL_CUSTODY.get()
        if current is not None:
            if type(current) is not _original_normal_custody:
                raise ParentDataExclusionRefused("original NORMAL custody changed")
            current.require_owner()
            if (_NORMAL_DENIAL_IMPORT_PENDING or _NORMAL_DENIAL_PREPARING
                    or _NORMAL_DENIAL_FAILURE):
                raise ParentDataExclusionRefused("uncertain launch cannot supply material custody")
            own = _own_normal_launch()
            if own is not None:
                if current.metadata_epoch is not own:
                    raise ParentDataExclusionRefused("unrelated active epoch cannot supply material custody")
                _normal_key_launch_exclusions(current.metadata_epoch)
            elif current.metadata_epoch is not None:
                raise ParentDataExclusionRefused("original metadata epoch retired")
            self.borrowed = current
            return current
        # Other threads change the live records and the transient flags of an
        # admission. They are judged below, under the lock.
        if _own_normal_launch() is not None or _NORMAL_DENIAL_FAILURE:
            raise _live_launch_refusal()
        module = loaded_original_module("core.coverage.journal_mac")
        if module is not None and module._JOURNAL_MATERIAL.get() is not None:
            raise ParentDataExclusionRefused("NORMAL custody must precede original material")
        from core.security._journal_child_descriptors import active_scope
        if active_scope() is not None:
            raise ParentDataExclusionRefused("NORMAL custody must precede original descriptor/artifact scope")
        self.depth = _NORMAL_DENIAL_LOCK._recursion_count()
        try:
            _NORMAL_DENIAL_LOCK.acquire()
            self.locked = True
            self.require_owner()
            # Waiting for the actual mutex may expose a failure/phase that
            # arose after the first no-lock refusal check. Recheck before
            # publishing custody; the except path releases the acquired lock.
            if (_launches_refuse_custody() or _NORMAL_DENIAL_IMPORT_PENDING
                    or _NORMAL_DENIAL_PREPARING or _NORMAL_DENIAL_FAILURE):
                raise _live_launch_refusal()
            self.token = _NORMAL_MATERIAL_CUSTODY.set(self)
            return self
        except BaseException as primary:
            faults = []
            self.locked = False
            try:
                # None was installed on entry; an interrupt may have hidden ours.
                if _NORMAL_MATERIAL_CUSTODY.get() is self:
                    _NORMAL_MATERIAL_CUSTODY.set(None)
                # Also after an interrupt before the lock was noticed, or here.
                while _NORMAL_DENIAL_LOCK._recursion_count() > self.depth:
                    _NORMAL_DENIAL_LOCK.release()
            except BaseException as error:
                faults.append(error)
                while _NORMAL_DENIAL_LOCK._recursion_count() > self.depth:
                    _NORMAL_DENIAL_LOCK.release()
            _finish_parent_context(primary, faults, self.budget_type)
            raise

    def __exit__(self, kind, value, traceback):
        faults = []
        try:
            self.require_owner()
        except Exception:
            raise  # A wrong caller releases nothing.
        except BaseException as error:  # Interrupted: still retire what is ours.
            self.require_owner()
            faults.append(error)
        if self.inert or self.borrowed is not None:
            self.closed = True
            return _finish_parent_context(value, faults, self.budget_type)
        self.closed = True
        try:
            token, self.token = self.token, None
            if token is not None:
                try:
                    _NORMAL_MATERIAL_CUSTODY.reset(token)
                except BaseException as error:
                    faults.append(error)
            self.allow_parser_starts()
            if self.locked:
                self.locked = False
                try:
                    _NORMAL_DENIAL_LOCK.release()
                except BaseException as error:
                    faults.append(error)
        finally:  # An interrupt between the steps above must not keep either.
            self.allow_parser_starts()
            while _NORMAL_DENIAL_LOCK._recursion_count() > self.depth:
                _NORMAL_DENIAL_LOCK.release()
        return _finish_parent_context(value, faults, self.budget_type)


def _refuse_beside_tracked_launch():
    """Refuse while a launch is live or being prepared, saying which kind.

    Failure is read after that: a launch whose preparation failed marks it
    before it stops counting as "being prepared". A lost history never
    becomes known again, so no later try can help: that is no busy state. Hold
    the lock for a final answer. No key file is touched, and the process is not
    marked, in any of these cases.
    """
    if _NORMAL_DENIAL_ACTIVE is None and not _NORMAL_DENIAL_PREPARING:
        return
    if _NORMAL_DENIAL_FAILURE:
        raise ParentDataExclusionRefused("live or uncertain launch cannot supply material custody")
    from core.security import _normal_launch_retirement as retirement
    if retirement._history_is_lost():
        raise ParentDataExclusionRefused(
            "a sandboxed command is not proven gone, so a key not used before is "
            "refused for the rest of this run. Start RAPTOR again to use it")
    raise KeyBusyRefused("a sandboxed launch is running; a key not used before is unavailable beside it")


@_contextmanager
def _original_late_key_custody():
    """Custody for a key that is not registered yet, or a refusal before any I/O.

    A launch holds the NORMAL mutex only while it is admitted and while it is
    completed; in between, its record says that it is live. Either way a new
    key cannot be admitted. The mutex is taken to judge which it is, but beside
    a launch that keeps it for half a second the answer is busy. Once the mutex
    is held no launch can start until this ends. After a guarded launch the
    complete original custody is required as well; all its refusals propagate
    unchanged.
    """
    _normal_denial_process()  # Never touch an inherited mutex first.
    depth = _NORMAL_DENIAL_LOCK._recursion_count()
    custody = None
    try:
        try:
            while not _NORMAL_DENIAL_LOCK.acquire(timeout=0.5):
                _refuse_beside_tracked_launch()
            _refuse_beside_tracked_launch()
            if _NORMAL_DENIAL_SEALED:
                custody = _original_normal_custody()
                with custody:
                    yield
            else:
                yield
        finally:  # Also covers an interrupt before the lock was noticed.
            if custody is not None:
                custody.finish_exit()
            while _NORMAL_DENIAL_LOCK._recursion_count() > depth:
                _NORMAL_DENIAL_LOCK.release()
    finally:  # Again, for an interrupt on the way to or within the steps above.
        if custody is not None:
            custody.finish_exit()
        while _NORMAL_DENIAL_LOCK._recursion_count() > depth:
            _NORMAL_DENIAL_LOCK.release()


class _original_parent_data_exclusion:
    """Negative current/prior config and installed-store file observations.

    Captured before DATA open/material entry; current strong records are
    validated before every DATA consumption. NORMAL custody spans the reader.
    """
    def __init__(self):
        from core.llm.budget_errors import LLMBudgetExceededError
        self.budget_type = LLMBudgetExceededError
        self.owner = _parent_owner_state()
        self.token = None
        self.borrowed = None
        self.closed = False
        self.path = None
        self.absent = False
        self.inert = sys.platform != "linux"

    def require_owner(self):
        if self.closed or not _parent_owner_identity_matches(self.owner) or self.owner[3] != _parent_owner_state()[3]:
            raise ParentDataExclusionRefused("original parent DATA exclusion owner changed")
        mutex = _NORMAL_MATERIAL_CUSTODY.get()
        if type(mutex) is not _original_normal_custody:
            raise ParentDataExclusionRefused("original NORMAL-before-material custody required")
        mutex.require_owner()

    def __enter__(self):
        if self.inert:
            return self
        self.require_owner()
        current = _NORMAL_PARENT_DATA.get()
        if current is not None:
            if type(current) is not _original_parent_data_exclusion:
                raise ParentDataExclusionRefused("original DATA exclusion changed")
            current.identities()
            self.borrowed = current
            return current
        with _parent_protection_check():
            if _launches_refuse_custody() or _NORMAL_DENIAL_PREPARING:
                raise ParentDataExclusionRefused("parent DATA cannot borrow a launch epoch")
            if _NORMAL_DENIAL_FAILURE:
                raise ParentDataExclusionRefused("parent DATA denial metadata is uncertain")
            if _NORMAL_DENIAL_ACTIVE is not None and _launch_would_register_config():
                raise ParentDataExclusionRefused(
                    "a new models config cannot be protected while sandboxed commands run")
            from core.llm.detection import _models_config_path
            self.path = _models_config_path()
            try:
                os.stat(self.path, follow_symlinks=False)
            except FileNotFoundError as error:
                if error.errno != errno.ENOENT:
                    raise
                self.absent = True  # Offline DATA may have no models config.
            if not self.absent:
                _normal_register_configuration_path(
                    lambda: self.path, label="parent DATA config cannot be protected")
            # Registration can deliberately return with sticky uncertainty.
            if _NORMAL_DENIAL_FAILURE:
                raise ParentDataExclusionRefused("parent DATA registration is uncertain")
            self._current_ids()
            self.token = _NORMAL_PARENT_DATA.set(self)
            return self

    def _current_ids(self):
        self.require_owner()
        if (_NORMAL_DENIAL_FAILURE or _launches_refuse_custody()
                or _NORMAL_DENIAL_IMPORT_PENDING):
            raise ParentDataExclusionRefused("parent DATA denial metadata is uncertain")
        from core.llm.detection import _models_config_path
        if _models_config_path() != self.path:
            raise ParentDataExclusionRefused("current models config changed during parent DATA")
        if self.absent:
            try:
                os.stat(self.path, follow_symlinks=False)
            except FileNotFoundError as error:
                if error.errno != errno.ENOENT:
                    raise
            else:
                raise ParentDataExclusionRefused("models config appeared during parent DATA")
        from core.security._private_key_store import selected_store_launch_exclusions
        identities = {identity for identity in selected_store_launch_exclusions()
                      if identity[2] == stat.S_IFREG}
        for record in tuple(_NORMAL_DENIAL_RECORDS.values()):
            record.require_current()
            identities.add(record.identity)
        return frozenset(identities)

    def identities(self):
        if _NORMAL_PARENT_DATA.get() is not self:
            raise ParentDataExclusionRefused("original parent DATA lifetime unavailable")
        with _parent_protection_check():
            return self._current_ids()

    def __exit__(self, kind, value, traceback):
        if self.inert:
            self.closed = True
            return False
        # Environment drift denies payload, but must not skip the original
        # owner's one ContextVar retirement attempt.
        if self.closed or not _parent_owner_identity_matches(self.owner):
            raise ParentDataExclusionRefused("original parent DATA cleanup owner changed")
        if self.borrowed is not None:
            self.closed = True
            return False
        self.closed = True
        faults = []
        if self.owner[3] != _parent_owner_state()[3]:
            faults.append(ParentDataExclusionRefused("parent DATA environment changed at retirement"))
        token, self.token = self.token, None
        if token is not None:
            try:
                _NORMAL_PARENT_DATA.reset(token)
            except BaseException as error:
                faults.append(error)
        return _finish_parent_context(value, faults, self.budget_type)


def _original_parent_data_file_identities():
    """Negative same-FD exclusions only; never returns read permission."""
    if sys.platform != "linux":
        return frozenset()  # Unselected platform compatibility only.
    current = _NORMAL_PARENT_DATA.get()
    if type(current) is not _original_parent_data_exclusion:
        raise ParentDataExclusionRefused("original parent DATA exclusion required before open")
    return current.identities()


def _launches_refuse_custody():
    """Material custody never belongs to a launching thread, nor beside a live
    record this module did not admit. Another thread's admitted launch is no
    obstacle: it excludes every registered key, and a new key still refuses.
    """
    return (_own_normal_launch() is not None or _NORMAL_DENIAL_ACTIVE is not None
            and not any(_NORMAL_DENIAL_ACTIVE is value
                        for value in _NORMAL_LIVE_LAUNCHES.values()))


def _original_metadata_material_active():
    current = _NORMAL_MATERIAL_CUSTODY.get()
    return (type(current) is _original_normal_custody
            and current.metadata_epoch is not None)


class _original_metadata_material_custody:
    """Only original keyless grant preparation uses this source seam.

    Borrow an authentic epoch's already-held NORMAL lock; never reacquire it
    under material, install a DATA exclusion or permit key publication.
    """
    def __init__(self):
        from core.llm.budget_errors import LLMBudgetExceededError
        self.budget_type = LLMBudgetExceededError
        self.marker = None
        self.epoch = None
        self.origin = None

    def __enter__(self):
        with _parent_protection_check():
            _normal_denial_process()
            origin_module = loaded_original_module("core.startup._journal_initial_origin")
            self.origin = (None if origin_module is None else
                           origin_module._initial_journal_origin_if_present())
            if self.origin is None:
                raise ParentDataExclusionRefused("genuine metadata preparation origin required")
            module = loaded_original_module("core.coverage.journal_mac")
            if module is None or (module._EXISTING_VERIFICATION.get() is not None
                                  or module._JOURNAL_MATERIAL.get() is not None):
                raise ParentDataExclusionRefused("fresh keyless metadata preparation required")
            self.epoch = _own_normal_launch()
            if self.epoch is None:
                self.marker = _original_normal_custody()
                return self.marker.__enter__()
            # Authentic epoch identity/PID/thread/credentials/generation, not
            # a caller frozenset, boolean, path or JSON permission receipt.
            _normal_key_launch_exclusions(self.epoch)
            if _NORMAL_MATERIAL_CUSTODY.get() is not None or _NORMAL_PARENT_DATA.get() is not None:
                raise ParentDataExclusionRefused("metadata epoch cannot borrow parent DATA custody")
            from core.security._journal_child_descriptors import active_scope
            if active_scope() is not None:
                raise ParentDataExclusionRefused("fresh metadata allocator association required")
            self.marker = _original_normal_custody()
            self.marker.metadata_epoch = self.epoch
            # Original epoch source holds NORMAL across its yield. Its exact
            # validated same-thread token proves this mutex is already owned;
            # no lock acquire/release is borrowed from an inherited snapshot.
            self.marker.token = _NORMAL_MATERIAL_CUSTODY.set(self.marker)
            return self.marker

    def __exit__(self, kind, value, traceback):
        if self.epoch is None:
            return self.marker.__exit__(kind, value, traceback)
        faults = []
        try:
            _normal_key_launch_exclusions(self.epoch)
            module = loaded_original_module("core.startup._journal_initial_origin")
            if module is None or module._initial_journal_origin_if_present() is not self.origin:
                raise ParentDataExclusionRefused("metadata preparation origin changed")
        except BaseException as error:
            faults.append(error)
        try:
            # Reset this reference only. Original epoch remains sole mutex
            # owner; no native FD or material lease is retained here.
            self.marker.__exit__(None, None, None)
        except BaseException as error:
            faults.append(error)
        return _finish_parent_context(value, faults, self.budget_type)
