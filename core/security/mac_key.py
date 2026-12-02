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

import os
import secrets
import stat
import threading as _retained_threading
import time
import weakref as _retained_weakref
from contextlib import contextmanager as _contextmanager
from pathlib import Path as _RetainedPath
from typing import TYPE_CHECKING, Final

from core.security.file_policy import FilePermissionRefused, validate_file_permissions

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
# winners as suspect keys. 20 x 10 ms shipped first on the race-fixed
# sites and has held; both directions are pinned by tests
# (test_mac_key.py: loser tolerance and budget-exhaustion warning).
_RACE_RETRIES = 20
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


def read_existing_key(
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



def load_or_create_key(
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
            return read_existing(p)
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

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # ``exist_ok=True`` accepts a PRE-EXISTING leaf directory with no
    # owner or mode check (``mode=`` applies only when this call
    # creates it). The key FILE defends its own content (O_EXCL 0600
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
                f"chmod go-w {path.parent}",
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

    def __init__(self, seal, path, key_len):
        if seal is not _RETAINED_SEAL:
            raise ExistingKeyRefused("original existing-key construction required")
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

    def _open_owned(self, name, flags, *, directory_fd=None):
        fd = os.open(name, flags, dir_fd=directory_fd)
        # Retain the positively returned descriptor BEFORE fstat can fail.
        record = {"fd": fd, "identity": None, "attempted": False, "unknown": False}
        self._records.append(record)
        record["identity"] = _retained_fd_identity(os.fstat(fd))
        return fd

    def _read_exact(self):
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
                raise ExistingKeyRefused("existing key private parent refused")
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

        A returned fd whose identity could not be captured stays UNKNOWN; do
        not guess-close it. No destructor or later retry repairs uncertainty.
        """
        self._owner()
        errors = []
        for record in reversed(self._records):
            if record["attempted"]:
                continue
            record["attempted"] = True
            try:
                if (record["identity"] is None
                        or _retained_fd_identity(os.fstat(record["fd"])) != record["identity"]):
                    raise ExistingKeyRefused("owned key descriptor identity unknown")
                os.close(record["fd"])
            except BaseException as error:
                record["unknown"] = True
                errors.append(error)
        self._state = "closed"
        self._material = None  # Does not promise Python buffer zeroization.
        _RETAINED_KEYS.discard(self)
        return errors


def prepare_existing_key(path: Path, *, key_len: int):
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
    value = _RetainedExistingKey(_RETAINED_SEAL, _RetainedPath(raw), key_len)
    _RETAINED_KEYS.add(value)
    return value


def is_original_existing_key(value) -> bool:
    """Implementation provenance only; never original-owner authentication."""
    return type(value) is _RetainedExistingKey and value in _RETAINED_KEYS
