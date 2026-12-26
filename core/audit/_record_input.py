"""Read file-mediated record text under the original existing-key scope.

Only the actual opened input object is admitted before payload consumption.
This helper is not a root selector, a file-history attestation or confinement
of other host credentials. Caller integration and supported resource policy
remain distinct from these mechanical checks.
"""
from __future__ import annotations

import errno
import os
import stat
from contextlib import contextmanager

from core.security.mac_key import ExistingKeyRefused, _strict_owned_key_fd as _owned_key_fd
from core.security._journal_refusal import JournalProtectionRefused

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_READ_CHUNK = 64 * 1024


class RecordInputRefused(JournalProtectionRefused):
    """Record DATA must not consume the original protected managed keys."""


def _original_input_owner(out_dir):
    from core.coverage import journal_mac
    from core.security.mac_key import _original_parent_data_file_identities
    _original_parent_data_file_identities()  # Before any original DATA open.
    owner = journal_mac.require_existing_key_verification(out_dir=out_dir)
    descriptor_scope = owner._key._descriptor_scope
    if descriptor_scope is None:
        raise ExistingKeyRefused("original record descriptor custody required")
    descriptor_scope.require_active()
    return owner, descriptor_scope


def original_record_path_status(path, *, out_dir, follow_symlinks=True):
    """Optional absence only for FileNotFoundError, under the actual owner.

    This is discovery, not admission of later payload or an atomic snapshot.
    Other metadata faults propagate unchanged outside lenient parse catches.
    """
    owner, _scope = _original_input_owner(out_dir)
    try:
        info = os.stat(os.fspath(path), follow_symlinks=follow_symlinks)
    except FileNotFoundError:
        info = None
    current, _scope = _original_input_owner(out_dir)
    if current is not owner:
        raise ExistingKeyRefused("original metadata discovery association changed")
    return info


def original_record_resolved_status(path, *, out_dir):
    """POSIX discovery with missing components allowed, other faults visible.

    Unlike best-effort realpath, lstat/readlink errors cannot turn into a
    fallback spelling. Forty link traversals match the supported Linux path
    profile; this is no deadline or protection against namespace races.
    No Python 3.14-only ALLOW_MISSING facility is assumed.
    """
    from pathlib import Path
    owner, _scope = _original_input_owner(out_dir)
    raw = os.fspath(path)
    if not os.path.isabs(raw):
        raw = os.path.join(os.getcwd(), raw)
    pending = raw.split("/")[::-1]
    resolved = "/"
    last_info = original_record_path_status(resolved, out_dir=out_dir, follow_symlinks=False)
    links = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            resolved = os.path.dirname(resolved)
            last_info = original_record_path_status(resolved, out_dir=out_dir, follow_symlinks=False)
            continue
        candidate = os.path.join(resolved, part)
        info = original_record_path_status(candidate, out_dir=out_dir, follow_symlinks=False)
        if info is not None and stat.S_ISLNK(info.st_mode):
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, "original metadata symlink limit exceeded", candidate)
            target = os.readlink(candidate)
            if os.path.isabs(target):
                resolved = "/"
                last_info = original_record_path_status(
                    resolved, out_dir=out_dir, follow_symlinks=False,
                )
            pending.extend(target.split("/")[::-1])
            continue
        # Every remaining raw component requires this object to be a
        # directory, including a trailing separator or dot. Keep empty
        # components from both the input and each expanded symlink target:
        # stripping them would turn a POSIX ENOTDIR into a file read.
        if (info is not None and not stat.S_ISDIR(info.st_mode)
                and pending):
            raise NotADirectoryError(errno.ENOTDIR, "original metadata parent is not a directory", candidate)
        resolved = candidate
        last_info = info
    current, _scope = _original_input_owner(out_dir)
    if current is not owner:
        raise ExistingKeyRefused("original metadata resolution association changed")
    return Path(resolved), last_info


def original_record_resolve(path, *, out_dir):
    """Resolve without discarding nonabsence discovery faults."""
    return original_record_resolved_status(path, out_dir=out_dir)[0]


def _admit_managed_input(owner, out_dir, fd):
    """Exclude three current canonical managed secret inodes before bytes.

    Resume/checklist identities are metadata-only under the retained private
    appdir FD; this never verifies, loads, mints or creates their material. This assumes
    cooperative canonical-file changes, not discovery of retired/historical
    secret aliases or exclusion of arbitrary host credentials.
    """
    current, scope = _original_input_owner(out_dir)
    if current is not owner or scope is not owner._key._descriptor_scope:
        raise ExistingKeyRefused("original managed input association changed")
    # Fixed selected-root purpose names are source policy, not caller DATA.
    # Purpose-verifier integration is separate: this negative check neither
    # loads nor creates resume/checklist material or accepts a key locator.
    expected_parent = owner._data_home / "raptor"
    resume_path = expected_parent / "resume-state-mac.key"
    parent = os.fstat(owner._key._parent_fd)
    named_parent = os.stat(expected_parent, follow_symlinks=False)
    if (not stat.S_ISDIR(parent.st_mode) or not stat.S_ISDIR(named_parent.st_mode)
            or (parent.st_dev, parent.st_ino) != (named_parent.st_dev, named_parent.st_ino)):
        raise ExistingKeyRefused("original managed input parent changed")
    actual = os.fstat(fd)
    from core.security.mac_key import _original_parent_data_file_identities
    # Revalidate strong current/prior models + selected-store identities on
    # the SAME DATA FD before any payload, decoder or source hash receives it.
    if (actual.st_dev, actual.st_ino, stat.S_IFMT(actual.st_mode)) in _original_parent_data_file_identities():
        raise RecordInputRefused("protected config or store file cannot be record input")
    protected = os.fstat(owner._key._key_fd)
    if (actual.st_dev, actual.st_ino) == (protected.st_dev, protected.st_ino):
        raise RecordInputRefused("protected managed key cannot be record input")
    # Fixed names from the two additional current original consumers, not
    # an ambient caller key list. This samples canonical objects only; it is
    # not namespace-atomic or discovery of retired/historical secret aliases.
    for key_name in (resume_path.name, "checklist-frame-mac.key"):
        try:
            managed = os.stat(key_name, dir_fd=owner._key._parent_fd,
                              follow_symlinks=False)
        except FileNotFoundError:
            managed = None  # genuine absence: no creation or fallback
        if managed is not None:
            if not stat.S_ISREG(managed.st_mode):
                raise RecordInputRefused("regular managed key required")
            if (actual.st_dev, actual.st_ino) == (managed.st_dev, managed.st_ino):
                raise RecordInputRefused("protected managed key cannot be record input")
    current, current_scope = _original_input_owner(out_dir)
    if current is not owner or current_scope is not scope:
        raise ExistingKeyRefused("original managed input association changed")
    return actual


def _admit_open_input(owner, out_dir, fd):
    actual = _admit_managed_input(owner, out_dir, fd)
    if not stat.S_ISREG(actual.st_mode):
        raise RecordInputRefused("regular file record input required")
    if actual.st_size > _MAX_TEXT_BYTES:
        raise RecordInputRefused("record text input byte bound exceeded")
    return actual


def read_original_record_text(path, *, out_dir):
    """Consume the same admitted FD; never check a name then reopen it.

    File symlinks retain the ordinary file-input behavior, but the resulting
    object must pass the actual key-identity exclusion before its first read.
    This supplies no stdin/buffer provenance or generic source-hash policy.
    Reads are byte-bounded, not a deadline on blocking filesystem syscalls.
    """
    owner, descriptor_scope = _original_input_owner(out_dir)
    child = descriptor_scope.open(  # raw-open: Owned FD is key-excluded and byte-bounded before reading.
        os.fspath(path), os.O_RDONLY | os.O_NONBLOCK, opener=os.open)
    descriptor_scope._record(child)  # invalid ACK refuses; no raw fallback
    with _owned_key_fd(child.fd, terminal_type=owner._budget_type, child_token=child):
        _admit_open_input(owner, out_dir, child.fd)
        chunks = []
        total = 0
        while total <= _MAX_TEXT_BYTES:
            value = os.read(child.fd, min(_READ_CHUNK, _MAX_TEXT_BYTES + 1 - total))
            if type(value) is not bytes:
                raise RecordInputRefused("original byte reader result required")
            if value == b"":
                break
            chunks.append(value)
            total += len(value)
        if total > _MAX_TEXT_BYTES:
            raise RecordInputRefused("record text input byte bound exceeded")
        current, _descriptor_scope = _original_input_owner(out_dir)
        if current is not owner:
            raise ExistingKeyRefused("original record input association changed")
        text = b"".join(chunks).decode("utf-8")
        # Match ordinary read_text's universal-newline conversion.
        return text.replace("\r\n", "\n").replace("\r", "\n")


@contextmanager
def _original_record_data_fd(path, *, out_dir, nofollow=True):
    """Existing regular DATA only; no create/truncate/write flags accepted.

    This is a private mechanical exclusion check under the actual original
    scope, not a root/issuer token supplied by metadata or a caller callback.
    """
    owner, descriptor_scope = _original_input_owner(out_dir)
    flags = os.O_RDONLY | os.O_NONBLOCK
    if nofollow:
        flags |= os.O_NOFOLLOW
    child = descriptor_scope.open(os.fspath(path), flags, opener=os.open)  # raw-open: Owned FD passes key exclusion and regular-file validation before use.
    descriptor_scope._record(child)
    with _owned_key_fd(child.fd, terminal_type=owner._budget_type, child_token=child):
        actual = _admit_managed_input(owner, out_dir, child.fd)
        if not stat.S_ISREG(actual.st_mode):
            raise RecordInputRefused("regular original record DATA required")
        yield child.fd
        current, _ = _original_input_owner(out_dir)
        if current is not owner:
            raise ExistingKeyRefused("original DATA association changed")


def read_original_record_bytes(path, *, out_dir, max_bytes, nofollow=True):
    """Existing metadata bytes, with caller's explicit bounded schema budget.

    No UTF-8/newline/BOM transform is performed: original metadata parsers
    retain those semantics. This is not the 4MiB body-text reader.
    """
    if type(max_bytes) is not int or not 0 < max_bytes <= 256 * 1024 * 1024:
        raise RecordInputRefused("bounded original metadata budget required")
    with _original_record_data_fd(path, out_dir=out_dir, nofollow=nofollow) as fd:
        if os.fstat(fd).st_size > max_bytes:
            raise RecordInputRefused("original metadata byte bound exceeded")
        chunks = []
        total = 0
        while total <= max_bytes:
            value = os.read(fd, min(_READ_CHUNK, max_bytes + 1 - total))
            if type(value) is not bytes:
                raise RecordInputRefused("original byte reader result required")
            if value == b"":
                break
            chunks.append(value)
            total += len(value)
        if total > max_bytes:
            raise RecordInputRefused("original metadata byte bound exceeded")
        return b"".join(chunks)




def read_original_record_beneath_text(root, relative, *, out_dir, max_bytes):
    """Contained source read with intent-before-open for EVERY owned FD.

    This is the strict per-component openat route: no target symlink,
    dot-dot traversal, absolute relative name, fallback to ambient reopen,
    unregistered stream or native openat2 call. Root and all component FDs
    remain pinned until the same admitted final FD has been consumed.
    Resource/syscall-time and namespace limits remain separate.
    """
    from pathlib import PurePosixPath
    if type(max_bytes) is not int or not 0 < max_bytes <= 16 * 1024 * 1024:
        raise RecordInputRefused("bounded attribution input required")
    spelling = os.fspath(relative)
    if type(spelling) is not str or "\x00" in spelling:
        raise RecordInputRefused("relative attribution input required")
    path = PurePosixPath(spelling)
    parts = tuple(part for part in path.parts if part not in ("", "."))
    if path.is_absolute() or not parts or ".." in parts or len(parts) > 64:
        raise RecordInputRefused("contained attribution input required")
    owner, scope = _original_input_owner(out_dir)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    def consume(name, remaining, parent_fd=None):
        flags = directory_flags if remaining else file_flags
        token = scope.open(name, flags, dir_fd=parent_fd, opener=os.open)  # raw-open: Component-wise nofollow openat; final FD is key-excluded before bounded read.
        scope._record(token)
        # Consumer owns the original positive token immediately; first-fstat
        # faults still traverse the reviewed one-shot provisional retirement.
        with _owned_key_fd(token.fd, terminal_type=owner._budget_type, child_token=token):
            current, _ = _original_input_owner(out_dir)
            if current is not owner:
                raise ExistingKeyRefused("original attribution association changed")
            actual = os.fstat(token.fd)
            if remaining:
                if not stat.S_ISDIR(actual.st_mode):
                    raise RecordInputRefused("attribution directory required")
                return consume(remaining[0], remaining[1:], token.fd)
            actual = _admit_managed_input(owner, out_dir, token.fd)
            if not stat.S_ISREG(actual.st_mode):
                raise RecordInputRefused("regular attribution input required")
            # Attribution already deliberately truncates a source prefix;
            # it never authorizes absence/history and never reads the tail.
            chunks, total = [], 0
            while total < max_bytes:
                chunk = os.read(token.fd, min(_READ_CHUNK, max_bytes - total))
                if type(chunk) is not bytes:
                    raise RecordInputRefused("original attribution bytes required")
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            current, _ = _original_input_owner(out_dir)
            if current is not owner:
                raise ExistingKeyRefused("original attribution association changed")
            return b"".join(chunks).decode("utf-8", errors="replace"), total == max_bytes

    # Root is opened by the same allocator; only root itself may be an
    # absolute original target path. No directory prefix is re-resolved
    # while walking its relative components.
    return consume(os.fspath(root), parts)


@contextmanager
def original_record_checklist_read_lock(checklist_path, *, out_dir):
    """Read-side flock without a write-capable FD, PID stamp or hint reopen.

    This preserves cooperation with existing checklist writers, not complete
    history, material exclusion for artifact writers, durability or a lock
    against a hostile same-UID process. Missing optional sidecar is lockless;
    replacement/open faults after its presence probe refuse without retry.
    """
    from pathlib import Path
    from core.atomic_fs.fs_lock import acquire_flock_bounded, validate_lock_fd
    owner, _scope = _original_input_owner(out_dir)
    lock_path = Path(checklist_path).with_suffix(".lock")
    try:
        os.stat(lock_path, follow_symlinks=False)
    except FileNotFoundError:
        yield
        # Normal exit only: an original body exception propagates unchanged
        # to its owning reader, which still performs all required cleanup.
        current, _scope = _original_input_owner(out_dir)
        if current is not owner:
            raise ExistingKeyRefused("original missing-lock association changed")
        return
    # Closing the independently opened flock FD releases its lock. Explicit
    # LOCK_UN is unnecessary; _owned_key_fd attempts retirement exactly once
    # and preserves the original protected terminal over ordinary faults.
    with _original_record_data_fd(lock_path, out_dir=out_dir) as fd:
        validate_lock_fd(fd, lock_path)
        if not acquire_flock_bounded(
            fd, lock_path, subject="inventory checklist", stamp=False, holder_hint=False,
        ):
            raise RecordInputRefused("original checklist read lock acquisition refused")
        yield

