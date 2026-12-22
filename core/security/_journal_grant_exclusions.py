"""Observed private inode exclusions for original Landlock rule anchors.

This negative check is not policy approval. It does not prove complete mount
alias/namespace coverage, inode continuity, forwarded-FD exclusion or kernel
enforcement. No key bytes are read and no bootstrap FD is retained. Private
Python state assumes a trusted interpreter, not issuer attestation.
"""
from __future__ import annotations

import os
import stat
import sys

from core.llm.budget_errors import LLMBudgetExceededError
from core.security._journal_refusal import (
    JournalProtectionRefused, original_journal_protection_check,
)
from core.security._retirement_exception import exception_state


class OriginalGrantExclusionRefused(JournalProtectionRefused):
    """An original private object must not acquire a native rule grant."""


class OriginalGrantOperationFailed(OriginalGrantExclusionRefused):
    """Failure-only transport preserving one ordinary protection error."""
    def __init__(self, original):
        super().__init__("original grant operation or retirement failed")
        self.original = original


class _DeferredOwnedGrantFailure(OriginalGrantExclusionRefused):
    """Raw failures held until the enclosing ruleset also retires.

    This carries no metadata, permission or policy verdict. The source-owned
    apply closure consumes it only AFTER every remaining close attempt.
    """
    def __init__(self, primary, faults):
        super().__init__("original grant operation did not complete")
        self._raw_primary = primary
        self._raw_faults = tuple(faults)


_MAX_COMPONENTS = 128
_MAX_PATH_BYTES = 16384


def _identity(info):
    value = (info.st_dev, info.st_ino)
    if any(type(part) is not int or part < 0 for part in value):
        raise OriginalGrantExclusionRefused("kernel object identity unavailable")
    return value


def _parts(raw):
    if not isinstance(raw, str) or not str.startswith(raw, "/"):
        raise OriginalGrantExclusionRefused("absolute original rule spelling required")
    if ("\x00" in raw or len(raw) > _MAX_PATH_BYTES
            or len(str.encode(raw, "utf-8")) > _MAX_PATH_BYTES):
        raise OriginalGrantExclusionRefused("bounded original rule spelling required")
    parts = str.split(raw, "/")[1:]
    if raw == "/":
        return ()
    if (len(parts) > _MAX_COMPONENTS
            or any(part in {"", ".", ".."} for part in parts)):
        raise OriginalGrantExclusionRefused("canonical bounded original rule spelling required")
    return tuple(parts)


def _directory(info, uid):
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, uid}
            or stat.S_IMODE(info.st_mode) & 0o022):
        raise OriginalGrantExclusionRefused("protected original directory changed")


def _private_file(info, uid, *, key):
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
            or info.st_nlink != 1
            or (key and (mode & 0o077 or info.st_size != 32))
            or (not key and (mode != 0o600 or not 1 <= info.st_size <= 16384))):
        raise OriginalGrantExclusionRefused("protected original file metadata refused")


def _finish_raw(primary, faults, *, transport_owned=False):
    """Called ONLY after every remaining retirement attempt, never during IO."""
    seen = {id(primary)} if primary is not None else set()
    unique = []
    for error in faults:
        if id(error) not in seen:
            seen.add(id(error))
            unique.append(error)
    primary = exception_state(primary) if primary is not None else None
    faults = [exception_state(error) for error in unique]

    def protected(error):
        return not isinstance(error, Exception) or isinstance(error, LLMBudgetExceededError)

    terminal = primary
    if primary is None or not protected(primary[0]):
        terminal = next((item for item in faults if protected(item[0])),
                        primary or (faults[0] if faults else None))
    if terminal is not None:
        if (transport_owned and not protected(terminal[0])
                and not isinstance(terminal[0], JournalProtectionRefused)):
            # RuntimeError/JournalProtectionRefused, NOT an OSError or
            # ValueError that an individual rule's legacy skip can swallow.
            raise OriginalGrantOperationFailed(terminal[0]) from terminal[0]
        if primary is not None and terminal[0] is primary[0]:
            raise BaseException.with_traceback(terminal[0], terminal[1])
        raise BaseException.with_traceback(terminal[0], terminal[1]) from (
            primary[0] if primary else None
        )


def _expand_deferred(error, seen):
    if type(error) is not _DeferredOwnedGrantFailure:
        return error, []
    if id(error) in seen or len(seen) >= 64:
        return OriginalGrantExclusionRefused("original grant failure nesting refused"), []
    seen.add(id(error))
    primary, faults = _expand_deferred(error._raw_primary, seen)
    for value in error._raw_faults:
        nested_primary, nested_faults = _expand_deferred(value, seen)
        if nested_primary is not None:
            faults.append(nested_primary)
        faults.extend(nested_faults)
    return primary, faults


def finish_original_owned_grants(primary, faults):
    """Select ONLY after anchors and the enclosing ruleset have retired."""
    primary, earlier_faults = _expand_deferred(primary, set())
    for value in faults:
        nested_primary, nested_faults = _expand_deferred(value, set())
        if nested_primary is not None:
            earlier_faults.append(nested_primary)
        earlier_faults.extend(nested_faults)
    _finish_raw(primary, earlier_faults, transport_owned=True)


def retire_original_grant_anchor(fd, primary, *, close):
    """One actual anchor close; defer RAW failure selection until ruleset exit.

    `close` is the original closure's captured syscall incidence, not a
    caller's policy/admission callback. It is called exactly once; an unknown
    consumed effect is never retried, even when it leaves an FD open.
    """
    faults = []
    try:
        close(fd)
    except BaseException as error:
        faults.append(error)
    if primary is not None or faults:
        raise _DeferredOwnedGrantFailure(primary, faults)


def _scratch_open(scope, tokens, name, flags, *, parent=None):
    # The allocator publishes intent before open and owns the returned
    # positive. Nothing adopts it or guesses/retries its native close.
    token = scope.open(name, flags, dir_fd=parent, opener=os.open)
    scope._record(token)
    tokens.append(token)
    return token.fd


def _capture_owned(origin, journal_mac, *, _owner_handles=None):
    # Mechanical presence is refusal ONLY: calling the validating reader
    # lookup here would itself re-read key bytes before refusing.
    # No borrowed reader/writer whose secret may already have loaded. This
    # is a fresh, keyless plan-preparation material participant.
    if (journal_mac._EXISTING_VERIFICATION.get() is not None
            or journal_mac._JOURNAL_MATERIAL.get() is not None):
        raise OriginalGrantExclusionRefused("fresh keyless original material preparation required")
    from core.security.mac_key import _original_metadata_material_custody
    with _original_metadata_material_custody():
        entered = False
        primary = None
        faults = []
        result = None
        try:
            with journal_mac._journal_material_use(
                origin.data_home, writer=False, protect_private_fds=True,
            ) as lease:
                entered = True
                tokens = []
                try:
                    journal_mac._require_material_lease(lease, origin.data_home, False)
                    scope = lease._journal_descriptor_scope
                    if scope is None:
                        raise OriginalGrantExclusionRefused("original metadata descriptor allocator required")
                    scope.require_active()
                    observed_handles = []
                    key_dirs = []
                    for record in lease._records:
                        info = os.fstat(record["fd"])
                        observed_handles.append(_identity(info))
                        if stat.S_ISDIR(info.st_mode):
                            _directory(info, origin.uid)
                            key_dirs.append(_identity(info))
                    key_root = _identity(os.fstat(lease._journal_fd))
                    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
                    # Fixed managed names from the original journal, resume and checklist
                    # consumers, not a caller key array, ambient path or a live
                    # reader locator. O_PATH never reads these payloads. The
                    # journal-side material lease does not, by itself, attest
                    # participation by every resume/checklist writer.
                    key_ids = []
                    for key_name, optional in (
                        ("journal-mac.key", False),
                        ("resume-state-mac.key", True),
                        ("checklist-frame-mac.key", True),
                    ):
                        if optional:
                            try:
                                os.stat(key_name, dir_fd=lease._journal_fd,
                                        follow_symlinks=False)
                            except FileNotFoundError:
                                # Only this non-allocating absence observation
                                # skips optional metadata. An open/fstat race or
                                # uncertain later effect refuses, never mints.
                                continue
                        key_fd = _scratch_open(scope, tokens, key_name, flags,
                                               parent=lease._journal_fd)
                        key_info = os.fstat(key_fd)
                        _private_file(key_info, origin.uid, key=True)
                        key_ids.append(_identity(key_info))

                    config_parts = _parts(origin.registration)
                    if not config_parts:
                        raise OriginalGrantExclusionRefused("fixed registration file required")
                    parent = _scratch_open(scope, tokens, "/", flags | os.O_DIRECTORY)
                    config_dirs = []
                    links = []
                    for name in config_parts[:-1]:
                        info = os.fstat(parent)
                        _directory(info, origin.uid)
                        config_dirs.append(_identity(info))
                        child = _scratch_open(scope, tokens, name, flags | os.O_DIRECTORY,
                                              parent=parent)
                        info = os.fstat(child)
                        _directory(info, origin.uid)
                        links.append((parent, name, _identity(info)))
                        parent = child
                    parent_info = os.fstat(parent)
                    _directory(parent_info, origin.uid)
                    if parent_info.st_uid != origin.uid or stat.S_IMODE(parent_info.st_mode) != 0o700:
                        raise OriginalGrantExclusionRefused("private fixed registration parent required")
                    config_parent = _identity(parent_info)
                    config_dirs.append(config_parent)
                    config_fd = _scratch_open(scope, tokens, config_parts[-1], flags, parent=parent)
                    config_info = os.fstat(config_fd)
                    _private_file(config_info, origin.uid, key=False)
                    config_id = _identity(config_info)
                    links.append((parent, config_parts[-1], config_id))
                    for parent_fd, name, identity in links:
                        if _identity(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != identity:
                            raise OriginalGrantExclusionRefused("fixed registration link changed")
                    journal_mac._require_material_lease(lease, origin.data_home, False)
                    # Separate handle inventory: includes the regular flock sidecar,
                    # not just payload/rule anchors. No new opens or payload reads.
                    for token in tokens:
                        observed_handles.append(_identity(os.fstat(token.fd)))
                    # Observed identities only: no live FD or authority receipt.
                    result = (tuple(dict.fromkeys((*key_dirs, *key_ids))), (key_root,),
                              tuple(dict.fromkeys((*config_dirs, config_id))), (config_parent,))
                except BaseException as error:
                    primary = error
                # Retain RAW errors until WITH has also retired the original
                # participant and registry. Never global-flush a borrowed scope.
                for token in reversed(tokens):
                    try:
                        lease._journal_descriptor_scope.close(token)
                    except BaseException as error:
                        faults.append(error)
        except BaseException as error:
            if entered:
                faults.append(error)  # Later participant/registry retirement.
            else:
                primary = error  # Original manager retires partial acquisition.
        _finish_raw(primary, faults)
        if _owner_handles is not None:
            if type(_owner_handles) is not list:
                raise OriginalGrantExclusionRefused("internal handle observation sink required")
            _owner_handles.extend(dict.fromkeys(observed_handles))
        return result


_PREPARED_POLICY_SEAL = object()


class _PreparedOriginalGrantPolicy:
    """One original owner's retired metadata observations, never permission.

    This is trusted source coordination, not an issuer/capability boundary.
    No descriptor or key payload is held. Only the original preparer creates
    it; consumption also requires the SAME current original origin and final
    rule shape. Copied same-owner contexts remain indistinguishable.
    """
    __slots__ = ("_seal", "_origin", "_snapshot", "_state", "_fault", "_handles")

    def __init__(self, seal, origin, snapshot, handles):
        if seal is not _PREPARED_POLICY_SEAL:
            raise OriginalGrantExclusionRefused("original policy preparer required")
        object.__setattr__(self, "_seal", seal)
        object.__setattr__(self, "_origin", origin)
        object.__setattr__(self, "_snapshot", snapshot)
        object.__setattr__(self, "_handles", handles)
        object.__setattr__(self, "_state", "ready")
        object.__setattr__(self, "_fault", None)

    def __repr__(self):
        return "<retired original grant observations>"

    def __setattr__(self, name, value):
        raise AttributeError("original grant observations are immutable")

    def __delattr__(self, name):
        raise AttributeError("original grant observations are immutable")


def prepare_original_grant_policy():
    """Capture before parent resources, without certifying a final policy.

    The final readable vector does not exist yet. Metadata observations alone
    cannot approve it: the original factory must consume this one-shot object
    after computing the ACTUAL vector. Existing keyless capture retires every
    scratch/material/registry owner before this object can be returned.
    """
    origin_module = sys.modules.get("core.startup._journal_initial_origin")
    journal_mac = sys.modules.get("core.coverage.journal_mac")
    if origin_module is None and journal_mac is None:
        return None
    with original_journal_protection_check():
        origin = (None if origin_module is None
                  else origin_module._initial_journal_origin_if_present())
        if origin is None:
            if journal_mac is not None and (
                    journal_mac._EXISTING_VERIFICATION.get() is not None
                    or journal_mac._JOURNAL_MATERIAL.get() is not None):
                raise OriginalGrantExclusionRefused("original initial configuration association required")
            return None
        if journal_mac is None:
            from core.coverage import journal_mac
        handles = []
        snapshot = _capture_owned(origin, journal_mac, _owner_handles=handles)
        _validate_snapshot(snapshot)
        if origin_module._initial_journal_origin_if_present() is not origin:
            raise OriginalGrantExclusionRefused("original policy preparation owner changed")
        return _PreparedOriginalGrantPolicy(_PREPARED_POLICY_SEAL, origin, snapshot, tuple(handles))


def prepare_original_fd_checker(prepared):
    """Negative observed-owner check, captured in parent; never closes an FD.

    This is no credential or all-alias proof. Cooperative callers must not
    close/recycle borrowed descriptors until the synchronous call returns.
    The child closure performs only fstat and tuple comparison: no discovery,
    imports, current-origin lookup, locks or payload reads after fork.
    """
    if (type(prepared) is not _PreparedOriginalGrantPolicy
            or prepared._seal is not _PREPARED_POLICY_SEAL
            or prepared._state != "ready" or prepared._fault is not None):
        raise OriginalGrantExclusionRefused("ready original observations required")
    module = sys.modules.get("core.startup._journal_initial_origin")
    if module is None or module._initial_journal_origin_if_present() is not prepared._origin:
        raise OriginalGrantExclusionRefused("original handle preparation owner changed")
    identities = prepared._handles
    if type(identities) is not tuple or not identities or len(identities) > 1024:
        raise OriginalGrantExclusionRefused("bounded original handle observations required")
    for value in identities:
        if (type(value) is not tuple or len(value) != 2
                or any(type(part) is not int or part < 0 for part in value)):
            raise OriginalGrantExclusionRefused("original handle identity shape required")
    fstat = os.fstat
    refused = OriginalGrantExclusionRefused

    def reject_known_owner_fd(descriptor):
        if type(descriptor) is not int or descriptor < 0:
            raise refused("original descriptor integer required")
        try:
            info = fstat(descriptor)
        except OSError as error:
            raise refused("original descriptor metadata unavailable") from error
        if (info.st_dev, info.st_ino) in identities:
            raise refused("forwarding an observed original owner handle refused")
        return descriptor

    return reject_known_owner_fd


def normalize_original_stdio(value, *, sentinels, inherited, check):
    """Parent resolves a borrowed fileobject ONCE and forwards that integer.

    Only actual forwarding sites call this; ignored capture destinations do
    not acquire callbacks. Sentinels are source-owned subprocess constants.
    """
    if value is None:
        if inherited is not None:
            check(inherited)
        return None
    if type(value) is int and value in sentinels:
        return value
    try:
        descriptor = value if type(value) is int else value.fileno()
    except (AttributeError, OSError) as error:
        raise OriginalGrantExclusionRefused("original stdio descriptor unavailable") from error
    return check(descriptor)


def consume_original_grant_policy(prepared, *, reads_restricted):
    """Consume retired facts once; final unrestriction/owner drift refuses.

    This does not authorize launch or prove epoch/namespace/FD continuity.
    Failure is sticky even after environmental conditions are restored.
    """
    if type(prepared) is not _PreparedOriginalGrantPolicy:
        raise OriginalGrantExclusionRefused("original prepared policy object required")
    if prepared._fault is not None:
        raise prepared._fault
    if prepared._state != "ready":
        fault = OriginalGrantExclusionRefused("original policy preparation already consumed")
        object.__setattr__(prepared, "_fault", fault)
        object.__setattr__(prepared, "_state", "failed")
        raise fault
    object.__setattr__(prepared, "_state", "consuming")
    try:
        with original_journal_protection_check():
            module = sys.modules.get("core.startup._journal_initial_origin")
            origin = None if module is None else module._initial_journal_origin_if_present()
            journal_mac = sys.modules.get("core.coverage.journal_mac")
            if journal_mac is not None and (
                    journal_mac._EXISTING_VERIFICATION.get() is not None
                    or journal_mac._JOURNAL_MATERIAL.get() is not None):
                raise OriginalGrantExclusionRefused("fresh keyless final policy required")
            if (prepared._seal is not _PREPARED_POLICY_SEAL
                    or origin is None or origin is not prepared._origin):
                raise OriginalGrantExclusionRefused("original policy preparation owner changed")
            if reads_restricted is not True:
                raise OriginalGrantExclusionRefused("original key requires read-restricted final rules")
            snapshot = prepared._snapshot
            _validate_snapshot(snapshot)
    except BaseException as error:
        object.__setattr__(prepared, "_fault", error)
        object.__setattr__(prepared, "_state", "failed")
        object.__setattr__(prepared, "_snapshot", None)
        object.__setattr__(prepared, "_origin", None)
        raise
    object.__setattr__(prepared, "_snapshot", None)
    object.__setattr__(prepared, "_origin", None)
    object.__setattr__(prepared, "_state", "consumed")
    return snapshot


def capture_original_grant_exclusions(*, reads_restricted):
    """Observe original metadata before native rule/target preparation.

    Default unowned calls do no account/config/key discovery. Selected calls
    require a fresh readonly original participant; no key load/mint/read is
    permitted here. This snapshot cannot authorize native execution.
    """
    origin_module = sys.modules.get("core.startup._journal_initial_origin")
    journal_mac = sys.modules.get("core.coverage.journal_mac")
    if origin_module is None and journal_mac is None:
        return None
    with original_journal_protection_check():
        origin = (None if origin_module is None
                  else origin_module._initial_journal_origin_if_present())
        if origin is None:
            if journal_mac is not None and (
                    journal_mac._EXISTING_VERIFICATION.get() is not None
                    or journal_mac._JOURNAL_MATERIAL.get() is not None):
                raise OriginalGrantExclusionRefused("original initial configuration association required")
            return None
        if reads_restricted is not True:
            raise OriginalGrantExclusionRefused("original key requires read-restricted final rules")
        if journal_mac is None:
            from core.coverage import journal_mac
        return _capture_owned(origin, journal_mac)


def _validate_snapshot(snapshot):
    if type(snapshot) is not tuple or len(snapshot) != 4:
        raise OriginalGrantExclusionRefused("original captured exclusion shape required")
    for group in snapshot:
        if type(group) is not tuple or not group or len(group) > 256:
            raise OriginalGrantExclusionRefused("bounded original exclusions required")
        for value in group:
            if (type(value) is not tuple or len(value) != 2
                    or any(type(part) is not int or part < 0 for part in value)):
                raise OriginalGrantExclusionRefused("original exclusion identity shape required")


def reject_original_grant_anchor(snapshot, anchor, ancestry, *, read_or_exec, write):
    """Negative observed-inode/ancestry check; NOT an admission predicate.

    Anchor-in-private-ancestors denies grants ABOVE a protected object.
    Private-root-in-walk denies grants BELOW it. Intersecting both ancestor
    chains would wrongly deny every path through '/'; do not do that.
    Mount aliases and out-of-band inode/namespace changes remain unproven.
    """
    _validate_snapshot(snapshot)
    if (type(read_or_exec) is not bool or type(write) is not bool
            or type(ancestry) is not tuple or not ancestry):
        raise OriginalGrantExclusionRefused("actual original rule mode and walk required")
    key_ancestors, key_roots, config_ancestors, config_roots = snapshot
    if ((read_or_exec or write)
            and (anchor in key_ancestors or any(value in key_roots for value in ancestry))):
        raise OriginalGrantExclusionRefused("native rule reaches private journal material")
    if write and (anchor in config_ancestors
                  or any(value in config_roots for value in ancestry)):
        raise OriginalGrantExclusionRefused("native rule can change original registration")


def open_original_checked_grant(canonical, snapshot, *, read_or_exec, write,
                                _defer_failure=False):
    """Open/check the ACTUAL child rule anchor and walked directory chain.

    No imports, context lookup, parent lock or key material operation occurs
    here. Fresh unreturned child FDs have one close attempt; a close fault may
    leave one open and is FAILURE, never success or permission to exec. No
    retry/recycled-foreign-FD/hostile-in-process/atomic-close guarantee exists.
    """
    fd = nxt = None
    primary = None
    faults = []
    result = None
    ancestry = []
    try:
        _validate_snapshot(snapshot)
        if type(_defer_failure) is not bool:
            raise OriginalGrantExclusionRefused("original owned failure mode required")
        parts = _parts(canonical)
        flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open("/", flags | os.O_DIRECTORY)
        ancestry.append(_identity(os.fstat(fd)))
        for name in parts:
            nxt = os.open(name, flags, dir_fd=fd)
            info = os.fstat(nxt)
            if stat.S_ISLNK(info.st_mode):
                raise OriginalGrantExclusionRefused("original rule walk encountered a symlink")
            ancestry.append(_identity(info))
            old, fd, nxt = fd, nxt, None
            # Consume BEFORE close: unknown close effect never retries old.
            os.close(old)
        info = os.fstat(fd)
        reject_original_grant_anchor(snapshot, _identity(info), tuple(ancestry),
                                     read_or_exec=read_or_exec, write=write)
        result, fd = (fd, stat.S_ISDIR(info.st_mode)), None
    except BaseException as error:
        primary = error
        if fd is None and result is not None:
            # Still local/unreturned if an interruption followed tuple
            # construction; no caller has received this fresh positive.
            fd, result = result[0], None
    for owned in (nxt, fd):
        if owned is not None:
            try:
                os.close(owned)
            except BaseException as error:
                faults.append(error)
    if primary is not None or faults:
        if _defer_failure is True:
            # No classification/exception metadata until the enclosing
            # ruleset's final close has also been attempted.
            raise _DeferredOwnedGrantFailure(primary, faults)
        finish_original_owned_grants(primary, faults)
    return result
