"""Negative managed-key exclusion at an actual original writer object.

This is not owner admission or a complete namespace/epoch guarantee. The
strict source path requires a genuine original initial selection.
Only metadata for three current canonical purposes is sampled; no key bytes
are read or minted here. Material sampling retires before artifact locking.
"""
from __future__ import annotations

import os
import stat

from core.security._journal_child_descriptors import DescriptorScope, active_scope
from core.security._journal_grant_exclusions import finish_original_owned_grants
from core.security._journal_refusal import (
    JournalProtectionRefused, loaded_original_module, original_journal_protection_check,
)


class JournalDestinationRefused(JournalProtectionRefused):
    """An actual original append object may not consume managed material."""


_SEAL = object()


def _origin_for(root):
    module = loaded_original_module("core.startup._journal_initial_origin")
    origin = module._initial_journal_origin_if_present() if module is not None else None
    if origin is not None:
        module.require_initial_journal_origin(root)
    return origin


def _require(observation):
    from core.coverage import journal_mac
    if type(observation) is not _DestinationObservation or observation._seal is not _SEAL:
        raise JournalDestinationRefused("original destination observations required")
    root = journal_mac._material_data_home(observation._root)
    if root != observation._root or _origin_for(root) is not observation._origin:
        raise JournalDestinationRefused("original destination association changed")
    return journal_mac


class _DestinationObservation:
    """Retired metadata observations, never a successful authority receipt."""
    __slots__ = ("_seal", "_root", "_origin", "_identities")

    def __init__(self, seal, root, origin, identities):
        if seal is not _SEAL:
            raise JournalDestinationRefused("original metadata producer required")
        object.__setattr__(self, "_seal", seal)
        object.__setattr__(self, "_root", root)
        object.__setattr__(self, "_origin", origin)
        object.__setattr__(self, "_identities", identities)

    def __setattr__(self, name, value):
        raise JournalDestinationRefused("immutable destination observations required")

    def __delattr__(self, name):
        raise JournalDestinationRefused("immutable destination observations required")

    def __repr__(self):
        return "<negative original writer destination observations>"

    def check(self, descriptor):
        # A nonmatch grants nothing. The actual held descriptor, not its
        # name followed by a reopen, is compared before any artifact bytes.
        _require(self)
        if type(descriptor) is not int or descriptor < 0:
            raise JournalDestinationRefused("positive original destination required")
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise JournalDestinationRefused("regular original destination required")
        if (info.st_dev, info.st_ino) in self._identities:
            raise JournalDestinationRefused("managed key cannot be an append destination")
        from core.security.mac_key import _original_parent_data_file_identities
        # Live source-owned custody, not the retired canonical observations,
        # supplies current/prior models + installed-store exclusion identities.
        actual_identity = (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))
        if actual_identity in _original_parent_data_file_identities():
            raise JournalDestinationRefused("protected config or store file cannot be an append destination")

    def open(self, path, flags, mode, *, opener):
        """Original source supplies its actual opener; this creates no grant.

        An existing genuine writer may retain its own material/allocator
        lifetime. A fresh destination scope acquires no material lock and
        retires its positive token before returning from the writer.
        """
        handle = _OpenedDestination(self)
        try:
            handle.acquire(path, flags, mode, opener=opener)
        except BaseException as error:
            handle.retire(error, [])
        return handle


class _OpenedDestination:
    """One original allocator token; no retry or borrowed-scope retirement."""
    def __init__(self, observation):
        self.observation = observation
        self.scope = None
        self.token = None
        self.owns_scope = False
        self.retired = False
        self.fd = None

    def acquire(self, path, flags, mode, *, opener):
        journal_mac = _require(self.observation)
        # Reject the actual destination parent before a new allocator or
        # O_CREAT can mutate the installed private inventory. This negative
        # ancestry preflight does not replace the held-FD checks below.
        from core.security._private_key_store import require_original_artifact_directory
        with original_journal_protection_check():
            require_original_artifact_directory(os.path.dirname(os.fspath(path)) or ".")
        material = journal_mac._JOURNAL_MATERIAL.get()
        if material is not None:
            # Never borrow an existing reader or upgrade its mode.
            journal_mac._require_material_lease(material, self.observation._root, True)
            self.scope = material._journal_descriptor_scope
            if self.scope is None or active_scope() is not self.scope:
                raise JournalDestinationRefused("original writer allocator required")
        else:
            if active_scope() is not None:
                raise JournalDestinationRefused("unrelated descriptor scope cannot supply destination")
            self.scope = DescriptorScope()
            self.owns_scope = True  # Retire partial entry too.
            self.scope.enter()
        self.scope.require_active()
        self.token = self.scope.open(path, flags, mode, opener=opener)
        self.scope._record(self.token)
        self.fd = self.token.fd
        self.observation.check(self.fd)

    def retire(self, primary, faults):
        if self.retired:
            raise JournalDestinationRefused("one original destination retirement required")
        self.retired = True
        if self.token is not None:
            try:
                # Allocator remains the sole owner: its known positive is
                # closed once even when the FIRST fstat/check failed.
                self.scope.close(self.token)
            except BaseException as error:
                faults.append(error)
        if self.owns_scope:
            try:
                errors = self.scope.retire()
                if type(errors) is not list or any(not isinstance(e, BaseException) for e in errors):
                    raise JournalDestinationRefused("original destination retirement acknowledgement refused")
                faults.extend(errors)
            except BaseException as error:
                faults.append(error)
        try:
            _require(self.observation)
        except BaseException as error:
            faults.append(error)
        # Callback-free builtin metadata/typed priority only AFTER all close
        # and owned context/registry retirement attempts. No blind FD retry.
        finish_original_owned_grants(primary, faults)


def prepare_original_writer_destination(expected_data_home):
    """Observe known key inodes at the actual strict writer's selected root.

    Existing journal mint already used this SAME explicit root. These
    negative observations do not authenticate a programmatic caller's PATH.
    If an initial origin is present, association with it must stay exact.
    No material lock is added around the later artifact flock/publication.
    """
    from core.coverage import journal_mac
    with original_journal_protection_check():
        root = journal_mac._material_data_home(expected_data_home)
        origin = _origin_for(root)
        if origin is None:
            raise JournalDestinationRefused("original initial destination selection required")
        current = journal_mac._JOURNAL_MATERIAL.get()
        writer = current is not None
        if current is not None:
            journal_mac._require_material_lease(current, root, True)
        identities = []
        with journal_mac._journal_material_use(
            root, writer=writer, protect_private_fds=True,
        ) as lease:
            journal_mac._require_material_lease(lease, root, writer)
            for name, optional in (("journal-mac.key", False),
                                   ("resume-state-mac.key", True),
                                   ("checklist-frame-mac.key", True)):
                try:
                    info = os.stat(name, dir_fd=lease._journal_fd, follow_symlinks=False)
                except FileNotFoundError:
                    if optional:
                        continue
                    raise JournalDestinationRefused("original journal material metadata missing") from None
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) & 0o077):
                    raise JournalDestinationRefused("safe managed material metadata required")
                # nlink>1 is NOT accepted as key usability or authority. Keep
                # its ID so an optional-purpose destination alias reaches the
                # SAME-FD negative check instead of a vacuous early refusal.
                identities.append((info.st_dev, info.st_ino))
            journal_mac._require_material_lease(lease, root, writer)
        if _origin_for(root) is not origin:
            raise JournalDestinationRefused("original destination origin changed")
        return _DestinationObservation(_SEAL, root, origin, tuple(dict.fromkeys(identities)))


def open_original_writer_destination(observation, path, flags, mode, *, opener):
    """Use only actual private observations; no caller callback is a grant."""
    with original_journal_protection_check():
        _require(observation)
    return observation.open(path, flags, mode, opener=opener)
