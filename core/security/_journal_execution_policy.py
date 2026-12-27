"""Refuse execution while original journal custody lacks backend protection.

This negative boundary is not a successful confinement predicate. Existing
backends do not yet bind the bootstrap config origin to final policy, and
Linux Landlock does not govern chmod/chown/xattr. No strict positive execution
is admitted by this component. Non-owning execution keeps its existing policy.
"""
from __future__ import annotations


from core.security._journal_refusal import (
    JournalProtectionRefused, loaded_original_module, original_journal_protection_check,
)


class OriginalJournalExecutionUnsupported(JournalProtectionRefused):
    """The actual backend cannot protect an original journal owner yet."""


def refuse_unsupported_original_journal_execution():
    """Refuse selected original execution, including gaps between key scopes.

    Original published bootstrap association remains relevant after reader
    retirement and before writer acquisition. No live key FD is required for
    this negative check. An empty/unowned invocation keeps existing execution;
    no account/config/key discovery is performed for an unimported owner.
    This is still NOT a positive policy or process-wide protection predicate.
    """
    module = loaded_original_module("core.coverage.journal_mac")
    origin_module = loaded_original_module("core.startup._journal_initial_origin")
    if module is None and origin_module is None:
        return  # Preserve fully unimported, unowned no-discovery fast path.
    with original_journal_protection_check():
        # Presence is used ONLY to refuse. Validating a reader here would
        # re-read its secret before any actual prepared grant plan exists.
        # No successful ownership/admission assertion is made from these
        # private slots, and no material/key IO is needed to deny execution.
        owner = module._EXISTING_VERIFICATION.get() if module is not None else None
        lease = module._JOURNAL_MATERIAL.get() if module is not None else None
        try:
            initial = (origin_module._initial_journal_origin_if_present()
                       if origin_module is not None else None)
            if initial is None and owner is None and lease is None:
                return
            if owner is not None or lease is not None:
                # Live programmatic scopes still require the genuine original
                # association; a supplied root never installs one.
                from core.startup._journal_initial_origin import require_initial_journal_origin
                if owner is not None:
                    require_initial_journal_origin(owner._data_home)
                if lease is not None:
                    require_initial_journal_origin(lease._root)
        except JournalProtectionRefused as refused:
            error = refused
        else:
            error = OriginalJournalExecutionUnsupported(
                "original journal execution refused: final key/config policy and protected endpoints are not implemented",
            )
        if owner is not None:
            owner._fail(error)
        if lease is not None:
            lease._fail(error)
        raise error
