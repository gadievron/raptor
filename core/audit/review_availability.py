"""Review-dispatch prerequisites for an available binary implementation view.

These checks use the pipeline's representation metadata, not a detector for
instruction correctness, decompiler fidelity, coverage or program safety.
"""
from __future__ import annotations

from typing import Any

from core.inventory.binary_builder import BINARY_PATH_PREFIX

from .knowledge_calls import KnowledgeCallRefused

_IMPLEMENTATION_VIEWS = frozenset(("decompilation", "disassembly"))


#: A review ran but produced no assessment that could be recorded.
REVIEW_NOT_RECORDED = "Original review completion unavailable; review deferred"
_STORED_ANSWER_REFUSED = "A stored model answer could not be used for a review; review deferred"
_REVIEW_DEFERRAL_REASONS = {
    "stored_answer_altered": _STORED_ANSWER_REFUSED,
    "stored_answer_unfinished": _STORED_ANSWER_REFUSED,
    "stored_answer_not_compared": _STORED_ANSWER_REFUSED,
    "ordinary_G_required_processing_ticket_unavailable": REVIEW_NOT_RECORDED,
    "binary_implementation_unavailable":
        "No implementation view was available for this binary unit; review deferred",
    "binary_module_changed_or_unavailable":
        "Binary module changed or became unavailable; review deferred",
    "binary_occurrence_unavailable":
        "Binary occurrence could not be bound to its module; review deferred",
    "binary_view_identity_unavailable":
        "Binary implementation input could not be bound; review deferred",
    "source_changed_since_listing":
        "Source code changed after the function list was made; review deferred",
    "source_lines_unreadable":
        "Lines of the function could not be read from its file; review deferred",
    "source_written_during_review":
        "Source file was written during the review; review deferred",
}
_ALLOWANCE_DEFERRED = "Knowledge review allowance exhausted"
CALLEE_FOLLOW_UP_OMITTED = (
    "Some callers of suspicious functions were not reviewed again: "
    "the caller or the callee had no model review in this run")
CALLEE_FOLLOW_UP_INTERRUPTED = (
    "Some callers of suspicious functions were not reviewed again: "
    "a re-review of the caller or the callee did not complete")
CALL_GRAPH_MISSING = (
    "Some callers of suspicious functions may not have been reviewed again: "
    "no call graph could be built for some files")
AUDIT_HISTORY_INCOMPLETE = "audit history of the last steps (could not be written)"
SIGNING_KEY_KEPT_BUSY = (
    "some audit records (not signed or not checked, because another process kept the signing key in use)")
#: Shown in the report; the earlier verdict of each function still counts.
DEEPEN_INCOMPLETE = "Some second reviews of suspicious functions did not complete; their first verdicts stand"
DEEPEN_UNSUPPORTED = (
    "Suspicious functions got no second review: it is not available with several models or review passes")
RE_REVIEW_INCOMPLETE = (
    "Some re-reviews with additional evidence did not complete; the earlier verdicts stand")
SYNTHESIS_DEFERRED = (
    "Synthesis follow-up deferred; its source, context or run admission limits require attention.")
PROMOTION_UNAVAILABLE = "Native precondition promotion is unavailable; original assessment retained."
REFERENCE_PACKET_UNAVAILABLE = (
    "Source-issued reference packet is unavailable; original assessment retained.")
CONTINUATION_UNSUPPORTED = (
    "Native continuation family is unsupported; original assessment retained.")
#: The report shows only these fixed texts; any other limitation stays in the log.
REVIEW_DEFERRAL_LIMITATIONS = (
    *_REVIEW_DEFERRAL_REASONS.values(), _ALLOWANCE_DEFERRED, CALLEE_FOLLOW_UP_OMITTED,
    CALLEE_FOLLOW_UP_INTERRUPTED, CALL_GRAPH_MISSING, AUDIT_HISTORY_INCOMPLETE, SIGNING_KEY_KEPT_BUSY, DEEPEN_INCOMPLETE,
    DEEPEN_UNSUPPORTED, RE_REVIEW_INCOMPLETE, SYNTHESIS_DEFERRED,
    PROMOTION_UNAVAILABLE, REFERENCE_PACKET_UNAVAILABLE, CONTINUATION_UNSUPPORTED)


def review_deferral_reason(reason: str) -> str:
    """Return the bounded existing dispatch-refusal disclosure, never raw text."""
    return _REVIEW_DEFERRAL_REASONS.get(reason, _ALLOWANCE_DEFERRED)


def require_binary_implementation(ctx: dict[str, Any]) -> None:
    """Refuse unavailable binary views before spending a reviewer attempt.

    A source context is unaffected. A binary unit needs a declared supported
    view and nonempty implementation text; a name/address placeholder is not
    an implementation review. Admission here establishes no semantic authority.
    """
    file_path = ctx.get("file")
    binary = ctx.get("is_binary") is True or (
        isinstance(file_path, str) and file_path.startswith(BINARY_PATH_PREFIX)
    )
    if not binary:
        return
    representation = ctx.get("representation")
    source = ctx.get("source")
    if (not isinstance(representation, str) or representation not in _IMPLEMENTATION_VIEWS
            or not isinstance(source, str) or not source.strip()):
        raise KnowledgeCallRefused("binary_implementation_unavailable")
    from pathlib import Path

    from .binary_review_scope import BinaryModuleSnapshot

    snapshot = ctx.get("_binary_module_snapshot")
    target = ctx.get("target_path")
    if (not isinstance(snapshot, BinaryModuleSnapshot)
            or not isinstance(target, str) or Path(target).absolute() != snapshot.path
            or not snapshot.current()):
        raise KnowledgeCallRefused("binary_module_changed_or_unavailable")
