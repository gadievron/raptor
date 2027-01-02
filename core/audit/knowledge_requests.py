"""Pipeline-owned knowledge requests from a provisional code review.

These requests ask for information. They carry no confirmation, refutation
or completeness authority, and model-supplied identities are never adopted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from uuid import uuid4

from .refutation_source import SourceIdentity


@dataclass(frozen=True)
class KnowledgeOrigin:
    """Snapshot assigned by the review pipeline before dispatch."""

    pass_id: str
    file: str
    function: str
    line_start: int
    line_end: int
    source_identity: SourceIdentity | None


@dataclass(frozen=True)
class KnowledgeRequest:
    request_id: str
    origin: KnowledgeOrigin
    kind: Literal["target_study", "language_reference"]
    subject: str
    context: str
    priority: str
    resolution: str = ""
    entry_id: str | None = None
    source_line: int | None = None


@dataclass(frozen=True)
class RejectedKnowledgeRequest:
    field: str
    index: int | None
    reason: str
    count: int = 1


@dataclass(frozen=True)
class KnowledgeBatch:
    accepted: tuple[KnowledgeRequest, ...]
    rejected: tuple[RejectedKnowledgeRequest, ...]


_QUESTION_START = re.compile(r"(?:does|do|did|is|are|was|were|can|could|would|should|has|have|how|why|what|when|where|which)\s", re.I)
_PRIORITIES = frozenset(("critical", "high", "normal", "low"))
_MAX_PER_FIELD = 16


def _bounded_field_text(item: dict, name: str, limit: int, *, required: bool = True) -> str | None:
    value = item.get(name, "" if not required else None)
    if not isinstance(value, str) or len(value) > limit:
        return None
    try:
        if len(value.encode("utf-8")) > limit:
            return None
    except UnicodeEncodeError:
        return None
    value = value.strip()
    return value if value or not required else None


def _identifier_subject(subject: str) -> bool:
    """Bound qualified lookup tokens without asserting language validity.

    Python identifier shape and Go's Letter/Nd shape overlap but differ.
    Keep their spelling unchanged; current-source resolution still owns
    association with an actual declaration. This is not normalisation.
    """
    for part in re.split(r"::|\.", subject):
        if part.isidentifier():
            continue
        if not part or not (part[0] == "_" or part[0].isalpha()):
            return False
        if not all(char == "_" or char.isalpha() or char.isdecimal() for char in part):
            return False
    return True


def register_requests(review: object, origin: KnowledgeOrigin) -> KnowledgeBatch:
    """Admit bounded subjects/topics with exact pipeline origin and fresh IDs.

    Legacy question-shaped reading-list items are rejected visibly rather
    than heuristically rewritten or sent to a paid classifier. This cannot
    recognise every semantically misrouted subject; the reviewer schema and
    source-study prompt must also state the boundary.
    """
    if not isinstance(review, dict):
        return KnowledgeBatch((), ())
    accepted = []
    rejected = []
    seen: dict[tuple, str] = {}
    fields: tuple[tuple[str, Literal["target_study", "language_reference"]], ...] = (
        ("reading_list", "target_study"), ("language_reference_requests", "language_reference"))
    for field, kind in fields:
        rows = review.get(field, [])
        if not isinstance(rows, list):
            rejected.append(RejectedKnowledgeRequest(field, None, "expected_array"))
            continue
        if len(rows) > _MAX_PER_FIELD:
            rejected.append(RejectedKnowledgeRequest(field, None, "request_limit", len(rows) - _MAX_PER_FIELD))
        for index, item in enumerate(rows[:_MAX_PER_FIELD]):
            def refuse(reason: str) -> None:
                rejected.append(RejectedKnowledgeRequest(field, index, reason))

            if not isinstance(item, dict):
                refuse("expected_object")
                continue
            subject = _bounded_field_text(item, "subject" if kind == "target_study" else "topic", 96 if kind == "target_study" else 512)
            context = _bounded_field_text(item, "context" if kind == "target_study" else "needed_for", 1000, required=False)
            # Structured decoders materialise omitted optional properties as
            # None. Keep their existing omission defaults, without repairing
            # malformed required text or unknown enum values.
            priority = item.get("priority")
            if priority is None:
                priority = "normal"
            if subject is None or context is None or not isinstance(priority, str) or priority not in _PRIORITIES:
                refuse("invalid_request_fields")
                continue
            resolution = ""
            entry_id = None
            source_line = None
            if kind == "target_study":
                resolution = item.get("resolution", "identifier")
                if resolution not in ("identifier", "concept"):
                    refuse("invalid_resolution")
                    continue
                if "?" in subject or "\n" in subject or "\r" in subject or _QUESTION_START.match(subject):
                    refuse("study_requires_subject_not_question")
                    continue
                if resolution == "identifier" and not _identifier_subject(subject):
                    refuse("invalid_identifier_subject")
                    continue
            else:
                entry_id = ("" if item.get("entry_id") is None else
                            _bounded_field_text(item, "entry_id", 96, required=False))
                if entry_id is None:
                    refuse("invalid_reference_id")
                    continue
                entry_id = entry_id or None
                anchor = item.get("source_anchor")
                if anchor is not None:
                    if (not isinstance(anchor, dict)
                            or anchor.get("file") != origin.file
                            or type(anchor.get("line")) is not int
                            or not origin.line_start <= anchor["line"] <= origin.line_end):
                        refuse("anchor_outside_review_material")
                        continue
                    source_line = anchor["line"]
            key = (kind, subject, context, resolution, entry_id, source_line)
            if key in seen:
                # Only a full repeat asks for nothing beyond the accepted request.
                refuse("duplicate_request" if seen[key] == priority else "duplicate_request_priority")
                continue
            seen[key] = priority
            accepted.append(KnowledgeRequest(
                uuid4().hex, origin, kind, subject, context, priority,
                resolution, entry_id, source_line,
            ))
    return KnowledgeBatch(tuple(accepted), tuple(rejected))


def _record_request_rejections(ctx: dict, result: dict) -> None:
    """Snapshot parser refusals before original native outcome publication.

    This is a DATA-only preview using the same strict registrar. Accepted
    preview objects/opaque IDs are discarded, never registered or dispatched.
    No source identity, receipt, G, type/CFG or negative authority is issued.
    """
    from dataclasses import asdict
    from .source_review_only import retain

    result.pop("knowledge_request_loss", None)  # Not a model-authored field.
    # The original renderer owns this occurrence; the empty preview pass ID
    # deliberately cannot substitute for the runtime's actual request origin.
    from .orchestrator import _raw_ihv_review_source
    from core.source.lines import split_lines
    from core.inventory.binary_builder import BINARY_PATH_PREFIX

    # Match AuditKnowledgeRuntime._origin's actual coordinate rules. ctx's
    # optional line_end can be absent/stale; anchors use the rendered source.
    binary = (ctx.get("is_binary") is True or isinstance(ctx.get("file"), str)
              and ctx["file"].startswith(BINARY_PATH_PREFIX))
    start = ctx.get("line_start", 0)
    start = start if not binary and type(start) is int and start >= 1 else 0
    raw = None if binary else _raw_ihv_review_source(ctx.get("source"), start)
    end = start + len(split_lines(raw)) - 1 if isinstance(raw, str) and raw else start
    origin = KnowledgeOrigin("", ctx["file"], ctx["function"], start, end, None)
    rejected = tuple(row for row in register_requests(result, origin).rejected
                     if row.reason != "duplicate_request")
    if not rejected:
        return
    record = {"version": 1, "role": "rejected-knowledge-requests",
              "occurrence": [origin.file, origin.function, origin.line_start],
              "rejected": [asdict(row) for row in rejected[:24]],
              "omitted_rejections": max(0, len(rejected) - 24),
              "authority": "quality-loss-not-negative-evidence"}
    result["knowledge_request_loss"] = record
    result["review_claims"] = retain(result.get("review_claims"), result)
