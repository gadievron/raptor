"""Follow-up reviews that a stopped audit left open, for its resume.

A follow-up review looks again at a function that has a verdict, with context
that arrived later. The verdict in the journal says nothing about the stop, so
the audit log keeps when such a review started and when its answer was dealt
with. The resume reviews the function once more with the saved context.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_ACTION = "follow_up_review"
#: The context field that each kind of follow-up review adds.
_FIELDS = {"live_sinks": "live_sinks", "late_joern": "mechanical_evidence"}
_MAX_CONTEXT = 200_000


def _unit(ctx: dict[str, Any]) -> list[Any]:
    return [ctx["file"], ctx["function"], ctx.get("line_start", 0)]


def _source_digest(ctx: dict[str, Any]) -> str:
    return sha256(str(ctx.get("source") or "").encode("utf-8", "surrogatepass")).hexdigest()


def note_started(out_dir: Path | None, kind: str, ctx: dict[str, Any]) -> None:
    """Keep the context of a follow-up review before its model call."""
    if out_dir is None or not Path(out_dir).is_dir():
        return  # Nothing is kept there that could be resumed.
    from .record import append_audit_log
    value = ctx[_FIELDS[kind]]
    value = value if isinstance(value, str) else sorted(value)
    if len(str(value)) > _MAX_CONTEXT:
        value = None  # The resume then reviews with the context it finds itself.
    append_audit_log(Path(out_dir), {
        "action": _ACTION, "event": "started", "kind": kind, "unit": _unit(ctx), "context": value,
        "source_sha256": _source_digest(ctx),
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")})


def note_settled(out_dir: Path | None, kind: str, ctx: dict[str, Any]) -> None:
    """The answer was used or turned down; a resume must not pay for it again."""
    if out_dir is None or not Path(out_dir).is_dir():
        return
    from .record import append_audit_log
    try:
        append_audit_log(Path(out_dir), {
            "action": _ACTION, "event": "settled", "kind": kind, "unit": _unit(ctx)})
    except OSError:
        logger.warning("the end of a follow-up review could not be recorded; a resume may repeat it",
                       exc_info=True)


def open_follow_ups(out_dir: Path) -> dict[tuple[str, str, int], list[dict[str, Any]]]:
    """Follow-up reviews that started and whose answer the run never dealt with."""
    from .record import load_verified_audit_log

    started: dict[tuple[str, str, int], dict[str, dict[str, Any]]] = {}
    for row in load_verified_audit_log(Path(out_dir)):
        if row.get("action") != _ACTION or row.get("kind") not in _FIELDS:
            continue
        file, function, line = row["unit"]
        kinds = started.setdefault((file, function, line), {})
        if row["event"] == "started":
            kinds[row["kind"]] = row
        else:
            kinds.pop(row["kind"], None)
    if not any(started.values()):
        return {}
    from .review_failures import function_reviews
    reviewed: dict[tuple[str, str, int], str] = {}
    for entry in function_reviews(Path(out_dir)):
        key = (entry.file, entry.function, entry.line_start or 0)
        reviewed[key] = max(reviewed.get(key, ""), entry.ts)
    # A verdict that is newer than the start came from the follow-up review.
    left = {unit: [row for row in kinds.values() if row["ts"] > reviewed.get(unit, "")]
            for unit, kinds in started.items()}
    return {unit: rows for unit, rows in left.items() if rows}


def first_started(out_dir: Path) -> dict[tuple[str, str, int], str]:
    """When the first follow-up review of each function started in this run."""
    from .record import load_verified_audit_log
    first: dict[tuple[str, str, int], str] = {}
    for row in load_verified_audit_log(Path(out_dir)):
        if row.get("action") == _ACTION and row["event"] == "started":
            file, function, line = row["unit"]
            first.setdefault((file, function, line), row["ts"])
    return first


def attach_open_follow_ups(gaps: list[dict[str, Any]], left: dict) -> None:
    """Mark the functions whose follow-up review the resume repeats."""
    for gap in gaps:
        rows = left.get((gap["file"], gap["name"], gap.get("line_start", 0)))
        if rows:
            gap["_open_follow_ups"] = rows
            gap["force_review"] = True


def restore_context(gap: dict[str, Any], ctx: dict[str, Any]) -> None:
    """Give the repeated review the context of the interrupted one."""
    for row in gap.get("_open_follow_ups") or ():
        if row["context"] is not None and row["source_sha256"] == _source_digest(ctx):
            ctx[_FIELDS[row["kind"]]] = row["context"]


def already_repeated(gap: dict[str, Any], kind: str, value: Any) -> bool:
    """Whether this run's first review of the function already had this context."""
    value = value if isinstance(value, str) else sorted(value or ())
    return any(row["kind"] == kind and row["context"] == value
               for row in gap.get("_open_follow_ups") or ())
