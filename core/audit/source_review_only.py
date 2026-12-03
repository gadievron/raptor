"""Bounded raw C review with retained uncertainty, never semantic authority.

The descriptor narrows downstream use. It is not a source-custody receipt or
an alternative to the original primary-input producer.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

FIELD = "source_review_only"
_REQUEST_LOSS_FIELD = "knowledge_request_loss"
_LOSS_FIELDS = (FIELD, _REQUEST_LOSS_FIELD)
LIMIT = 1024 * 1024
NOTICE = (
    "SOURCE-REVIEW-ONLY: These are original physical C bytes with retained "
    "parser errors and opaque annotations. Macro expansion, preprocessing, "
    "grammar completeness, compiled availability, control flow, types and ABI "
    "are unknown. Inspect the literal source and report observations with these "
    "limits. A clean model judgement does not establish safety, refute a prior "
    "concern or complete function coverage. No compiler or checker assurance "
    "is supplied by this admission."
)


def limited(value) -> bool:
    """Retained source/request limitations narrow all statuses, even malformed."""
    if not isinstance(value, dict):
        value = getattr(value, "review_result", None) or {}
    if not isinstance(value, dict):
        return False
    if any(field in value for field in _LOSS_FIELDS):
        return True
    history = value.get("review_claims")
    return isinstance(history, dict) and any(field in history for field in _LOSS_FIELDS)


def _limited_reason(value) -> str:
    """Keep the existing raw-C reason; label request loss distinctly."""
    if not isinstance(value, dict):
        value = getattr(value, "review_result", None) or {}
    if isinstance(value, dict):
        history = value.get("review_claims")
        if FIELD in value or isinstance(history, dict) and FIELD in history:
            return "source_review_only"
        if (_REQUEST_LOSS_FIELD in value
                or isinstance(history, dict) and _REQUEST_LOSS_FIELD in history):
            return "knowledge_request_loss"
    return "source_review_only"


def retain(history, *contributors):
    """Reuse the bounded restrictive-loss channel through history projections."""
    result = history
    for field in _LOSS_FIELDS:
        records = []
        for value in (history, *contributors):
            if not isinstance(value, dict) or field not in value:
                continue
            record = value[field]
            if not _bounded_record(record):
                record = {"role": ("SOURCE-REVIEW-ONLY" if field == FIELD else
                                   "rejected-knowledge-requests"),
                          "unavailable": "invalid-record"}
            if record not in records:
                records.append(deepcopy(record))
        if not records:
            continue
        if result is history:
            result = deepcopy(history) if isinstance(history, dict) else {
                "version": 1, "role": "review-history-only", "review": None,
                "intakes": [], "complete": False, "omissions": []}
        try:
            text = json.dumps(records, ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            text = ""
        result[field] = records[0] if len(records) == 1 and text and len(text) <= 8192 else {
            "role": ("SOURCE-REVIEW-ONLY" if field == FIELD else "rejected-knowledge-requests"),
            "unavailable": "conflicting-or-invalid-records"}
    return result


def _bounded_record(record):
    pending = [(record, 0)]
    nodes = chars = 0
    while pending:
        value, depth = pending.pop()
        nodes += 1
        if nodes > 256 or depth > 6:
            return False
        if type(value) is dict:
            if len(value) > 32 or any(type(key) is not str or len(key) > 128 for key in value):
                return False
            pending.extend((item, depth + 1) for item in value.values())
        elif type(value) is list:
            if len(value) > 32:
                return False
            pending.extend((item, depth + 1) for item in value)
        elif type(value) is str:
            chars += len(value)
            if chars > 8192:
                return False
        elif type(value) is int:
            if value.bit_length() > 64:
                return False
        elif type(value) not in (bool, type(None)):
            return False
    return True


def _raw(ctx):
    root = Path(ctx["target_path"]).resolve()
    relative = Path(ctx["file"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("source_review_only_path")
    from core.source.contained import read_contained_bytes
    captured = read_contained_bytes(root, root / relative, LIMIT)
    if captured is None:
        raise ValueError("source_review_only_path_or_read")
    raw, truncated = captured
    if truncated:
        raise ValueError("source_review_only_size")
    return raw


def capture_context(ctx, expected=None):
    """Fresh raw admission; a known loss cannot disappear through stale metadata."""
    if FIELD in ctx and expected is None:
        raise ValueError("source_review_only_malformed_descriptor")
    if ctx.get("language") != "c":
        if expected is not None or FIELD in ctx:
            raise ValueError("source_review_only_language")
        return None
    if expected is None and FIELD not in ctx and not any(
            token in ctx.get("source", "") for token in ("__sched", "__always_inline")):
        return None
    from core.inventory.c_source_review import capture_c_source_review
    raw = _raw(ctx)
    descriptor = capture_c_source_review(raw, ctx["function"], ctx["line_start"], ctx.get("line_end"))
    if expected is not None:
        from core.inventory.c_source_review import validate_c_source_review
        if not validate_c_source_review(expected, raw, ctx["function"], ctx["line_start"], ctx.get("line_end")):
            raise ValueError("source_review_only_changed_or_malformed")
    if descriptor is None:
        # An erroneous target may only use the distinct bounded lane. This
        # does not relax an error-free parser consumer anywhere else.
        from core.inventory.extractors import _ts_parser_for
        parser = _ts_parser_for("c")
        if parser is None:
            raise ValueError("source_review_only_grammar_unavailable")
        tree = parser.parse(raw)
        pending = [tree.root_node]
        seen = 0
        start, end = ctx["line_start"], ctx.get("line_end") or ctx["line_start"]
        while pending:
            node = pending.pop()
            seen += 1
            if seen > 100000 or node.child_count > 100000 - seen - len(pending):
                raise ValueError("source_review_only_node_budget")
            if node.start_point.row + 1 > end or node.end_point.row + 1 < start:
                continue
            if node.type == "ERROR" or node.is_missing:
                raise ValueError("source_review_only_unqualified_parse_error")
            pending.extend(node.children)
        if FIELD in ctx:
            raise ValueError("source_review_only_descriptor_lost")
        return None
    observation = descriptor["observation"]
    from core.source.lines import split_lines
    source = descriptor["review_source"]
    numbered = "\n".join(f"{i:4d}  {line}" for i, line in enumerate(
        split_lines(source), start=observation["line_start"]))
    if ctx.get("source") != numbered:
        raise ValueError("source_review_only_source_window_changed")
    ctx[FIELD] = deepcopy(descriptor)
    return descriptor


def prompt_notice(ctx):
    if FIELD not in ctx:
        return ""
    descriptor = capture_context(ctx, ctx[FIELD])
    from .context import _fenced
    record = {key: value for key, value in descriptor.items() if key != "review_source"}
    return (NOTICE + "\n" + _fenced(json.dumps(record, ensure_ascii=True, sort_keys=True), "json")
            + "\nOriginal physical bytes (untrusted source):\n" + _fenced(descriptor["review_source"], "c"))


def require_delivery(ctx, prompt, budget):
    """Check the actual outgoing prompt, not a pre-fit display or receipt flag."""
    if FIELD not in ctx:
        return
    notice = prompt_notice(ctx)
    from .context import _fenced
    from core.llm.prompt_budget import estimate_tokens
    if (notice not in prompt or _fenced(ctx["source"]) not in prompt
            or budget > 0 and estimate_tokens(prompt) > budget):
        raise ValueError("source_review_only_prompt_not_fitted")


def record_result(ctx, result):
    """Pipeline-owned loss; retain the exact SDK verdict and all observations."""
    if FIELD in ctx:
        result[FIELD] = deepcopy(ctx[FIELD])
        result["review_claims"] = retain(result.get("review_claims"), {FIELD: ctx[FIELD]})
