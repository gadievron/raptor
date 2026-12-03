"""Original-request conditional source observations; no verdict authority."""
from hashlib import sha256
from time import monotonic_ns

from core.inventory._ts_cache import BoundedParser, ParseBudgetExceeded


def _original_php_query_context(ctx):
    """Compute from a genuine original owner, never a caller-provided DTO.

    This is called by the original context formatter. Final original delivery
    recording still binds the actual rendered request and checks fresh custody.
    Any unsupported input or stale owner simply contributes no observation.
    """
    if type(ctx) is not dict or type(ctx.get("language")) is not str or ctx.get("language") != "php":
        return ""
    from .primary_review_input import SourceFoundationUnavailable, native_primary_input
    try:
        receipt = native_primary_input(ctx)
    except SourceFoundationUnavailable:
        # A copied/non-original formatter context gains no observation. The
        # original dispatch's own final delivery checks remain authoritative.
        return ""
    if receipt is None or not receipt.current(ctx):
        return ""
    material = receipt.material
    if (type(material) is not tuple or len(material) != 5
            or material[4] != "php" or receipt.source.root_label != "target"):
        return ""
    from .orchestrator import _raw_ihv_review_source
    from .refutation_source import _SourceSnapshot, SourceIdentity, _capture_source_snapshot
    raw = _raw_ihv_review_source(material[3], material[2])
    snapshot = _capture_source_snapshot(receipt.source.root, receipt.source.file,
        excerpt=raw, line_start=material[2], max_bytes=65536)
    if (type(snapshot) is not _SourceSnapshot or type(snapshot.data) is not bytes
            or type(snapshot.identity) is not SourceIdentity
            or type(snapshot.identity.sha256) is not str
            or snapshot.identity != receipt.source.source_identity):
        return ""
    from ._php_query_slot import (
        _MAX_NODES, _MAX_DEPTH, _PARSE_TIMEOUT_MICROS,
        _physical_name, _observe_numeric_query_slot,
    )
    try:
        from tree_sitter import Parser
        from core.inventory.extractors import _ts_language
        language = _ts_language("php")
        if language is None:
            return ""
        parser = BoundedParser(Parser(language), label="php-query-context",
            budget_s=_PARSE_TIMEOUT_MICROS / 1_000_000)
        if parser.timeout_micros != _PARSE_TIMEOUT_MICROS:
            return ""
        started = monotonic_ns()
        tree = parser.parse(snapshot.data)
        if monotonic_ns() - started > _PARSE_TIMEOUT_MICROS * 1000:
            return ""
        if tree is None or tree.root_node.has_error:
            return ""
        pending = [(tree.root_node, 0)]
        selected = []
        count = 0
        while pending:
            node, depth = pending.pop()
            count += 1
            if count > _MAX_NODES or depth > _MAX_DEPTH or node.child_count > _MAX_NODES - count - len(pending):
                return ""
            if node.type in ("method_declaration", "function_definition"):
                physical = _physical_name(snapshot.data, node)
                if (physical is not None and node.start_point.row + 1 == material[2]
                        and material[1] in (physical, physical.rsplit(".", 1)[-1])):
                    selected.append((physical, (node.start_byte, node.end_byte)))
            pending.extend((child, depth + 1) for child in reversed(node.children))
        if len(selected) != 1:
            return ""
        name, span = selected[0]
        fact = _observe_numeric_query_slot(snapshot.data, file=material[0],
            expected_sha256=snapshot.identity.sha256, qualified_function=name,
            function_span=span, tree=tree)
        if fact is None or not receipt.current(ctx):
            return ""
        # Only producer-issued native fields reach this display path; no ctx
        # token, serialized fact or supplied span can enter the formatter.
        return ("### Conditional query-operand source observation\n"
            f"Captured source SHA256: {sha256(snapshot.data).hexdigest()}; "
            f"query bytes {fact.query_call_span[0]}:{fact.query_call_span[1]}; "
            f"operand bytes {fact.controlled_operand_span[0]}:{fact.controlled_operand_span[1]}.\n"
            "In this captured straight-line source, the sole concatenated variable "
            "operand is assigned immediately from bare strlen of a string formal "
            "parameter. Under successful standard global PHP strlen semantics, "
            "that operand is a nonnegative integer; the original string's SQL "
            "syntax is not that operand's value. This does not establish builtin "
            "availability, PDO class/override behavior, intended row, authorization, "
            "reachability, whole-function safety or any verdict. Independent "
            "unknown requirements and other mechanisms remain separate. This is "
            "conditional captured-source context, not verification evidence.")
    except (ImportError, AttributeError, TypeError, ValueError, UnicodeError, RuntimeError, ParseBudgetExceeded):
        return ""
