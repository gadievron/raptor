"""Bounded code-token hints for ambiguous header and fragment routing.

This is routing evidence, never a declaration or completeness certificate.
The installed C++ grammar identifies complete non-code atoms; recovered or
unsupported atoms retain the old heuristic instead of concealing source.
"""
from __future__ import annotations


_NONCODE_ATOMS = frozenset({
    "comment", "string_literal", "raw_string_literal", "char_literal", "system_lib_string",
})
_MAX_PROBE_NODES = 32_768


def code_probe_view(content: str) -> str | None:
    """Blank proven literal/comment atoms, retaining byte and line coordinates.

    A fresh parser uses the declared grammar factory, never mutable cached
    Parser.language. None preserves the caller's disclosed heuristic fallback.
    No target, preprocessor, compiler or filesystem operation is performed.
    """
    from core.inventory import _ts_cache
    from core.inventory.extractors import _ts_language

    try:
        from tree_sitter import Parser
        language = _ts_language("cpp")
        if language is None or any(language.id_for_node_kind(kind, True) is None
                                   for kind in _NONCODE_ATOMS):
            return None
        raw = content.encode("utf-8")
        tree = _ts_cache.bounded(Parser(language), "header-code-probe").parse(raw)
    except (ImportError, ValueError, TypeError, UnicodeError, _ts_cache.ParseBudgetExceeded):
        return None
    root = tree.root_node
    if (tree.language != language or root.start_byte != 0 or root.end_byte != len(raw)
            or root.text != raw):
        return None
    output = bytearray(raw)
    stack = [root]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _MAX_PROBE_NODES:
            return None
        if node.type in _NONCODE_ATOMS and not node.has_error:
            # A linkage language is actual C++ syntax, unlike quoted prose.
            if (node.type == "string_literal" and node.text == b'"C++"'
                    and node.parent is not None and node.parent.type == "linkage_specification"):
                continue
            for offset in range(node.start_byte, node.end_byte):
                if output[offset] not in (10, 13):
                    output[offset] = 32
            continue
        stack.extend(node.named_children)
    return output.decode("utf-8")
