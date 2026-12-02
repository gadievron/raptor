"""Raw physical C function observations; never grammar or compiler admission.

No tokens are removed or reparsed. Header errors may remain observable when a
literal function declarator and body have exact captured source boundaries.
Unknown annotations can change compiler interpretation; this lane does not
establish definition availability, type/control-flow semantics or eligibility
for a checker that requires an error-free parse.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib


@dataclass(frozen=True)
class CHeaderLimits:
    source_bytes: int = 1024 * 1024
    nodes: int = 100000
    header_bytes: int = 65536
    errors: int = 16
    identifier_chars: int = 256
    declarator_depth: int = 16


@dataclass(frozen=True)
class HeaderError:
    start_byte: int
    end_byte: int
    raw_token: str


@dataclass(frozen=True)
class CPhysicalFunction:
    name: str
    source_sha256: str
    start_byte: int
    end_byte: int
    name_start_byte: int
    name_end_byte: int
    body_start_byte: int
    body_end_byte: int
    line_start: int
    line_end: int
    review_start_byte: int
    review_end_byte: int
    review_sha256: str
    header_errors: tuple[HeaderError, ...]
    opaque_header_identifiers: tuple[str, ...]
    file_has_parse_errors: bool

    @property
    def grammar_complete(self) -> bool:
        return False

    @property
    def annotation_semantics_known(self) -> bool:
        return False

    @property
    def preprocessor_semantics_known(self) -> bool:
        return False

    @property
    def compiler_verified(self) -> bool:
        return False


@dataclass(frozen=True)
class CPhysicalResult:
    status: str
    observation: CPhysicalFunction | None = None
    losses: tuple[str, ...] = ()


def _declarator_name(node, limits):
    current = node.child_by_field_name("declarator")
    functions = 0
    for _ in range(limits.declarator_depth):
        if current is None or current.has_error or current.is_missing:
            return None
        if current.type == "identifier":
            return current if functions == 1 else None
        if current.type not in {"function_declarator", "pointer_declarator", "parenthesized_declarator"}:
            return None
        if current.type == "function_declarator":
            functions += 1
            parameters = current.child_by_field_name("parameters")
            if parameters is None or parameters.has_error:
                return None
        following = current.child_by_field_name("declarator")
        if following is None and current.type == "parenthesized_declarator" and len(current.named_children) == 1:
            following = current.named_children[0]
        current = following
    return None


def observe_c_function(tree, source: bytes, function_name: str, *, line_start: int | None = None,
                       limits: CHeaderLimits = CHeaderLimits()) -> CPhysicalResult:
    """Observe one literal occurrence from the original declared-C parse.

    This cannot satisfy a zero-overlapping-error guard. The original tree and
    bytes remain unchanged; ERROR token spelling and header uncertainty survive.
    Caller-selected line pins identify occurrences, never a compiled variant.
    """
    def refuse(reason):
        return CPhysicalResult("unavailable", losses=(reason,))
    if type(limits) is not CHeaderLimits:
        return refuse("invalid-budget")
    if any(type(value) is not int or value < 1 for value in (
            limits.source_bytes, limits.nodes, limits.header_bytes, limits.errors,
            limits.identifier_chars, limits.declarator_depth)):
        return refuse("invalid-budget")
    if (type(source) is not bytes or len(source) > limits.source_bytes
            or type(function_name) is not str or len(function_name) > limits.identifier_chars
            or not function_name.isidentifier()
            or (line_start is not None and (type(line_start) is not int or line_start < 1))):
        return refuse("source-or-query-budget")
    try:
        source.decode("utf-8")
        from tree_sitter import Tree
        from .extractors import _ts_language
        declared = _ts_language("c")
        if type(tree) is not Tree or declared is None or tree.language != declared:
            return refuse("declared-c-grammar-unavailable-or-mismatched")
        root = tree.root_node
        if root.start_byte != 0 or root.end_byte != len(source) or root.text != source:
            return refuse("tree-source-mismatch")
    except (ImportError, AttributeError, ValueError, UnicodeError):
        return refuse("captured-c-tree-unavailable")
    pending = [root]
    matched = []
    seen = 0
    while pending:
        node = pending.pop()
        seen += 1
        if seen > limits.nodes:
            return refuse("node-budget")
        if node.type == "function_definition" and (line_start is None or node.start_point.row + 1 == line_start):
            ident = _declarator_name(node, limits)
            if ident is not None and ident.text == function_name.encode("utf-8"):
                matched.append((node, ident))
                if len(matched) > 1:
                    return CPhysicalResult("ambiguous", losses=("multiple-physical-occurrences",))
        if node.child_count > limits.nodes - seen - len(pending):
            return refuse("node-budget")
        pending.extend(reversed(node.children))
    if not matched:
        return CPhysicalResult("missing", losses=("literal-function-declarator-unavailable",))
    node, ident = matched[0]
    body = node.child_by_field_name("body")
    declarator = node.child_by_field_name("declarator")
    if (declarator is None or body is None or body.type != "compound_statement" or body.has_error or body.is_missing
            or node.end_byte != body.end_byte or body.start_byte - node.start_byte > limits.header_bytes
            or not node.start_byte <= declarator.start_byte <= ident.start_byte < ident.end_byte <= declarator.end_byte <= body.start_byte < body.end_byte
            or source[body.start_byte:body.start_byte + 1] != b"{"
            or source[body.end_byte - 1:body.end_byte] != b"}"):
        return refuse("literal-body-or-header-boundary-unavailable")
    parent = node.parent
    while parent is not None:
        if parent.type == "function_definition":
            return refuse("nested-c-function-unmodelled")
        parent = parent.parent
    errors = []
    opaque: set[str] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if item.is_missing:
            return refuse("missing-candidate-token")
        if item.type == "ERROR":
            token = source[item.start_byte:item.end_byte].decode("utf-8")
            if (item.parent != node or item.end_byte > declarator.start_byte
                    or len(token) > limits.identifier_chars or not token.isidentifier()):
                return refuse("header-error-shape-unmodelled")
            errors.append(HeaderError(item.start_byte, item.end_byte, token))
            if len(errors) > limits.errors:
                return refuse("header-error-budget")
        if item.type in {"identifier", "type_identifier"} and item.end_byte <= declarator.start_byte:
            token = source[item.start_byte:item.end_byte].decode("utf-8")
            if token.startswith("__"):
                if len(token) > limits.identifier_chars or (token not in opaque and len(opaque) >= limits.errors):
                    return refuse("opaque-header-identifier-budget")
                opaque.add(token)
        pending.extend(reversed(item.children))
    review_start = source.rfind(b"\n", 0, node.start_byte) + 1
    newline = source.find(b"\n", node.end_byte)
    review_end = len(source) if newline < 0 else newline + 1
    if (source[review_start:node.start_byte].strip(b" \t\r")
            or source[node.end_byte:review_end].strip(b" \t\r\n")):
        return refuse("physical-review-lines-not-isolated")
    losses = ["c-annotation-semantics-unknown", "c-preprocessor-semantics-unknown"]
    if errors:
        losses.append("c-header-parse-errors-retained")
    observation = CPhysicalFunction(
        function_name, hashlib.sha256(source).hexdigest(), node.start_byte, node.end_byte,
        ident.start_byte, ident.end_byte, body.start_byte, body.end_byte,
        node.start_point.row + 1, node.end_point.row + 1,
        review_start, review_end, hashlib.sha256(source[review_start:review_end]).hexdigest(),
        tuple(errors), tuple(sorted(opaque)), bool(root.has_error))
    return CPhysicalResult("observed", observation, tuple(losses))
