"""Bounded PHP query-operand observations; no verdict or proof authority.

Only already captured full-file bytes are consumed. This initial shape observes
an immediate fresh local strlen assignment followed by one query call. It does
not implement PHP taint analysis, execute target code or establish business rules.
A consumer must authenticate its own prepared source/claim and validator before
using even this observation; a deserialized record is not an admission token.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from time import monotonic_ns
from typing import TYPE_CHECKING

from core.inventory._ts_cache import BoundedParser, ParseBudgetExceeded

if TYPE_CHECKING:
    from tree_sitter import Node

_MAX_BYTES = 65536
_MAX_NODES = 8192
_MAX_DEPTH = 128
_MAX_PARAMETERS = 16
_PARSE_TIMEOUT_MICROS = 100_000
_IDENTIFIER = re.compile(rb"\$[A-Za-z_][A-Za-z0-9_]*\Z")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?\Z")
_SQL_PREFIX = re.compile(rb"\s*(?:SELECT|DELETE|UPDATE|INSERT|REPLACE)\b", re.ASCII | re.IGNORECASE)
_DECLARATIONS = frozenset({"function_definition", "method_declaration"})
_FORBIDDEN_FILE_NODES = frozenset({
    "namespace_definition", "namespace_use_declaration", "namespace_use_group",
    "dynamic_variable_name", "variable_variable", "global_declaration",
    "include_expression", "include_once_expression", "require_expression",
    "require_once_expression", "eval_expression",
})
_RESERVED_LOCALS = frozenset({
    b"$this", b"$GLOBALS", b"$_GET", b"$_POST", b"$_REQUEST", b"$_COOKIE",
    b"$_SERVER", b"$_FILES", b"$_SESSION", b"$_ENV", b"$argc", b"$argv",
})


@dataclass(frozen=True)
class _QuerySlotFact:
    file: str
    source_sha256: str
    qualified_function: str
    function_span: tuple[int, int]
    assignment_span: tuple[int, int]
    helper_call_span: tuple[int, int]
    query_call_span: tuple[int, int]
    query_argument_span: tuple[int, int]
    controlled_operand_span: tuple[int, int]
    fixed_prefix_span: tuple[int, int]
    input_parameter: str
    assigned_local: str
    receiver: str
    method: str

    def _record(self) -> dict:
        return {
            "version": 1,
            "role": "captured-source-query-slot-observation",
            "property": "constant-prefix-concatenated-with-strlen-integer",
            "cwe_scope": "CWE-89",
            "file": self.file,
            "source_sha256": self.source_sha256,
            "qualified_function": self.qualified_function,
            "function_span": list(self.function_span),
            "assignment_span": list(self.assignment_span),
            "helper_call_span": list(self.helper_call_span),
            "query_call_span": list(self.query_call_span),
            "query_argument_span": list(self.query_argument_span),
            "controlled_operand_span": list(self.controlled_operand_span),
            "fixed_prefix_span": list(self.fixed_prefix_span),
            "input_parameter": self.input_parameter,
            "assigned_local": self.assigned_local,
            "receiver": self.receiver,
            "method": self.method,
            "controlled_operand_domain": "nonnegative-integer",
            "parser_identity": "fresh-declared-php-language-matched",
            "conditions": [
                "Standard global PHP strlen semantics and successful return.",
                "The entire captured file is the supplied fresh source snapshot.",
                "Observation ends at the query call argument; callee behavior is not proved.",
            ],
            "limitations": [
                "No general PHP dataflow, CFG, runtime type or execution authority.",
                "PDO spelling does not prove builtin class or overridden callee behavior.",
                "No authorization, intended-row, reachability or driver-safety conclusion.",
                "No whole-function safety or reusable negative certificate.",
                "Independent claims and unknown requirements remain separate.",
            ],
            "status_authority": False,
            "negative_authority": False,
            "verified_cfg": False,
            "verified_types": False,
        }


def _named(node):
    return [child for child in node.named_children if child.type != "comment"]


def _span(node) -> tuple[int, int]:
    return node.start_byte, node.end_byte


def _node_bytes(source: bytes, node) -> bytes:
    return source[node.start_byte:node.end_byte]


def _variable(source: bytes, node) -> bytes | None:
    if node is None or node.type != "variable_name":
        return None
    value = _node_bytes(source, node)
    return value if _IDENTIFIER.fullmatch(value) and value not in _RESERVED_LOCALS else None


def _argument(node):
    if node.type != "argument":
        return node
    named = _named(node)
    return named[0] if len(named) == 1 else None


def _parameters(source: bytes, node) -> dict[bytes, bytes] | None:
    params = node.child_by_field_name("parameters")
    if params is None or params.type != "formal_parameters":
        return None
    children = _named(params)
    if not children or len(children) > _MAX_PARAMETERS:
        return None
    result = {}
    for child in children:
        if child.type != "simple_parameter":
            return None
        raw = _node_bytes(source, child)
        if b"&" in raw or b"..." in raw or b"=" in raw:
            return None
        name = child.child_by_field_name("name")
        typed = child.child_by_field_name("type")
        variable = _variable(source, name)
        if variable is None or typed is None or variable in result:
            return None
        result[variable] = _node_bytes(source, typed)
    return result


def _physical_name(source: bytes, node) -> str | None:
    name = node.child_by_field_name("name")
    if name is None or name.type != "name":
        return None
    spelling = _node_bytes(source, name).decode("ascii")
    parent = node.parent
    owner = None
    while parent is not None:
        if parent.type in _DECLARATIONS:
            return None  # Nested scopes/captures are outside this first shape.
        if parent.type in ("trait_declaration", "anonymous_class", "interface_declaration"):
            return None
        if parent.type == "class_declaration":
            if owner is not None:
                return None
            field = parent.child_by_field_name("name")
            if field is None or field.type != "name":
                return None
            owner = _node_bytes(source, field).decode("ascii")
        parent = parent.parent
    return owner + "." + spelling if owner is not None else spelling


def _fixed_sql_prefix(source: bytes, node) -> bool:
    if node is None or node.type not in ("string", "encapsed_string"):
        return False
    raw = _node_bytes(source, node)
    if len(raw) < 3 or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]:
        return False
    body = raw[1:-1]
    if not body.isascii() or any(token in body for token in (b"$", b"\\", b"\x00", raw[:1])):
        return False
    return bool(_SQL_PREFIX.match(body))


def _observe_numeric_query_slot(
    source: bytes, *, file: str, expected_sha256: str,
    qualified_function: str, function_span: tuple[int, int], tree=None,
) -> _QuerySlotFact | None:
    """Observe only a fresh local integer feeding one exact query argument.

    ``expected_sha256`` and the byte span must come from the caller's original
    captured-source binding. They are checked, not authenticated here. Optional
    ``tree`` exists for a captured-tree caller, but its source and fresh declared
    grammar identity are independently checked; cached Parser.language is never
    an authority. Every unsupported/ambiguous/error/budget case returns no fact.
    """
    if (type(source) is not bytes or not 0 < len(source) <= _MAX_BYTES
            or type(file) is not str or not file or len(file) > 4096 or "\x00" in file
            or type(expected_sha256) is not str or len(expected_sha256) != 64
            or sha256(source).hexdigest() != expected_sha256
            or type(qualified_function) is not str or not _NAME.fullmatch(qualified_function)
            or type(function_span) is not tuple or len(function_span) != 2
            or any(type(value) is not int for value in function_span)
            or not 0 <= function_span[0] < function_span[1] <= len(source)):
        return None
    try:
        source.decode("utf-8")
        from tree_sitter import Parser, Tree
        from core.inventory.extractors import _ts_language
        declared = _ts_language("php")
        if declared is None:
            return None
        if tree is None:
            # Pinned tree-sitter 0.25.2 exposes this native cooperative timeout
            # for byte-string parsing. progress_callback is only in the reader
            # overload. Fail closed if the finite timeout cannot be installed.
            # This is not a hard CPU/process isolation guarantee.
            parser = BoundedParser(Parser(declared), label="php-query-slot",
                budget_s=_PARSE_TIMEOUT_MICROS / 1_000_000)
            if parser.timeout_micros != _PARSE_TIMEOUT_MICROS or _PARSE_TIMEOUT_MICROS <= 0:
                return None
            started = monotonic_ns()
            tree = parser.parse(source)
            if monotonic_ns() - started > _PARSE_TIMEOUT_MICROS * 1000:
                return None
        if type(tree) is not Tree or tree.language != declared:
            return None
        root = tree.root_node
        if (root.start_byte != 0 or root.end_byte != len(source)
                or root.text != source or root.has_error):
            return None
        nodes: list[Node] = []
        pending = [(root, 0)]
        while pending:
            node, depth = pending.pop()
            if (len(nodes) >= _MAX_NODES or depth > _MAX_DEPTH or node.is_missing
                    or node.type == "ERROR"
                    or node.type in _FORBIDDEN_FILE_NODES
                    or node.child_count > _MAX_NODES - len(nodes) - len(pending)):
                return None
            nodes.append(node)
            pending.extend((child, depth + 1) for child in reversed(node.children))
        declarations = [node for node in nodes if node.type in _DECLARATIONS]
        for declaration in declarations:
            name = declaration.child_by_field_name("name")
            if name is not None and _node_bytes(source, name).lower() == b"strlen":
                return None
        # PHP class/function/method spelling is case-insensitive. A differing
        # case declaration is an ambiguity, not a second unrelated owner.
        matched = [node for node in declarations
                   if (_physical_name(source, node) or "").casefold() == qualified_function.casefold()]
        if (len(matched) != 1 or _physical_name(source, matched[0]) != qualified_function
                or _span(matched[0]) != function_span):
            return None
        function = matched[0]
        parameters = _parameters(source, function)
        body = function.child_by_field_name("body")
        if parameters is None or body is None or body.type != "compound_statement":
            return None
        if b"&" in source[function.start_byte:body.start_byte]:
            return None  # By-reference parameters/returns need another alias model.
        # First assignment + immediate sink only. This deliberately refuses
        # branches, reassignment, alias setup, captures and trailing statements.
        statements = _named(body)
        if len(statements) != 2 or any(node.type != "expression_statement" for node in statements):
            return None
        first, second = (_named(node) for node in statements)
        if len(first) != 1 or len(second) != 1:
            return None
        assignment, query = first[0], second[0]
        if assignment.type != "assignment_expression":
            return None
        sides = _named(assignment)
        if len(sides) != 2:
            return None
        left, helper = sides
        fresh = _variable(source, left)
        if (fresh is None or fresh in parameters
                or source[left.end_byte:helper.start_byte].strip() != b"="
                or helper.type != "function_call_expression"):
            return None
        call = _named(helper)
        if (len(call) != 2 or call[0].type != "name"
                or _node_bytes(source, call[0]).lower() != b"strlen"
                or call[1].type != "arguments"):
            return None
        arguments = _named(call[1])
        if len(arguments) != 1:
            return None
        input_node = _argument(arguments[0])
        argument = _variable(source, input_node)
        if (argument is None or parameters.get(argument) != b"string"
                or _node_bytes(source, arguments[0]).strip() != argument):
            return None
        if query.type != "member_call_expression":
            return None
        call = _named(query)
        if len(call) != 3 or call[1].type != "name" or call[2].type != "arguments":
            return None
        receiver = _variable(source, call[0])
        method = _node_bytes(source, call[1]).lower()
        if receiver is None or parameters.get(receiver) != b"PDO" or method not in (b"exec", b"query"):
            return None
        arguments = _named(call[2])
        if len(arguments) != 1:
            return None
        query_argument = _argument(arguments[0])
        if query_argument is None or query_argument.type != "binary_expression":
            return None
        operands = _named(query_argument)
        if len(operands) != 2:
            return None
        prefix, controlled = operands
        if (source[prefix.end_byte:controlled.start_byte].strip() != b"."
                or not _fixed_sql_prefix(source, prefix)
                or _variable(source, controlled) != fresh):
            return None
        return _QuerySlotFact(
            file, expected_sha256, qualified_function, function_span,
            _span(assignment), _span(helper), _span(query), _span(query_argument),
            _span(controlled), _span(prefix), argument.decode("ascii"),
            fresh.decode("ascii"), receiver.decode("ascii"), method.decode("ascii"),
        )
    except (ImportError, AttributeError, TypeError, ValueError, UnicodeError, RuntimeError, ParseBudgetExceeded):
        return None


def _matches_captured_source(fact: _QuerySlotFact, source: bytes) -> bool:
    """Fresh-byte comparison only; never authenticate a DTO or grant a verdict.

    Exact frozen producer DTO field access is assumed; even a matching digest
    is display/freshness data, never proof that this instance was issued here.
    """
    return (type(fact) is _QuerySlotFact and type(source) is bytes
            and type(fact.source_sha256) is str and len(fact.source_sha256) == 64
            and len(source) <= _MAX_BYTES and sha256(source).hexdigest() == fact.source_sha256)
