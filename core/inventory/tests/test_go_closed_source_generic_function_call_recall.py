"""Closed Go generic-function source calls; native operand/identity, never a type binder."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as graphs

_PINS = ("ANALYSIS_GO_CLOSED_GENERIC_ROOT", "ANALYSIS_GO_CLOSED_GENERIC_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial closed Go generic diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _source(number="1", forward=False):
    target = "func Target[T any](value T) {}\n"
    caller = "func Caller() { Target[int](" + number + ") }\n"
    return "package closed\n" + (caller + target if forward else target + caller)


def _extract(source, *, allow_error=False, tree=None):
    if tree is None:
        tree = graphs._ts_tree(source, "tree_sitter_go", "Go")
    assert tree is not None, "original retained Go grammar required"
    if not allow_error:
        assert not tree.root_node.has_error
    graph = graphs.extract_call_graph_go(source, _tree=tree)
    return graph, tree


def _nodes(tree):
    pending = [tree.root_node]
    result = []
    while pending:
        node = pending.pop()
        result.append(node)
        pending.extend(reversed(node.named_children))
    return result


def _span(source, expression):
    raw = source.encode("utf-8")
    text = expression.encode("utf-8")
    start = raw.index(text)
    assert raw.find(text, start + len(text)) == -1
    return start, start + len(text)


def _owned(graph, tree, source, expression):
    raw = source.encode("utf-8")
    assert tree.root_node.start_byte == 0 and tree.root_node.end_byte == len(raw)
    assert tree.root_node.text == raw and not graph.parse_errors
    assert graph.unresolved_source_sha256 == hashlib.sha256(raw).hexdigest()
    start, end = _span(source, expression)
    natives = [n for n in _nodes(tree) if n.type == "type_conversion_expression"
               and n.start_byte == start and n.end_byte == end]
    assert len(natives) == 1
    native = natives[0]
    typ = native.child_by_field_name("type")
    operand = native.child_by_field_name("operand")
    assert typ is not None and typ.type == "generic_type" and typ.text == b"Target[int]"
    assert operand is not None and operand.type == "int_literal" and operand.child_count == 0
    assert [n for n in native.named_children if n.type != "comment"] == [typ, operand]
    assert expression.encode("utf-8") == b"Target[int](" + operand.text + b")"
    target = [n for n in tree.root_node.named_children if n.type == "function_declaration"
              and n.child_by_field_name("name").text == b"Target"]
    assert len(target) == 1
    parameters = target[0].child_by_field_name("type_parameters")
    assert parameters is not None and parameters.type == "type_parameter_list"
    assert parameters.text == b"[T any]"
    formal = target[0].child_by_field_name("parameters")
    assert formal is not None and len(formal.named_children) == 1
    assert formal.named_children[0].text == b"value T"
    definitions = {d["name"]: d for d in graph.definitions if d["kind"] == "function"}
    assert set(definitions) >= {"Target", "Caller"}
    assert definitions["Target"]["method"] is False
    assert definitions["Target"]["start_byte"] == target[0].start_byte
    sites = [site for site in graph.calls if site.start_byte == start and site.end_byte == end]
    return sites, definitions, operand


def test_original_api_owns_generic_function_call_and_one_literal_operand():
    source = _source()
    graph, tree = _extract(source)
    sites, definitions, operand = _owned(graph, tree, source, "Target[int](1)")
    assert operand.text == b"1"
    assert len(sites) == 1
    site = sites[0]
    assert site.chain == ["Target"] and site.caller == "Caller"
    assert site.caller_status == site.callee_status == "known"
    assert site.caller_definition_id == definitions["Caller"]["id"]
    assert site.argument_identifiers == []
    assert not graph.unresolved_calls and not graph.quality_losses


@pytest.mark.parametrize("number,forward", [("0", False), ("7", False), ("10", True)],
                         ids=["zero", "seven", "forward-declaration"])
def test_source_owned_closed_literal_neighbors(number, forward):
    source = _source(number, forward)
    graph, tree = _extract(source)
    sites, definitions, operand = _owned(graph, tree, source, "Target[int](" + number + ")")
    assert len(sites) == 1 and operand.text == number.encode("ascii")
    assert sites[0].chain == ["Target"] and sites[0].caller == "Caller"
    assert sites[0].caller_definition_id == definitions["Caller"]["id"]


def test_real_ordinary_neighbor_preserves_literal_argument_contract_and_serialization():
    source = _source()
    generic, tree = _extract(source)
    sites, _definitions, operand = _owned(generic, tree, source, "Target[int](1)")
    assert len(sites) == 1 and operand.text == b"1"
    ordinary_source = "package closed\nfunc Target(value int) {}\nfunc Caller() { Target(1) }\n"
    ordinary, ordinary_tree = _extract(ordinary_source)
    calls = [n for n in _nodes(ordinary_tree) if n.type == "call_expression" and n.text == b"Target(1)"]
    assert len(calls) == 1
    arguments = calls[0].child_by_field_name("arguments")
    assert arguments is not None and len(arguments.named_children) == 1
    assert arguments.named_children[0].type == "int_literal" and arguments.named_children[0].text == b"1"
    # Native arity is ONE on both real shapes. Existing Go CallSite has no
    # arg_count field: literal inputs produce no identifier-registration facts.
    assert len([n for n in tree.root_node.named_children if n.type == "function_declaration"]) == 2
    assert len(ordinary.calls) == 1
    assert sites[0].argument_identifiers == ordinary.calls[0].argument_identifiers == []
    g_row = generic.to_dict()["calls"][0]
    o_row = ordinary.to_dict()["calls"][0]
    assert "argument_identifiers" not in g_row and "argument_identifiers" not in o_row
    assert "arg_count" not in g_row and "arg_count" not in o_row
    for key in ("chain", "caller", "caller_status", "callee_status"):
        assert g_row[key] == o_row[key]
    restored = graphs.FileCallGraph.from_dict(generic.to_dict())
    assert len(restored.calls) == 1 and restored.calls[0].chain == ["Target"]
    assert restored.calls[0].argument_identifiers == []
    assert restored.calls[0].caller_definition_id == sites[0].caller_definition_id


_NEGATIVES = [
    ("package closed\ntype Target[T any] int\nfunc Caller() { _ = Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller(Target []func(int), int int) { Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller(callbacks []func(int), offset int) { Target := callbacks; int := offset; Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Caller() { Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nvar Other = 0\nfunc Caller() { Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller(value int) { Target[int](value) }\n", "Target[int](value)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller() { Target[int](-1) }\n", "Target[int](-1)"),
    ("package closed\nfunc Caller() { _ = int(1) }\n", "int(1)"),
    # These three are PARSE_VALID_ONLY negative binding controls, not
    # compiler-well-formed programs or executable target examples.
    ("package closed\nfunc Target[T any](value T) {}\nfunc Target[T any](value T) {}\nfunc Caller() { Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller[Target any](value Target) { Target[int](1) }\n", "Target[int](1)"),
    ("package closed\nfunc Target[T any](value T) {}\nfunc Caller() { type Target int; Target[int](1) }\n", "Target[int](1)"),
]


@pytest.mark.parametrize("source,expression", _NEGATIVES, ids=[
    "generic-type-conversion", "parameter-index-call", "local-index-call",
    "unowned-crossfile-root", "package-not-closed", "identifier-operand",
    "unary-operand", "ordinary-type-conversion", "duplicate-functions-parse-only",
    "typeparameter-shadow-parse-only", "localtype-shadow-parse-only",
])
def test_unproved_source_root_never_gains_named_generic_authority(source, expression):
    graph, tree = _extract(source)
    start, end = _span(source, expression)
    assert tree.root_node.text == source.encode("utf-8")
    # Existing unknown/raw observations may remain; no proven package Target
    # function is invented from a type conversion, value-index call or unknown.
    assert not any(s.start_byte == start and s.end_byte == end
                   and s.chain == ["Target"] and s.callee_status == "known"
                   for s in graph.calls)


def test_incomplete_lexical_scope_budget_refuses_extra_admission():
    source = ("package closed\nfunc Target[T any](value T) {}\nfunc Caller() { "
              + "{" * 65 + "Target[int](1)" + "}" * 65 + " }\n")
    graph, _tree = _extract(source)
    assert not any(s.chain == ["Target"] and s.callee_status == "known" for s in graph.calls)


def test_package_declaration_budget_refuses_extra_admission():
    source = _source() + "".join("func Extra" + str(i) + "() {}\n" for i in range(256))
    graph, _tree = _extract(source)
    assert not any(s.chain == ["Target"] and s.callee_status == "known" for s in graph.calls)


def test_original_stale_tree_receipt_cannot_authorize_generic_site():
    source = _source()
    tree = graphs._ts_tree(source, "tree_sitter_go", "Go")
    assert tree is not None and not tree.root_node.has_error
    graph, _tree = _extract(source + "\n", tree=tree)
    assert graph.parse_errors and graph.quality_losses.get("source_or_grammar_mismatch")
    assert not any(s.chain == ["Target"] and s.callee_status == "known" for s in graph.calls)


def test_parse_error_refuses_extra_generic_admission():
    source = _source() + "func Broken(\n"
    graph, tree = _extract(source, allow_error=True)
    assert tree.root_node.has_error and graph.parse_errors
    assert not any(s.chain == ["Target"] and s.callee_status == "known" for s in graph.calls)


def test_ordinary_environment_needs_no_task_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")],
                         ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial closed Go generic diagnostic pins"):
        _origin()


def test_package_function_int_cannot_prove_builtin_type_argument():
    # PARSE_VALID_ONLY: int is now a package function, not a type. This is
    # deliberately not claimed as a compiler-well-formed Go program.
    source = ("package closed\nfunc Target[T any](value T) {}\n"
              "func int() {}\nfunc Caller() { Target[int](1) }\n")
    graph, tree = _extract(source)
    declarations = [node for node in tree.root_node.named_children
                    if node.type == "function_declaration"]
    assert {node.child_by_field_name("name").text for node in declarations} == {b"Target", b"int", b"Caller"}
    start, end = _span(source, "Target[int](1)")
    assert not any(site.start_byte == start and site.end_byte == end
                   and site.chain == ["Target"] and site.callee_status == "known"
                   for site in graph.calls)


def test_ordinary_target_value_argument_identity_is_data_not_invocation():
    source = 'package closed\nfunc value() {}\nfunc Target(callback func()) {}\nfunc Caller() { Target(value) }\n'
    graph, tree = _extract(source)
    start, end = _span(source, 'Target(value)')
    raw = source.encode("utf-8")
    assert tree.root_node.text == raw and not graph.parse_errors
    assert graph.unresolved_source_sha256 == hashlib.sha256(raw).hexdigest()
    native = [n for n in _nodes(tree) if n.type == "call_expression"
              and n.start_byte == start and n.end_byte == end]
    assert len(native) == 1
    arguments = native[0].child_by_field_name("arguments")
    assert arguments is not None and arguments.type == "argument_list"
    assert len(arguments.named_children) == 1
    argument = arguments.named_children[0]
    assert argument.type == "identifier" and argument.text == b'value'
    assert raw[argument.start_byte:argument.end_byte] == b'value'
    definitions = {d["name"]: d for d in graph.definitions if d["kind"] == "function"}
    assert set(definitions) == {'Target', 'value', 'Caller'}
    caller = [n for n in tree.root_node.named_children if n.type == "function_declaration"
              and n.child_by_field_name("name").text == b"Caller"]
    assert len(caller) == 1
    assert definitions["Caller"]["start_byte"] == caller[0].start_byte
    assert caller[0].start_byte < start < end <= caller[0].end_byte
    assert len(graph.calls) == 1
    site = graph.calls[0]
    assert (site.start_byte, site.end_byte) == (start, end)
    assert site.chain == ['Target'] and site.caller == "Caller"
    assert site.caller_status == site.callee_status == "known"
    assert site.caller_definition_id == definitions["Caller"]["id"]
    assert site.argument_identifiers == ['value']
    assert not any(s.chain == ['value'] for s in graph.calls)
    assert not graph.unresolved_calls
    assert graph.quality_losses.get("function_value_argument") == 1
    serialized = graph.to_dict()
    assert serialized["calls"][0]["argument_identifiers"] == ['value']
    restored = graphs.FileCallGraph.from_dict(serialized)
    assert len(restored.calls) == 1
    assert restored.calls[0].chain == ['Target']
    assert restored.calls[0].argument_identifiers == ['value']
    assert restored.calls[0].caller_definition_id == definitions["Caller"]["id"]


def test_ordinary_apply_target_argument_identity_is_data_not_invocation():
    source = 'package closed\nfunc Target() {}\nfunc Apply(callback func()) {}\nfunc Caller() { Apply(Target) }\n'
    graph, tree = _extract(source)
    start, end = _span(source, 'Apply(Target)')
    raw = source.encode("utf-8")
    assert tree.root_node.text == raw and not graph.parse_errors
    assert graph.unresolved_source_sha256 == hashlib.sha256(raw).hexdigest()
    native = [n for n in _nodes(tree) if n.type == "call_expression"
              and n.start_byte == start and n.end_byte == end]
    assert len(native) == 1
    arguments = native[0].child_by_field_name("arguments")
    assert arguments is not None and arguments.type == "argument_list"
    assert len(arguments.named_children) == 1
    argument = arguments.named_children[0]
    assert argument.type == "identifier" and argument.text == b'Target'
    assert raw[argument.start_byte:argument.end_byte] == b'Target'
    definitions = {d["name"]: d for d in graph.definitions if d["kind"] == "function"}
    assert set(definitions) == {'Target', 'Caller', 'Apply'}
    caller = [n for n in tree.root_node.named_children if n.type == "function_declaration"
              and n.child_by_field_name("name").text == b"Caller"]
    assert len(caller) == 1
    assert definitions["Caller"]["start_byte"] == caller[0].start_byte
    assert caller[0].start_byte < start < end <= caller[0].end_byte
    assert len(graph.calls) == 1
    site = graph.calls[0]
    assert (site.start_byte, site.end_byte) == (start, end)
    assert site.chain == ['Apply'] and site.caller == "Caller"
    assert site.caller_status == site.callee_status == "known"
    assert site.caller_definition_id == definitions["Caller"]["id"]
    assert site.argument_identifiers == ['Target']
    assert not any(s.chain == ['Target'] for s in graph.calls)
    assert not graph.unresolved_calls
    assert graph.quality_losses.get("function_value_argument") == 1
    serialized = graph.to_dict()
    assert serialized["calls"][0]["argument_identifiers"] == ['Target']
    restored = graphs.FileCallGraph.from_dict(serialized)
    assert len(restored.calls) == 1
    assert restored.calls[0].chain == ['Apply']
    assert restored.calls[0].argument_identifiers == ['Target']
    assert restored.calls[0].caller_definition_id == definitions["Caller"]["id"]
