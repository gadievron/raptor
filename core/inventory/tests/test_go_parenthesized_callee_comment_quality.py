"""Original Go callee trivia repair; same parenthesized-callee family, QUALITY0."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as graphs

_PINS = ("ANALYSIS_GO_CALLEE_COMMENT_ROOT", "ANALYSIS_GO_CALLEE_COMMENT_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Go callee comment diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _graph(source, expression):
    # This is the original parser entry used by the public extractor, not a
    # fake Node or alternate grammar. Missing retained grammar must fail.
    tree = graphs._ts_tree(source, "tree_sitter_go", "Go")
    assert tree is not None, "original retained Go grammar required"
    raw = source.encode("utf-8")
    root = tree.root_node
    assert not root.has_error and root.start_byte == 0
    assert root.end_byte == len(raw) and root.text == raw
    pending = [root]
    matches = []
    while pending:
        node = pending.pop()
        if node.type == "call_expression" and node.text == expression.encode("utf-8"):
            matches.append(node)
        pending.extend(node.named_children)
    assert len(matches) == 1
    call = matches[0]
    graph = graphs.extract_call_graph_go(source, _tree=tree)
    assert not graph.parse_errors
    assert graph.unresolved_source_sha256 == hashlib.sha256(raw).hexdigest()
    return graph, call


def _source(callee):
    return "package p\nfunc target() {}\nfunc caller() { " + callee + "() }\n"


def _site(graph, call, chain):
    sites = [site for site in graph.calls
             if site.start_byte == call.start_byte and site.end_byte == call.end_byte]
    assert len(sites) == 1
    site = sites[0]
    assert site.line == call.start_point[0] + 1 and site.caller == "caller"
    assert site.caller_status == "known" and site.callee_status == "known"
    assert site.chain == chain
    assert site.caller_definition_id
    return site


def test_original_api_comment_parenthesis_keeps_named_callee():
    expression = "(/* identity-preserving trivia */ target)()"
    graph, call = _graph(_source("(/* identity-preserving trivia */ target)"), expression)
    operands = [child for child in call.named_children if child.type != "argument_list"]
    assert len(operands) == 1 and operands[0].type == "parenthesized_expression"
    children = operands[0].named_children
    comments = [child for child in children if child.type == "comment"]
    names = [child for child in children if child.type == "identifier"]
    assert len(children) == 2 and len(comments) == len(names) == 1
    assert comments[0].text == b"/* identity-preserving trivia */"
    assert names[0].text == b"target"
    _site(graph, call, ["target"])


@pytest.mark.parametrize("callee", [
    "(/* lead */ target)", "(target /* trail */)",
    "(/* outer */ (/* inner */ target))", "(// lead\n target)",
    "(/* first\n second */ target)", "(/* target() */ target)",
], ids=["leading-block", "trailing-block", "nested", "leading-line", "multiline-block", "comment-call-lookalike"])
def test_authentic_trivia_layouts_preserve_same_site(callee):
    graph, call = _graph(_source(callee), callee + "()")
    _site(graph, call, ["target"])


@pytest.mark.parametrize("callee", ["target", "(target)", "((target))"], ids=["bare", "one-paren", "nested-parens"])
def test_old_named_callee_shapes_remain_known(callee):
    graph, call = _graph(_source(callee), callee + "()")
    _site(graph, call, ["target"])


def test_imported_selector_keeps_import_observation_and_call_site():
    expression = '(/* package */ fmt.Println)("x")'
    source = 'package p\nimport "fmt"\nfunc caller() { ' + expression + ' }\n'
    graph, call = _graph(source, expression)
    assert graph.imports == {"fmt": "fmt"}
    _site(graph, call, ["fmt", "Println"])


@pytest.mark.parametrize("expression,setup", [
    ("(/* data */ callbacks[0])()", "var callbacks []func()"),
    ("(/* result */ factory())()", "func factory() func() { return target }"),
    ("(/* literal */ func(){})()", ""),
], ids=["index", "call-result", "func-literal"])
def test_comments_do_not_admit_nonstatic_outer_callees(expression, setup):
    source = "package p\nfunc target() {}\n" + setup + "\nfunc caller() { " + expression + " }\n"
    graph, call = _graph(source, expression)
    assert not any(site.start_byte == call.start_byte and site.end_byte == call.end_byte
                   for site in graph.calls)
    assert graph.unresolved_calls


def test_shadowed_package_root_keeps_negative_binding_fact():
    expression = '(/* value */ fmt.Println)("x")'
    source = 'package p\nimport "fmt"\nfunc caller(fmt struct{ Println func(string) }) { ' + expression + ' }\n'
    graph, call = _graph(source, expression)
    sites = [site for site in graph.calls if site.start_byte == call.start_byte and site.end_byte == call.end_byte]
    assert len(sites) == 1 and sites[0].chain == ["fmt", "Println"]
    assert sites[0].caller == "caller" and sites[0].receiver_unbound
    assert sites[0].callee_status == "unknown"


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")], ids=["root-only", "digest-only", "empty-root", "empty-digest"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial Go callee comment"):
        _origin()
