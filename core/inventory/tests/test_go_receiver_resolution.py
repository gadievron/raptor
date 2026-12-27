"""Redundant Go callee parentheses retain written static call identity."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

from core.inventory import call_graph


@pytest.fixture(autouse=True)
def _original_go_frontend_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(call_graph.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    pins = tuple(os.environ.get(name) for name in (
        "ANALYSIS_GO_EXPECTED_ROOT", "ANALYSIS_GO_EXPECTED_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty Go diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert importlib.util.find_spec("tree_sitter_go") is not None, "Go grammar required"


def _graph(source):
    graph = call_graph.extract_call_graph_go(source)
    restored = call_graph.FileCallGraph.from_dict(graph.to_dict())
    assert restored.to_dict() == graph.to_dict()
    assert graph.package_name == "sample", "actual Go parser must produce evidence"
    return graph


@pytest.mark.parametrize("callee,chain", [
    ("(run)", ["run"]),
    ("(((run)))", ["run"]),
    ("(strings.TrimSpace)", ["strings", "TrimSpace"]),
    ("(((strings.TrimSpace)))", ["strings", "TrimSpace"]),
])
@pytest.mark.parametrize("declaration,caller", [
    ("func outer()", "outer"),
    ("func (b *Box[T]) Process()", "Process"),
])
def test_grouped_callee_preserves_static_chain_site_and_named_caller(callee, chain, declaration, caller):
    graph = _graph(
        'package sample\nimport "strings"\n'
        'type Box[T any] struct{}\nfunc run(s string) string { return s }\n'
        f'{declaration} {{\n    {callee}("x")\n}}\n'
    )
    assert graph.imports == {"strings": "strings"}
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [(chain, caller, 6)]


def test_grouped_module_initializer_keeps_absent_caller():
    graph = _graph('package sample\nimport "strings"\nvar value = (strings.TrimSpace)("x")\n')
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [
        (["strings", "TrimSpace"], None, 3),
    ]


@pytest.mark.parametrize("callee,chain", [
    ("run", ["run"]), ("strings.TrimSpace", ["strings", "TrimSpace"]),
])
def test_ungrouped_neighbor_unchanged(callee, chain):
    graph = _graph(f'package sample\nimport "strings"\nfunc outer() {{ {callee}("x") }}\n')
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [(chain, "outer", 3)]


@pytest.mark.parametrize("expression,expected", [
    ("(callbacks[0])()", []),
    ("((callbacks[index]))()", []),
    ("(factory())()", [["factory"]]),
    ("((func() {}))()", []),
])
def test_grouping_does_not_invent_static_name_for_dynamic_operand(expression, expected):
    graph = _graph(f'package sample\nfunc outer() {{ {expression} }}\n')
    assert [site.chain for site in graph.calls] == expected


def test_grouped_argument_call_is_recorded_separately():
    graph = _graph('package sample\nfunc outer() { (consume)((produce)()) }\n')
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [
        (["consume"], "outer", 2), (["produce"], "outer", 2),
    ]
