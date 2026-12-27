"""Lazy TypeAlias calls have no represented eager caller: deferred-scope QUALITY0."""
import ast
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import python_module_callgraph as graphs

_PINS = ("ANALYSIS_TYPEALIAS_ROOT", "ANALYSIS_TYPEALIAS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / "core/analysis/python_module_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial typealias diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _observe(body):
    source = "def helper():\n    return int\ndef outer():\n"
    source += "\n".join("    " + line for line in body.splitlines()) + "\n"
    source += "def other():\n    return int\n"
    graph = graphs.build_python_module_callgraph(source)
    assert graph is not None
    owner, target = graph.find("outer"), graph.find("helper")
    assert owner is not None and target is not None
    syntax = graph.function_ast("outer")
    assert isinstance(syntax, ast.FunctionDef)
    assert owner.lineno == 3 and target.lineno == 1
    assert graph.import_map == {} and "helper" not in graph.rebound_names
    assert not graph.namespace_unprovable
    return graph, owner, syntax, {node.name for node in graph.successors(owner)}


def test_original_api_lazy_alias_value_cannot_borrow_outer_caller():
    graph, owner, syntax, edges = _observe("type Alias = helper()")
    assert len(syntax.body) == 1
    alias = syntax.body[0]
    assert isinstance(alias, ast.TypeAlias)
    assert isinstance(alias.name, ast.Name) and alias.name.id == "Alias"
    assert isinstance(alias.name.ctx, ast.Store)
    assert isinstance(alias.value, ast.Call)
    assert isinstance(alias.value.func, ast.Name) and alias.value.func.id == "helper"
    assert alias.value.lineno == alias.lineno == owner.lineno + 1
    assert graph.find("Alias") is None and graph.find("outer.Alias") is None
    assert edges == set(), "lazy TypeAlias must not borrow outer caller; actual=" + ascii(sorted(edges))


def test_module_alias_method_target_is_not_a_synthetic_top_function_edge():
    source = "class Target:\n    @staticmethod\n    def helper():\n        return int\ntype Alias = Target.helper()\n"
    graph = graphs.build_python_module_callgraph(source)
    assert graph is not None
    target = graph.find("Target.helper")
    assert target is not None and target.is_method and target.lineno == 3
    assert graph.function_ast("Target.helper") is not None
    assert graph.find("Alias") is None
    assert {node.name for node in graph.nodes()} == {graph.entry.name, "Target.helper"}
    # Methods receive no unconditional entry edge; this isolates the lazy call.
    assert {node.name for node in graph.successors(graph.entry)} == set()


@pytest.mark.parametrize("body, expected", [
    ("value = helper()", {"helper"}),
    ("other()\ntype Alias = helper()", {"other"}),
    ("type Alias = helper()\nother()", {"other"}),
    ("type Alias = helper(); other()", {"other"}),
], ids=["eager-assignment", "eager-before", "eager-after", "same-line-outside-alias"])
def test_only_alias_owned_calls_are_removed(body, expected):
    _, _, syntax, edges = _observe(body)
    if ";" in body:
        alias, outside = syntax.body
        assert isinstance(alias, ast.TypeAlias) and isinstance(outside, ast.Expr)
        assert alias.lineno == outside.lineno and alias.end_col_offset < outside.col_offset
        assert isinstance(outside.value, ast.Call) and outside.value.func.id == "other"
    assert edges == expected


def test_class_body_alias_keeps_eager_neighbor_in_outer():
    _, _, _, edges = _observe("class C:\n    type Alias = helper()\n    other()")
    assert edges == {"other"}


def test_method_alias_keeps_ordinary_method_body_neighbor():
    graph, _, _, edges = _observe("class C:\n    def method(self):\n        type Alias = helper()\n        other()")
    method = graph.find("outer.C.method")
    assert method is not None and method.is_method
    assert {node.name for node in graph.successors(method)} == {"other"}
    assert edges == set()


def test_nested_function_alias_does_not_borrow_its_named_caller():
    graph, _, _, edges = _observe("def inner():\n    type Alias = helper()\ninner()")
    inner = graph.find("outer.inner")
    assert inner is not None
    assert {node.name for node in graph.successors(inner)} == set()
    assert edges == {"outer.inner"}


def test_named_lambda_body_retains_its_separate_represented_caller():
    graph, _, _, edges = _observe("run = lambda: helper()\ntype Alias = other()")
    run = graph.find("outer.run")
    assert run is not None and isinstance(graph.function_ast("outer.run"), ast.Lambda)
    assert {node.name for node in graph.successors(run)} == {"helper"}
    assert edges == set()


def test_invoking_named_lambda_outside_alias_remains_an_ordinary_call():
    graph, _, _, edges = _observe("run = lambda: helper()\ntype Alias = other()\nrun()")
    run = graph.find("outer.run")
    assert run is not None and {node.name for node in graph.successors(run)} == {"helper"}
    assert edges == {"outer.run"}


@pytest.mark.parametrize("declaration", [
    "type Alias[T: helper()] = T", "type Alias[T = helper()] = T",
], ids=["lazy-bound", "lazy-default"])
def test_alias_type_parameter_lazy_expressions_have_no_eager_caller(declaration):
    _, _, syntax, edges = _observe(declaration)
    alias = syntax.body[0]
    assert isinstance(alias, ast.TypeAlias) and len(alias.type_params) == 1
    assert isinstance(alias.value, ast.Name) and alias.value.id == "T"
    calls = [node for node in ast.walk(alias.type_params[0]) if isinstance(node, ast.Call)]
    assert len(calls) == 1 and isinstance(calls[0].func, ast.Name) and calls[0].func.id == "helper"
    assert edges == set()


def test_alias_name_binding_still_refuses_same_spelled_module_function():
    _, _, _, edges = _observe("type helper = int\nhelper()")
    assert edges == set()


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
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
    with pytest.raises(AssertionError, match="partial typealias"):
        _origin()
