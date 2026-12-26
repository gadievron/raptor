"""Direct class-header walrus roots: existing class-body identity QUALITY0."""
import ast
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import python_module_callgraph as graphs

_PINS = ("ANALYSIS_CLASS_WALRUS_ROOT", "ANALYSIS_CLASS_WALRUS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / "core/analysis/python_module_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial class walrus diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _observe(body, after=""):
    source = "def helper():\n    return object\ndef outer():\n    class C:\n"
    source += "\n".join("        " + line for line in body.splitlines()) + "\n"
    if after:
        source += "\n".join("    " + line for line in after.splitlines()) + "\n"
    graph = graphs.build_python_module_callgraph(source)
    assert graph is not None
    owner, target = graph.find("outer"), graph.find("helper")
    assert owner is not None and target is not None
    syntax = graph.function_ast("outer")
    assert isinstance(syntax, ast.FunctionDef) and isinstance(syntax.body[0], ast.ClassDef)
    assert owner.lineno == 3 and target.lineno == 1
    assert graph.import_map == {} and "helper" not in graph.rebound_names
    assert not graph.namespace_unprovable
    return graph, owner, syntax.body[0], {node.name for node in graph.successors(owner)}


def test_original_api_class_header_walrus_cannot_preserve_module_helper():
    graph, owner, syntax, edges = _observe("class Inner((helper := object)):\n    pass\nhelper()")
    inner, statement = syntax.body
    assert isinstance(inner, ast.ClassDef) and len(inner.bases) == 1
    binding = inner.bases[0]
    assert isinstance(binding, ast.NamedExpr)
    assert isinstance(binding.target, ast.Name) and binding.target.id == "helper"
    assert isinstance(binding.target.ctx, ast.Store)
    assert isinstance(binding.value, ast.Name) and binding.value.id == "object"
    assert isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
    assert isinstance(statement.value.func, ast.Name) and statement.value.func.id == "helper"
    assert inner.end_lineno < statement.lineno
    assert edges == set(), "class walrus bound root must refuse module helper; actual=" + ascii(sorted(edges))


@pytest.mark.parametrize("body", [
    "(helper := object)\nhelper()",
    "class Inner((helper := object)):\n    pass\nunknown()\nhelper()",
    "class Inner((helper := object)):\n    pass\ndef method(value=helper()):\n    pass",
    "class Inner((helper := object)):\n    pass\nrun = lambda value=helper(): None",
], ids=["direct-class-expression", "unknown-effect", "method-default", "lambda-default"])
def test_direct_eager_walrus_boundaries_keep_negative_root(body):
    _, _, _, edges = _observe(body)
    assert edges == set()


@pytest.mark.parametrize("body", [
    "helper()\nclass Inner((helper := object)):\n    pass",
    "class Inner((other := object)):\n    pass\nhelper()",
    "class Inner((helper := object)):\n    pass\ndel helper\nhelper()",
    "class Inner((helper := helper())):\n    pass",
    "class Inner:\n    helper = object\nhelper()",
    "class Inner((helper := object)):\n    helper()",
], ids=["before-header", "unrelated-root", "direct-delete", "rhs-before-bind", "nested-body-isolated", "nested-body-global"])
def test_header_order_and_nested_class_bodies_keep_authentic_global_edge(body):
    _, _, _, edges = _observe(body)
    assert edges == {"helper"}


def test_class_header_write_does_not_bind_outer_function():
    _, _, _, edges = _observe("class Inner((helper := object)):\n    pass", "helper()")
    assert edges == {"helper"}


@pytest.mark.parametrize("body, member", [
    ("class Inner((helper := object)):\n    pass\ndef method(self):\n    helper()", "outer.C.method"),
    ("class Inner((helper := object)):\n    pass\nrun = lambda: helper()", "outer.C.run"),
], ids=["method-body", "lambda-body"])
def test_deferred_function_bodies_keep_module_lookup(body, member):
    graph, _, _, edges = _observe(body)
    node = graph.find(member)
    assert node is not None
    assert {target.name for target in graph.successors(node)} == {"helper"}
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
    with pytest.raises(AssertionError, match="partial class walrus"):
        _origin()


@pytest.mark.parametrize("expression, kind, expected", [
    ("False and (helper := object)", ast.BoolOp, {"helper"}),
    ("True or (helper := object)", ast.BoolOp, {"helper"}),
    ("(helper := object) if False else 0", ast.IfExp, {"helper"}),
    ("0 if True else (helper := object)", ast.IfExp, {"helper"}),
    ("2 < 1 < (helper := object)", ast.Compare, {"helper"}),
    ("(helper := object) and True", ast.BoolOp, set()),
    ("(helper := object) or False", ast.BoolOp, set()),
    ("0 if (helper := object) else 1", ast.IfExp, set()),
    ("object is (helper := object) is object", ast.Compare, set()),
], ids=["false-and-skips", "true-or-skips", "conditional-body-skips", "conditional-else-skips", "later-comparator-skips", "and-first-binds", "or-first-binds", "conditional-test-binds", "first-comparator-binds"])
def test_only_guaranteed_expression_positions_add_class_roots(expression, kind, expected):
    _, _, syntax, edges = _observe(expression + "\nhelper()")
    statement, call = syntax.body
    assert isinstance(statement, ast.Expr) and isinstance(statement.value, kind)
    assignments = [node for node in ast.walk(statement.value) if isinstance(node, ast.NamedExpr)]
    assert len(assignments) == 1
    assert isinstance(assignments[0].target, ast.Name) and assignments[0].target.id == "helper"
    assert isinstance(assignments[0].target.ctx, ast.Store)
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
    assert statement.end_lineno < call.lineno
    assert edges == expected
