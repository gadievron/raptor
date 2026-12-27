"""Class-body declaration facts veto unrelated module callee identities only."""
import ast

import pytest

from core.analysis.python_module_callgraph import build_python_module_callgraph


def _observe(body, after=""):
    source = "def helper():\n    pass\ndef outer():\n    class C:\n" + "\n".join("        " + line for line in body.splitlines()) + "\n"
    if after:
        source += "\n".join("    " + line for line in after.splitlines()) + "\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None
    owner = graph.find("outer")
    target = graph.find("helper")
    syntax = graph.function_ast("outer")
    assert owner is not None and target is not None
    assert isinstance(syntax, ast.FunctionDef)
    assert isinstance(syntax.body[0], ast.ClassDef)
    edges = {node.name for node in graph.successors(owner)}
    return graph, owner, target, syntax.body[0], edges


def _function_targets(graph):
    return {target.name for node in graph.nodes() if node != graph.entry_node
            for target in graph.successors(node)}


def test_class_body_local_def_cannot_name_module_helper():
    graph, owner, target, syntax, edges = _observe("def helper():\n    pass\nhelper()")
    local, statement = syntax.body
    assert isinstance(local, ast.FunctionDef) and local.name == "helper"
    assert isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
    assert statement.value.func.id == "helper"
    assert local.end_lineno < statement.lineno
    assert owner.lineno == 3 and target.lineno == 1
    assert graph.find("outer.C.helper") is not None
    assert edges == set()


@pytest.mark.parametrize("body", [
    "helper()\ndef helper():\n    pass",
    "helper()",
    "def helper():\n    pass\nclass Inner:\n    helper()",
    "def helper():\n    pass\n[helper() for item in ()]",
    "def helper():\n    pass\n(helper() for item in ())",
], ids=["before-def", "unshadowed", "nested-class-resets", "comprehension-body-global", "generator-body-global"])
def test_global_candidate_remains_outside_class_binding_frame(body):
    _, _, _, _, edges = _observe(body)
    assert edges == {"helper"}


@pytest.mark.parametrize("body", [
    "def helper():\n    pass\ndef method(value=helper()):\n    pass",
    "def helper():\n    pass\n@helper()\ndef method():\n    pass",
    "def helper():\n    pass\nrun = lambda value=helper(): None",
    "def helper():\n    pass\n[item for item in helper()]",
    "def helper():\n    pass\n(item for item in helper())",
], ids=["method-default", "decorator", "lambda-default", "comprehension-first-iterator", "generator-first-iterator"])
def test_eager_class_expressions_do_not_borrow_module_helper(body):
    graph, _, _, _, _ = _observe(body)
    assert _function_targets(graph) == set()


def test_method_body_keeps_module_global_lookup():
    graph, _, _, _, edges = _observe("def helper():\n    pass\ndef method(self):\n    helper()")
    method = graph.find("outer.C.method")
    assert method is not None
    assert {node.name for node in graph.successors(method)} == {"helper"}
    assert edges == set()


def test_lambda_body_keeps_module_global_lookup():
    graph, _, _, _, _ = _observe("def helper():\n    pass\nrun = lambda: helper()")
    owner = graph.find("outer.C.run")
    assert owner is not None
    assert {node.name for node in graph.successors(owner)} == {"helper"}


def test_class_fact_does_not_pollute_ordinary_outer_locals():
    _, _, _, _, edges = _observe("def helper():\n    pass", "helper()")
    assert edges == {"helper"}


@pytest.mark.parametrize("body, expected", [
    ("def helper():\n    pass\ndel helper\nhelper()", {"helper"}),
    ("def helper():\n    pass\nunknown()\nhelper()", set()),
    ("def helper():\n    pass\nif condition:\n    del helper\nhelper()", set()),
], ids=["direct-delete-restores-global", "unknown-effect-refuses-old-root", "conditional-delete-unknown"])
def test_source_ordered_deletion_and_uncertainty(body, expected):
    _, _, _, _, edges = _observe(body)
    assert edges == expected
