"""Closed lexical direct-definition recall through the original graph API."""
import pytest
from core.analysis.python_module_callgraph import build_python_module_callgraph


def _observe(source, caller="outer.caller", target="outer.helper"):
    graph = build_python_module_callgraph(source)
    assert graph is not None
    caller_node = graph.find(caller)
    target_node = graph.find(target)
    assert caller_node is not None and target_node is not None
    edges = tuple(graph.successors(caller_node))
    body = graph.function_ast(target)
    return graph, caller_node, target_node, edges, body


def test_unique_enclosing_direct_sibling_has_its_physical_target():
    source = "def outer():\n    def helper(value):\n        return value\n    def caller(value):\n        return helper(value)\n    return caller\n"
    graph, caller, target, edges, body = _observe(source)
    assert (caller.name, caller.lineno, target.name, target.lineno) == ("outer.caller", 4, "outer.helper", 2)
    assert body.lineno == 2 and body.name == "helper"
    assert target in edges


def test_unique_nested_self_recursion_has_its_own_physical_node():
    source = "def outer():\n    def helper(value):\n        return helper(value)\n    return helper\n"
    graph, caller, target, edges, body = _observe(source, "outer.helper")
    assert caller == target and target.lineno == 2
    assert target in edges


@pytest.mark.parametrize("body", [
    "def helper(value):\n        return value\n    def caller(helper):\n        return helper(1)",
    "def helper(value):\n        return value\n    def caller(value):\n        helper = value\n        return helper(1)",
    "def helper(value):\n        return value\n    def caller(value):\n        global helper\n        return helper(value)",
    "def helper(value):\n        return value\n    def caller(value):\n        nonlocal helper\n        return helper(value)",
    "def helper(value):\n        return value\n    def caller(value):\n        exec(value)\n        return helper(value)",
    "def helper(value):\n        return value\n    def caller(value):\n        e = exec\n        e(value)\n        return helper(value)",
    "def helper(value=unknown):\n        return value\n    def caller(value):\n        return helper(value)",
    "def helper(value):\n        return value\n    def caller(value=(helper := unknown)):\n        return helper(value)",
], ids=["parameter", "assignment", "global", "nonlocal", "dynamic", "dynamic-alias", "default-header", "header-namedexpr"])
def test_uncertain_enclosing_binding_never_adds_new_target(body):
    source = "def outer():\n    " + body + "\n    return caller\n"
    graph, caller, target, edges, node = _observe(source)
    assert target not in edges


def test_existing_immediate_nested_definition_still_resolves():
    source = "def outer():\n    def helper(value):\n        return value\n    return helper(1)\n"
    graph, caller, target, edges, body = _observe(source, "outer")
    assert target in edges


def test_class_scope_is_not_an_enclosing_function_binding():
    source = "class Outer:\n    def helper(value):\n        return value\n    def caller(value):\n        return helper(value)\n"
    graph, caller, target, edges, body = _observe(source, "Outer.caller", "Outer.helper")
    assert target not in edges


def test_return_before_target_definition_does_not_add_unbound_target():
    source = "def outer():\n    def caller():\n        return helper()\n    return caller\n    def helper():\n        pass\n"
    graph, caller, target, edges, body = _observe(source)
    assert target.lineno == 5
    assert target not in edges


def test_repeated_calls_share_parent_proof_and_keep_same_source_target():
    source = "def outer():\n    def helper(value):\n        return value\n    def caller(value):\n        helper(value)\n        return helper(value)\n    return caller\n"
    graph, caller, target, edges, body = _observe(source)
    assert (caller.lineno, target.lineno) == (4, 2)
    assert edges == (target,)
