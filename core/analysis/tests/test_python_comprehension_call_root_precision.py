"""Comprehension-local call roots cannot borrow module function identities."""
import ast

import pytest

from core.analysis.python_module_callgraph import build_python_module_callgraph

_PREFIX = "def helper():\n    pass\n"


def _observe(body, parameters="callbacks"):
    source = _PREFIX + "def caller(" + parameters + "):\n" + "\n".join("    " + line for line in body.splitlines()) + "\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None
    owner = graph.find("caller")
    target = graph.find("helper")
    assert owner is not None and target is not None
    syntax = graph.function_ast("caller")
    assert isinstance(syntax, ast.FunctionDef)
    edges = {node.name for node in graph.successors(owner)}
    return graph, owner, target, syntax, edges


def test_comprehension_local_call_cannot_name_module_helper():
    graph, owner, target, syntax, edges = _observe("return [helper() for helper in callbacks]")
    comp = syntax.body[0].value
    assert isinstance(comp, ast.ListComp)
    assert isinstance(comp.elt, ast.Call) and comp.elt.func.id == "helper"
    assert isinstance(comp.generators[0].target, ast.Name)
    assert isinstance(comp.generators[0].target.ctx, ast.Store)
    assert comp.generators[0].target.id == "helper"
    assert target.lineno == 1 and owner.lineno == 3
    assert edges == set()


@pytest.mark.parametrize("body", [
    "return {helper() for helper in callbacks}",
    "return {0: helper() for helper in callbacks}",
    "return (helper() for helper in callbacks)",
    "return [item for helper in callbacks if helper() for item in callbacks]",
    "return [item for helper in callbacks for item in helper()]",
    "return [item for item in callbacks if helper() for helper in callbacks]",
    "return [[item for item in helper()] for helper in callbacks]",
    "return [[helper() for helper in callbacks] for item in callbacks]",
    "return [helper() for (helper, item) in callbacks]",
    "items = [helper() for helper in callbacks]; return items",
], ids=["set", "dict-value", "generator", "filter", "later-iterator", "later-target-unbound",
        "nested-first-iterator-outer-target", "nested-inner-target", "unpack", "same-row"])
def test_bound_callsite_roots_refuse_without_outer_scope_pollution(body):
    _, _, _, _, edges = _observe(body)
    assert edges == set()


@pytest.mark.parametrize("body", [
    "return [item for item in helper()]",
    "return [helper() for item in callbacks]",
    "items = [helper for helper in callbacks]\nreturn helper()",
    "helper()\nreturn [item for helper in callbacks for item in callbacks]",
    "return [([helper for helper in callbacks], helper()) for item in callbacks]",
], ids=["first-iterator-outer", "unrelated-target", "outside-after", "outside-before", "nested-frame-does-not-leak"])
def test_known_module_call_outside_bound_frame_remains(body):
    _, _, _, _, edges = _observe(body)
    assert edges == {"helper"}


def test_attribute_target_does_not_bind_its_object_name():
    _, _, _, syntax, edges = _observe("return [helper() for obj.value in callbacks]", "callbacks, obj")
    assert isinstance(syntax.body[0].value.generators[0].target, ast.Attribute)
    assert edges == {"helper"}


def test_existing_parameter_shadow_still_refuses():
    _, _, _, _, edges = _observe("return [helper() for item in callbacks]", "callbacks, helper")
    assert edges == set()


def test_class_qualified_root_bound_by_comprehension_is_not_module_class():
    source = "class H:\n    @staticmethod\n    def run(): pass\ndef caller(callbacks):\n    return [H.run() for H in callbacks]\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None and graph.find("H.run") is not None
    owner = graph.find("caller")
    assert owner is not None
    assert {node.name for node in graph.successors(owner)} == set()


def test_method_self_root_bound_by_comprehension_is_not_original_receiver():
    source = "class H:\n    def run(self): pass\n    def caller(self, callbacks):\n        return [self.run() for self in callbacks]\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None and graph.find("H.run") is not None
    owner = graph.find("H.caller")
    assert owner is not None
    assert {node.name for node in graph.successors(owner)} == set()


def test_nested_comprehension_inside_subscript_target_does_not_bind_outer_helper():
    body = "return [helper() for bucket[[helper for helper in xs][0]] in callbacks]"
    _, _, _, syntax, edges = _observe(body, "bucket, callbacks, xs")
    outer = syntax.body[0].value
    assert isinstance(outer, ast.ListComp)
    target = outer.generators[0].target
    assert isinstance(target, ast.Subscript) and target.value.id == "bucket"
    inner = next(node for node in ast.walk(target) if isinstance(node, ast.ListComp))
    assert inner.generators[0].target.id == "helper"
    assert isinstance(inner.generators[0].target.ctx, ast.Store)
    assert outer.elt.func.id == "helper"
    assert edges == {"helper"}
