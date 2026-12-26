"""Module graph variant and AST accessors retain source declaration order."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import python_module_callgraph as original

_PINS = ("ANALYSIS_MODULE_ORDER_ROOT", "ANALYSIS_MODULE_ORDER_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/python_module_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial module-order diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_source():
    _origin()


def _observe(source, name):
    graph = original.build_python_module_callgraph(source)
    assert graph is not None, "self-authored valid Python source required"
    variants = graph.find_all(name)
    chosen = graph.find(name)
    asts = graph.function_asts(name)
    chosen_ast = graph.function_ast(name)
    nodes = tuple(graph.nodes())
    successors = {node: tuple(graph.successors(node)) for node in nodes}
    return graph, variants, chosen, asts, chosen_ast, nodes, successors


@pytest.mark.parametrize("source,name,rows,value,params", [
    ("flag = True\nif flag:\n    def f():\n        return 'early'\ndef f():\n    return 'late'\n",
     "f", (3, 5), "late", ()),
    ("flag = False\nif flag:\n    def f():\n        return 'early'\ndef f():\n    return 'late'\n",
     "f", (3, 5), "late", ()),
    ("flag = True\ndef f():\n    return 'early'\nif flag:\n    def f():\n        return 'late'\n",
     "f", (2, 5), "late", ()),
    ("flag = True\nif flag:\n    def f():\n        return 'early'\nif flag:\n    def f():\n        return 'late'\n",
     "f", (3, 6), "late", ()),
    ("flag = True\nif flag:\n    if flag:\n        def f():\n            return 'early'\ndef f():\n    return 'late'\n",
     "f", (4, 6), "late", ()),
    ("flag = True\nif flag:\n    def f():\n        return 'early'\nelse:\n    def f():\n        return 'late'\n",
     "f", (3, 6), "late", ()),
    ("class C:\n    flag = True\n    if flag:\n        def f(self):\n            return 'early'\n    def f(self):\n        return 'late'\n",
     "C.f", (4, 6), "late", ("self",)),
    ("def outer():\n    flag = True\n    if flag:\n        def f():\n            return 'early'\n    def f():\n        return 'late'\n    return f()\n",
     "outer.f", (4, 6), "late", ()),
    ("def f():\n    return 'early'\ndef f():\n    return 'late'\n",
     "f", (1, 3), "late", ()),
    ("def f():\n    return 'only'\n", "f", (1,), "only", ()),
], ids=["compound-before-direct-true", "compound-before-direct-false", "direct-before-compound",
        "two-compound-siblings", "nested-compound-before-direct", "same-if-two-branches",
        "class-member-neighbor", "nested-function-neighbor", "ordinary-sequential", "singleton"])
def test_source_order_and_last_source_ast_contract(source, name, rows, value, params):
    graph, variants, chosen, asts, chosen_ast, nodes, successors = _observe(source, name)
    # These are source-order accessors, not a claim about which conditional
    # definition executes. The graph deliberately keeps every variant.
    assert [(node.name, node.lineno) for node in variants] == [(name, row) for row in rows]
    assert chosen is variants[-1] and chosen.lineno == rows[-1]
    assert tuple(node.params for node in variants) == (params,) * len(rows)
    assert [node.lineno for node in asts] == list(rows)
    assert chosen_ast is asts[-1] and chosen_ast.lineno == rows[-1]
    assert chosen_ast.body[0].value.value == value
    assert tuple(node for node in nodes if node.name == name) == variants
    assert len({(node.name, node.lineno) for node in variants}) == len(rows)
    if name == "f":
        assert set(variants) <= set(successors[graph.entry])
    if name == "C.f":
        assert all(node.is_method and node.class_name == "C" for node in variants)
    if name == "outer.f":
        assert set(variants) <= set(successors[graph.find("outer")])


def test_variant_node_keys_and_outgoing_body_edges_remain_owned():
    source = ("flag = True\n"
              "def left():\n    return 1\n"
              "def right():\n    return 2\n"
              "if flag:\n    def f():\n        left()\n"
              "def f():\n    right()\n"
              "def caller():\n    f()\n")
    graph, variants, chosen, asts, chosen_ast, nodes, successors = _observe(source, "f")
    assert [(node.name, node.lineno, node.end_lineno, node.params, node.is_method, node.class_name)
            for node in variants] == [("f", 7, 8, (), False, None), ("f", 9, 10, (), False, None)]
    assert chosen is variants[1] and chosen_ast is asts[1]
    assert {node.name for node in successors[variants[0]]} == {"left"}
    assert {node.name for node in successors[variants[1]]} == {"right"}
    assert set(variants) <= set(successors[graph.find("caller")])
    assert set(variants) <= set(successors[graph.entry])
    assert len([node for node in nodes if node.name == "f"]) == 2


def test_owned_path_input_obeys_the_same_source_order(tmp_path):
    source = "flag = True\nif flag:\n    def f(): return 'early'\ndef f(): return 'late'\n"
    path = tmp_path / "owned_module.py"
    path.write_text(source, encoding="utf-8")
    graph, variants, chosen, asts, chosen_ast, _, _ = _observe(path, "f")
    assert graph.file_path == str(path)
    assert [node.lineno for node in variants] == [3, 4]
    assert chosen.lineno == 4 and chosen_ast is asts[-1]
    assert path.read_text(encoding="utf-8") == source


def test_ordinary_environment_needs_no_optional_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_optional_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial module-order"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_hash_is_refused(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
