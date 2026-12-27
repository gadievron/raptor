"""Direct explicit class-import negative roots: existing class-body family QUALITY0."""
import ast
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import python_module_callgraph as graphs

_PINS = ("ANALYSIS_CLASS_IMPORT_ROOT", "ANALYSIS_CLASS_IMPORT_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / "core/analysis/python_module_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial class import diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _observe(body, after=""):
    source = "def helper():\n    pass\ndef outer():\n    class C:\n"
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
    return graph, owner, syntax.body[0], {node.name for node in graph.successors(owner)}


def test_original_api_class_import_cannot_borrow_module_function():
    graph, owner, syntax, edges = _observe("from remote import helper\nhelper()")
    imported, statement = syntax.body
    assert isinstance(imported, ast.ImportFrom) and imported.module == "remote"
    assert len(imported.names) == 1 and imported.names[0].name == "helper"
    assert imported.names[0].asname is None
    assert isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
    assert isinstance(statement.value.func, ast.Name) and statement.value.func.id == "helper"
    assert imported.end_lineno < statement.lineno
    assert graph.import_map == {} and "helper" not in graph.rebound_names
    assert not graph.namespace_unprovable
    assert edges == set()


@pytest.mark.parametrize("declaration", [
    "import remote as helper", "import remote.child as helper", "import helper.child",
    "from remote import worker as helper", "from .remote import worker as helper",
    "from remote import other, worker as helper", "import remote as other, remote.child as helper",
], ids=["import-alias", "dotted-alias", "dotted-root", "from-alias", "relative-from", "multiple-from", "multiple-import"])
def test_only_explicit_class_bound_root_is_refused(declaration):
    _, _, _, edges = _observe(declaration + "\nhelper()")
    assert edges == set()


@pytest.mark.parametrize("body", [
    "helper()\nfrom remote import helper",
    "from remote import other\nhelper()",
    "import remote.child\nhelper()",
    "from remote import helper as other\nhelper()",
], ids=["before-import", "unrelated-from", "other-dotted-root", "renamed-away"])
def test_global_lookup_before_or_outside_selected_class_root(body):
    _, _, _, edges = _observe(body)
    assert edges == {"helper"}


def test_direct_deletion_restores_global_candidate():
    _, _, _, edges = _observe("from remote import helper\ndel helper\nhelper()")
    assert edges == {"helper"}


def test_import_does_not_pollute_outer_function_binding():
    _, _, _, edges = _observe("from remote import helper", "helper()")
    assert edges == {"helper"}


@pytest.mark.parametrize("body, member", [
    ("from remote import helper\ndef method(self):\n    helper()", "outer.C.method"),
    ("from remote import helper\nrun = lambda: helper()", "outer.C.run"),
], ids=["method-body", "lambda-body"])
def test_deferred_function_bodies_keep_module_lookup(body, member):
    graph, _, _, edges = _observe(body)
    node = graph.find(member)
    assert node is not None and {target.name for target in graph.successors(node)} == {"helper"}
    assert edges == set()


@pytest.mark.parametrize("expression", [
    "def method(value=helper()):\n    pass",
    "@helper()\ndef method():\n    pass",
    "run = lambda value=helper(): None",
    "[item for item in helper()]",
], ids=["method-default", "decorator", "lambda-default", "comprehension-first-iterator"])
def test_eager_class_expressions_keep_import_negative_root(expression):
    graph, _, _, edges = _observe("from remote import helper\n" + expression)
    assert edges == set()
    assert not any(target.name == "helper" for node in graph.nodes() if node != graph.entry_node
                   for target in graph.successors(node))


def test_comprehension_body_keeps_global_lookup():
    _, _, _, edges = _observe("from remote import helper\n[helper() for item in ()]")
    assert edges == {"helper"}


def test_unknown_effect_retains_root_specific_refusal():
    _, _, _, edges = _observe("from remote import helper\nunknown()\nhelper()")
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
    with pytest.raises(AssertionError, match="partial class import"):
        _origin()
