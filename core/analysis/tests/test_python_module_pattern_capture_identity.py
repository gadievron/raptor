"""Module pattern captures are negative source-identity facts, not import proof."""
import ast

import pytest

from core.analysis.python_module_callgraph import build_python_module_callgraph


def _observe(pattern, guard=""):
    source = "import remote\nmatch subject:\n    case " + pattern + guard + ":\n        pass\ndef caller():\n    return remote.run()\n"
    syntax = ast.parse(source)
    graph = build_python_module_callgraph(source)
    assert graph is not None
    assert graph.find("caller") is not None
    assert isinstance(graph.function_ast("caller"), ast.FunctionDef)
    assert graph.import_map == {"remote": "remote"}
    assert graph.namespace_unprovable is False
    return graph, syntax.body[1].cases[0].pattern


def test_module_capture_cannot_preserve_plain_import_identity():
    graph, pattern = _observe("remote")
    assert isinstance(pattern, ast.MatchAs) and pattern.name == "remote"
    assert pattern.pattern is None
    assert not any(isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
                   for node in ast.walk(pattern))
    assert graph.nonimport_distrusted_roots == frozenset({"caller", "remote"})
    assert graph.distrusted_roots == frozenset({"caller", "remote"})


@pytest.mark.parametrize("pattern, expected", [
    ("[remote]", {"remote"}),
    ("[*remote]", {"remote"}),
    ("{'key': remote}", {"remote"}),
    ("{'key': value, **remote}", {"value", "remote"}),
    ("None as remote", {"remote"}),
    ("Box(field=remote)", {"remote"}),
    ("[remote] as whole", {"remote", "whole"}),
], ids=["sequence", "star", "mapping-value", "mapping-rest", "as", "class-value", "nested-as"])
def test_capture_string_fields_poison_exact_bound_roots(pattern, expected):
    graph, _ = _observe(pattern)
    assert graph.nonimport_distrusted_roots == frozenset(expected | {"caller"})
    assert graph.distrusted_roots == frozenset(expected | {"caller"})


@pytest.mark.parametrize("pattern, expected", [
    ("_", set()),
    ("Namespace.remote", set()),
    ("Box(remote=captured)", {"captured"}),
    ("'remote'", set()),
], ids=["wildcard", "attribute-value", "class-keyword-not-binding", "literal"])
def test_nonbinding_pattern_spellings_do_not_poison_import(pattern, expected):
    graph, _ = _observe(pattern)
    assert graph.nonimport_distrusted_roots == frozenset(expected | {"caller"})
    assert graph.distrusted_roots == frozenset(expected | {"caller"})


def test_guard_does_not_restore_import_identity():
    graph, _ = _observe("{'key': remote}", " if False")
    assert graph.nonimport_distrusted_roots == frozenset({"caller", "remote"})
    assert graph.distrusted_roots == frozenset({"caller", "remote"})


def test_function_capture_remains_local_not_module_poison():
    source = "import remote\ndef caller(subject):\n    match subject:\n        case remote:\n            return remote.run()\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None
    function = graph.function_ast("caller")
    assert isinstance(function, ast.FunctionDef)
    assert "remote" in graph.binding_names(function)
    assert graph.nonimport_distrusted_roots == frozenset({"caller"})
    assert graph.distrusted_roots == frozenset({"caller"})
    assert graph.import_map == {"remote": "remote"}


def test_class_capture_does_not_rebind_module_import():
    source = "import remote\nclass C:\n    match subject:\n        case remote:\n            pass\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None
    assert graph.nonimport_distrusted_roots == frozenset({"C"})
    assert graph.distrusted_roots == frozenset({"C"})
    assert graph.import_map == {"remote": "remote"}


def test_capture_marks_declared_function_slot_rebound():
    source = "def helper():\n    pass\nmatch subject:\n    case helper:\n        pass\ndef caller():\n    helper()\n"
    graph = build_python_module_callgraph(source)
    assert graph is not None and graph.find("helper") is not None
    assert "helper" in graph.rebound_names
    assert "helper" in graph.nonimport_distrusted_roots


@pytest.mark.parametrize("binding", ["remote = value", "del remote", "import other as remote"],
                         ids=["assignment", "deletion", "import-alias"])
def test_existing_module_binding_guards_preserved(binding):
    graph = build_python_module_callgraph("import remote\n" + binding + "\n")
    assert graph is not None
    assert "remote" in graph.distrusted_roots
