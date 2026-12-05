import builtins
import functools
from types import ModuleType, SimpleNamespace

import pytest

from core.dataflow import structural_validator as sv
from core.inventory.call_graph import FileCallGraph
from core.testing.module_state import isolated_module_state
from core.testing.module_views import module_function_view


@pytest.fixture(autouse=True)
def _private_function_span_memo():
    original = sv._extract_functions_cached
    private = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(sv, {"_extract_functions_cached": private}):
        yield


def _owned_parser_view(tree, seen):
    """Private parser-fault seam; it cannot establish a real source edge."""
    parser = SimpleNamespace(parse=lambda content: tree)
    imports = ModuleType("core.inventory.extractors")
    imports._TS_AVAILABLE = True
    imports._ts_language = lambda language: object()
    imports._ts_parser_for = lambda language: parser

    def import_owned(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name == imports.__name__:
            return imports
        return builtins.__import__(name, globals, locals, fromlist, level)

    def extract(content, *, _tree):
        seen.append((content, _tree))
        return FileCallGraph()

    return module_function_view(
        sv, bindings={"_EXTRACTORS": {"javascript": extract}},
        import_hook=import_owned,
    )


def test_error_recovery_tree_never_reaches_graph_extraction():
    tree = SimpleNamespace(root_node=SimpleNamespace(has_error=True))
    seen = []
    view = _owned_parser_view(tree, seen)
    assert view._extract_graph("owned invalid source", "javascript") is None
    assert seen == []


def test_valid_tree_still_reaches_graph_extraction():
    tree = SimpleNamespace(root_node=SimpleNamespace(has_error=False))
    seen = []
    view = _owned_parser_view(tree, seen)
    graph = view._extract_graph("owned valid source", "javascript")
    assert graph is not None
    assert seen == [("owned valid source", tree)]


@pytest.mark.parametrize("language,suffix,grammar", [
    ("javascript", "js", "tree_sitter_javascript"),
    ("typescript", "ts", "tree_sitter_typescript"),
    ("tsx", "tsx", "tree_sitter_typescript"),
])
def test_real_syntax_recovery_cannot_refute_a_path(tmp_path, language, suffix, grammar):
    pytest.importorskip(grammar)
    from core.inventory.extractors import _ts_parser_for

    source = (
        "function first() {\n  return 1;\n}\n"
        "function second() {\n  return 2;\n}\n"
        "if (\n"
    )
    parser = _ts_parser_for(language)
    assert parser is not None
    tree = parser.parse(source.encode())
    assert tree is not None and tree.root_node.has_error
    assert sv._extract_graph(source, language) is None
    name = f"owned.{suffix}"
    (tmp_path / name).write_text(source)
    result = sv.validate_structurally({
        "source": {"file": name, "line": 2},
        "sink": {"file": name, "line": 5},
    }, tmp_path, language=language)
    assert result.verdict == "inconclusive"
    assert not result.refuted
    assert result.evidence[0].get("call_link_to_next") is None


@pytest.mark.parametrize("language,suffix,grammar", [
    ("javascript", "js", "tree_sitter_javascript"),
    ("typescript", "ts", "tree_sitter_typescript"),
    ("tsx", "tsx", "tree_sitter_typescript"),
])
def test_real_recovered_calls_cannot_confirm_a_path(tmp_path, language, suffix, grammar):
    pytest.importorskip(grammar)
    from core.inventory.extractors import _ts_parser_for

    source = "function handler(value) {\n  const copied = value;\n  sink(copied);\n}\nif (\n"
    parser = _ts_parser_for(language)
    assert parser is not None
    tree = parser.parse(source.encode())
    assert tree is not None and tree.root_node.has_error
    # Recovery still observes the call, so the existing positive-edge
    # shortcut alone would not reveal that the source failed to parse.
    recovered = sv._EXTRACTORS[language](source, _tree=tree)
    assert any(call.caller == "handler" and call.chain == ["sink"] for call in recovered.calls)
    name = f"owned.{suffix}"
    (tmp_path / name).write_text(source)
    result = sv.validate_structurally({
        "source": {"file": name, "line": 2},
        "sink": {"file": name, "line": 3},
    }, tmp_path, language=language)
    assert result.verdict == "inconclusive"
    assert result.evidence[0].get("call_link_to_next") is None


@pytest.mark.parametrize("language,suffix,grammar", [
    ("javascript", "js", "tree_sitter_javascript"),
    ("typescript", "ts", "tree_sitter_typescript"),
    ("tsx", "tsx", "tree_sitter_typescript"),
])
def test_real_complete_call_free_source_still_refutes(tmp_path, language, suffix, grammar):
    pytest.importorskip(grammar)
    source = "function first() {\n  return 1;\n}\nfunction second() {\n  return 2;\n}\n"
    name = f"owned.{suffix}"
    (tmp_path / name).write_text(source)
    graph = sv._extract_graph(source, language)
    assert graph is not None and graph.calls == []
    result = sv.validate_structurally({
        "source": {"file": name, "line": 2},
        "sink": {"file": name, "line": 5},
    }, tmp_path, language=language)
    assert result.refuted


def test_valid_python_return_flow_is_unchanged(tmp_path):
    source = "def source():\n    return input()\n\ndef handler():\n    value = source()\n    eval(value)\n"
    (tmp_path / "owned.py").write_text(source)
    result = sv.validate_structurally({
        "source": {"file": "owned.py", "line": 2},
        "sink": {"file": "owned.py", "line": 6},
    }, tmp_path, language="python")
    assert result.verdict == "confirmed"
