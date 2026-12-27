"""One cause: static Go import bindings can use escaped interpreted string identities."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

from core.analysis import reachability
from core.inventory import call_graph
from core.testing.reachability_state import isolated_reachability_caches

_PIN_NAMES = (
    "ANALYSIS_GO_ESCAPED_EXPECTED_ROOT",
    "ANALYSIS_GO_ESCAPED_GRAPH_SHA256",
    "ANALYSIS_GO_ESCAPED_REACH_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module in (call_graph, reachability)]
    assert actual == [root / "core/inventory/call_graph.py",
                      root / "core/analysis/reachability.py"]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty escaped-import diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_go_frontend_and_owned_cache():
    _assert_original_origins()
    assert importlib.util.find_spec("tree_sitter_go") is not None, "Go grammar required"
    with isolated_reachability_caches():
        yield


def _graph(source):
    graph = call_graph.extract_call_graph_go(source)
    assert graph.package_name == "sample", "actual Go parser must retain source evidence"
    restored = call_graph.FileCallGraph.from_dict(graph.to_dict())
    assert restored.to_dict() == graph.to_dict()
    return graph


def _inventory(graph):
    return {"files": [{"path": "src/main.go", "language": "go",
                       "call_graph": graph.to_dict()}]}


@pytest.mark.parametrize("literal", [r'"\x6eet/http"', r'"n\x65t/http"', r'"net\x2fhttp"'])
def test_original_consumer_recovers_whole_escaped_namespace(literal):
    graph = _graph(f'package sample\nimport h {literal}\nfunc caller() {{ h.ListenAndServe(":8080", nil) }}\n')
    result = reachability.function_called(_inventory(graph), "net/http.ListenAndServe")
    assert result.verdict is reachability.Verdict.CALLED
    assert result.evidence == (("src/main.go", 3),)
    assert graph.imports == {"h": "net/http"}
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [
        (["h", "ListenAndServe"], "caller", 3),
    ]


def test_original_consumer_must_not_call_fragment_namespace():
    graph = _graph(r'''package sample
import h "\x6eet/http"
func caller() { h.ListenAndServe(":8080", nil) }
''')
    wrong = reachability.function_called(_inventory(graph), "et/http.ListenAndServe")
    assert wrong.verdict is not reachability.Verdict.CALLED
    assert wrong.evidence == ()


@pytest.mark.parametrize("literal", [r'"\u006eet/http"', r'"\156et/http"', r'"\x80et/http"', r'"net\x20http"', r'"net\x2f../http"'])
def test_unsupported_escaped_import_refuses_whole_namespace(literal):
    graph = _graph(f'package sample\nimport h {literal}\nfunc caller() {{ h.ListenAndServe(":8080", nil) }}\n')
    assert "h" not in graph.imports
    for target in ("net/http.ListenAndServe", "et/http.ListenAndServe"):
        result = reachability.function_called(_inventory(graph), target)
        assert result.verdict is not reachability.Verdict.CALLED
        assert result.evidence == ()


@pytest.mark.parametrize("literal", ['"net/http"', '`net/http`', r'"\x6eet/http"'])
@pytest.mark.parametrize("binding", ["_", "."])
def test_escaped_blank_and_dot_imports_do_not_invent_explicit_binding(literal, binding):
    graph = _graph(f'package sample\nimport {binding} {literal}\nfunc caller() {{}}\n')
    assert graph.imports == {}
    assert graph.calls == []


@pytest.mark.parametrize("literal", ['"net/http"', '`net/http`', r'"\x6eet/http"'])
def test_default_binding_keeps_decoded_last_component(literal):
    graph = _graph(f'package sample\nimport {literal}\nfunc caller() {{ http.ListenAndServe(":8080", nil) }}\n')
    result = reachability.function_called(_inventory(graph), "net/http.ListenAndServe")
    assert result.verdict is reachability.Verdict.CALLED
    assert result.evidence == (("src/main.go", 3),)
    assert graph.imports == {"http": "net/http"}


def test_retained_original_parser_receives_whole_escaped_literal():
    source = r'''package sample
import h "\x6eet/http"
func caller() {}
'''
    tree = call_graph._ts_tree(source, "tree_sitter_go", "Go")
    assert tree is not None and not tree.root_node.has_error
    stack = [tree.root_node]
    literals = []
    while stack:
        node = stack.pop()
        if node.type == "interpreted_string_literal":
            literals.append(node)
        stack.extend(node.named_children)
    assert [node.text for node in literals] == [br'"\x6eet/http"']
    assert call_graph.extract_call_graph_go(source, _tree=tree).imports == {"h": "net/http"}


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match="partial"):
        _assert_original_origins()


@pytest.mark.parametrize("raw_size,accepted", [(4096, True), (4097, False)],
                         ids=["quoted-4096", "quoted-4097"])
def test_escaped_literal_raw_byte_cap_is_whole_namespace(raw_size, accepted):
    # Two quotes, four bytes for the one hex escape, then ASCII padding.
    literal = '"' + r'\x61' + "b" * (raw_size - 6) + '"'
    expected = "a" + "b" * (raw_size - 6)
    assert len(literal.encode("ascii")) == raw_size
    assert literal.count("\\") == 1
    graph = _graph(f"package sample\nimport p {literal}\nfunc caller() {{}}\n")
    assert graph.imports == ({"p": expected} if accepted else {})
    assert graph.calls == []
