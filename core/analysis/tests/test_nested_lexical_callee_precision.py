"""Nearest complete direct-body lexical definition hides outer namesakes."""

import copy
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph as package
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor

_PINS = ("ANALYSIS_PACKAGE_EXPECTED_ROOT", "ANALYSIS_PACKAGE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(package.__file__).resolve()
    assert actual == root / "core/analysis/package_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty package diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _build(source, corrupt_parent=False):
    items = [item.to_dict() for item in PythonExtractor().extract("pkg/local.py", source)]
    if corrupt_parent:
        parent = next(item for item in items if item["name"] == "middle")
        parent["line_end"] = str(parent["line_end"])
    inventory = {"files": [{"path": "pkg/local.py", "language": "python", "items": items,
                            "call_graph": extract_call_graph_python(source).to_dict()}]}
    original = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == original
    restored = package.PackageCallGraph.from_dict(graph.to_dict())
    assert restored.edges == graph.edges
    assert restored.unresolved_calls == graph.unresolved_calls
    return graph


def _line(source, text):
    return source.splitlines().index(text) + 1


def _site(graph, line):
    nodes = {node.node_id: node for node in graph.nodes}
    return [(nodes[edge.src], nodes[edge.dst], edge) for edge in graph.edges
            if line in edge.lines and nodes[edge.dst].name == "leaf"]


def _source(asynchronous=False):
    middle = "async def" if asynchronous else "def"
    return ("def root():\n"
            "    def leaf():\n"
            "        return 'outer'\n"
            f"    {middle} middle():\n"
            "        def leaf():\n"
            "            return 'inner'\n"
            "        leaf()\n"
            "    leaf()\n")


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
def test_direct_body_uses_only_nearest_lexical_definition(asynchronous):
    source = _source(asynchronous)
    edges = _site(_build(source), _line(source, "        leaf()"))
    assert len(edges) == 1
    caller, target, edge = edges[0]
    assert (caller.file_path, caller.name) == ("pkg/local.py", "middle")
    assert (target.file_path, target.line) == ("pkg/local.py", _line(source, "        def leaf():"))
    assert edge.tier == package.TIER_RESOLVED_STATIC
    assert edge.kind == package.KIND_CALL


@pytest.mark.parametrize("asynchronous", [False, True])
def test_outer_neighbor_keeps_its_own_definition(asynchronous):
    source = _source(asynchronous)
    edges = _site(_build(source), _line(source, "    leaf()"))
    assert len(edges) == 1
    assert (edges[0][0].name, edges[0][1].line) == ("root", _line(source, "    def leaf():"))
    assert edges[0][2].tier == package.TIER_RESOLVED_STATIC


def test_same_lexical_scope_namesakes_keep_convention_fanout():
    source = ("def root():\n"
              "    def leaf(): pass\n"
              "    def middle():\n"
              "        if flag:\n"
              "            def leaf(): pass\n"
              "        else:\n"
              "            def leaf(): return 1\n"
              "        leaf()\n")
    edges = _site(_build(source), 8)
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {5, 7}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)


def test_incomplete_strict_parent_identity_does_not_gain_static_tier():
    source = _source()
    edges = _site(_build(source, corrupt_parent=True), 7)
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {2, 5}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)


@pytest.mark.parametrize("deferred", [False, True], ids=["default-header", "nested-body"])
def test_nested_header_or_deeper_body_is_not_newly_promoted(deferred):
    prefix = ("def root():\n"
              "    def leaf(): pass\n"
              "    def middle():\n"
              "        def leaf(): pass\n")
    suffix = ("        def child():\n            leaf()\n" if deferred else
              "        def child(value=leaf()): pass\n")
    source = prefix + suffix
    edges = _site(_build(source), 6 if deferred else 5)
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {2, 4}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)


def test_sibling_local_definition_does_not_capture_outer_neighbor():
    source = ("def root():\n"
              "    def leaf(): pass\n"
              "    def sibling():\n"
              "        def leaf(): pass\n"
              "        leaf()\n"
              "    def middle():\n"
              "        leaf()\n")
    edges = _site(_build(source), 7)
    assert len(edges) == 1
    assert (edges[0][0].name, edges[0][1].line) == ("middle", 2)


def test_generic_collection_needs_no_task_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("supplied", [{_PINS[0]: "/tmp"}, {_PINS[1]: "0" * 64},
                                      {_PINS[0]: "", _PINS[1]: ""}])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, supplied):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    for key, value in supplied.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("class_form", ["body", "header", "decorator"])
def test_class_namespace_sites_do_not_gain_enclosing_function_static_target(class_form):
    prefix = ("def root():\n"
              "    def leaf(): pass\n"
              "    def middle():\n"
              "        def leaf(): pass\n")
    forms = {
        "body": ("        class C:\n"
                 "            def leaf(): pass\n"
                 "            leaf()\n", 7),
        "header": ("        class C(leaf()):\n"
                   "            pass\n", 5),
        "decorator": ("        @leaf()\n"
                      "        class C:\n"
                      "            pass\n", 5),
    }
    suffix, line = forms[class_form]
    source = prefix + suffix
    graph = _build(source)
    edges = _site(graph, line)
    if class_form == "body":
        # Raw lexical observation survives, but a preceding class-dictionary
        # definition cannot borrow either enclosing function's leaf target.
        from core.inventory.call_graph import (
            _normalise_scoped_import_channel, _scoped_import_rows_match,
        )
        raw = extract_call_graph_python(source).to_dict()
        calls = [(index, call) for index, call in enumerate(raw["calls"])
                 if call["line"] == line and call["chain"] == ["leaf"]]
        assert len(calls) == 1, "class-body raw lexical call was lost"
        sites, receipt, loss = _normalise_scoped_import_channel(raw)
        assert receipt is not None and loss is False
        assert _scoped_import_rows_match(sites, raw["calls"])
        rows = [site for site in sites if site["call_index"] == calls[0][0]]
        assert len(rows) == 1 and rows[0]["import_target"] == ""
        assert edges == []
        assert not any(line in edge.lines for edge in graph.edges)
        unresolved = [site for site in graph.unresolved_calls
                      if site.file_path == "pkg/local.py" and site.line == line
                      and site.chain == ("leaf",)]
        assert len(unresolved) == 1
        assert unresolved[0].reason == package.REASON_UNKNOWN_NAME
        assert unresolved[0].tier == package.TIER_UNRESOLVED
        return
    # Header/decorator observations retain their original convention tier;
    # this test adds no new caller or target precision at those boundaries.
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {2, 4}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)


def test_original_class_receiver_method_route_is_unchanged():
    source = ("def root():\n"
              "    def leaf(): pass\n"
              "    def middle():\n"
              "        def leaf(): pass\n"
              "class C:\n"
              "    def leaf(self): pass\n"
              "    def method(self):\n"
              "        self.leaf()\n")
    graph = _build(source)
    nodes = {node.node_id: node for node in graph.nodes}
    edges = [(nodes[edge.src], nodes[edge.dst], edge) for edge in graph.edges
             if 8 in edge.lines]
    assert len(edges) == 1
    caller, target, edge = edges[0]
    assert (caller.name, target.name, target.line) == ("C.method", "C.leaf", 6)
    assert edge.tier == package.TIER_RESOLVED_CONVENTION
    assert edge.kind == package.KIND_METHOD_CALL


def test_unrelated_class_conservatively_blocks_only_new_refinement():
    source = _source() + "class Other:\n    pass\n"
    edges = _site(_build(source), 7)
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {2, 5}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)


@pytest.mark.parametrize("observation", ["missing", None, {}, [{"name": None}], ["invalid"]])
def test_missing_or_malformed_class_observation_cannot_prove_class_free(observation):
    source = _source()
    cg = extract_call_graph_python(source).to_dict()
    if observation == "missing":
        cg.pop("classes", None)
    else:
        cg["classes"] = observation
    inventory = {"files": [{
        "path": "pkg/local.py", "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract("pkg/local.py", source)],
        "call_graph": cg,
    }]}
    original = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == original
    restored = package.PackageCallGraph.from_dict(graph.to_dict())
    assert restored.edges == graph.edges
    edges = _site(graph, 7)
    assert len(edges) == 2
    assert {target.line for _, target, _ in edges} == {2, 5}
    assert all(edge.tier == package.TIER_RESOLVED_CONVENTION for _, _, edge in edges)
