"""Callable aliases add positive candidates without source-graph authority."""
from copy import deepcopy

import pytest

from core.analysis.package_callgraph import (
    DOCTRINE, KIND_CALL, KIND_FUNCTION_ALIAS, PackageCallGraph,
    TIER_HEURISTIC_DYNAMIC, TIER_RESOLVED_STATIC, build_package_callgraph,
)
from core.analysis.reachability import InternalFunction, Verdict, callers_of, function_called
from core.inventory import build_inventory
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.testing.reachability_state import isolated_reachability_caches


_SOURCE = "def _leaf():\n    pass\nALIAS = _leaf\ndef main():\n    ALIAS()\n"


def _record(source, path="owned.py"):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def _alias_edges(graph):
    return [edge for edge in graph.edges if edge.kind == KIND_FUNCTION_ALIAS]


def test_actual_inventory_alias_reaches_package_graph_as_candidate_only(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.py").write_text(_SOURCE)
    inventory = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    record, = inventory["files"]
    assert record["call_graph"]["function_aliases"] == {"ALIAS": "_leaf"}
    assert any(call["chain"] == ["ALIAS"] for call in record["call_graph"]["calls"])
    graph = build_package_callgraph(inventory)
    leaf, = [node for node in graph.nodes if node.name == "_leaf"]
    main, = [node for node in graph.nodes if node.name == "main"]
    edge, = _alias_edges(graph)
    assert (edge.src, edge.dst, edge.tier, edge.lines) == (main.node_id, leaf.node_id, TIER_HEURISTIC_DYNAMIC, (5,))
    assert any(site.chain == ("ALIAS",) and site.line == 5 for site in graph.unresolved_calls)
    assert graph.to_dict()["doctrine"] == DOCTRINE
    assert PackageCallGraph.from_dict(graph.to_dict()) == graph
    with isolated_reachability_caches():
        callers = callers_of(inventory, InternalFunction("owned.py", "_leaf", 1))
        assert callers.unresolved_files == ("owned.py",)
        assert not callers.all_callers
        assert function_called(inventory, "owned._leaf").verdict == Verdict.UNCERTAIN


@pytest.mark.parametrize("assignment", ["ALIAS = _leaf", "ALIAS: object = _leaf"])
def test_plain_and_annotated_aliases_have_heuristic_dynamic_edges(assignment):
    record = _record(f"def _leaf(): pass\n{assignment}\ndef main(): ALIAS()\n")
    graph = build_package_callgraph({"files": [record]})
    edge, = _alias_edges(graph)
    assert edge.tier == TIER_HEURISTIC_DYNAMIC


def test_genuine_direct_call_stays_static_beside_alias_candidate():
    graph = build_package_callgraph({"files": [_record(_SOURCE + "    _leaf()\n")]})
    assert len(_alias_edges(graph)) == 1
    leaf, = [node for node in graph.nodes if node.name == "_leaf"]
    direct = [edge for edge in graph.edges if edge.dst == leaf.node_id and edge.kind == KIND_CALL]
    assert direct and all(edge.tier == TIER_RESOLVED_STATIC for edge in direct)


@pytest.mark.parametrize("change", [
    "ALIAS = other\n", "del ALIAS\n", "escape(ALIAS)\n",
    "def shadow(ALIAS): pass\n", "def shadow():\n    ALIAS = other\n",
    "_leaf = other\n", "exec('opaque')\n", "globals()['ALIAS'] = other\n",
])
def test_visible_rebinding_shadowing_or_escape_refuses_alias_candidates(change):
    source = "def _leaf(): pass\nALIAS = _leaf\n" + change + "def main(): ALIAS()\n"
    graph = build_package_callgraph({"files": [_record(source)]})
    assert not _alias_edges(graph)
    assert any(site.chain == ("ALIAS",) for site in graph.unresolved_calls)


@pytest.mark.parametrize("aliases", [["bad"], "bad", 7, {"ALIAS": ["_leaf"]},
                                     {"ALIAS": "missing"}, {"ALIAS": "_leaf.other"}])
def test_malformed_or_unbound_alias_facts_do_not_create_candidates(aliases):
    record = _record(_SOURCE)
    record["call_graph"]["function_aliases"] = aliases
    assert not _alias_edges(build_package_callgraph({"files": [record]}))


def test_alias_table_budget_refuses_whole_table_and_discloses_loss():
    record = _record(_SOURCE)
    record["call_graph"]["function_aliases"] = {"ALIAS": "_leaf", **{f"other{i}": "_leaf" for i in range(128)}}
    graph = build_package_callgraph({"files": [record]})
    assert not _alias_edges(graph)
    assert "function_aliases" in graph.caps_hit
    assert graph.stats["function_aliases_dropped_cap"] == 129


def test_ambiguous_target_definitions_do_not_select_the_first():
    record = _record("def _leaf(): pass\ndef _leaf(): pass\ndef main(): ALIAS()\n")
    record["call_graph"]["function_aliases"] = {"ALIAS": "_leaf"}
    graph = build_package_callgraph({"files": [record]})
    assert not _alias_edges(graph)
    assert graph.stats["function_alias_candidates_refused"] == 1


def test_nested_target_cannot_be_promoted_to_a_module_alias():
    record = _record("def outer():\n    def _leaf(): pass\ndef main(): ALIAS()\n")
    record["call_graph"]["function_aliases"] = {"ALIAS": "_leaf"}
    assert not _alias_edges(build_package_callgraph({"files": [record]}))


def test_imported_alias_is_outside_the_same_file_resolution_scope():
    graph = build_package_callgraph({"files": [
        _record("def _leaf(): pass\nALIAS = _leaf\n", "defs.py"),
        _record("from defs import ALIAS\ndef main(): ALIAS()\n", "use.py"),
    ]})
    assert not _alias_edges(graph)
    assert any(site.chain == ("ALIAS",) for site in graph.unresolved_calls)


def test_alias_facts_cannot_override_a_genuine_import_or_definition():
    record = _record("def _leaf(): pass\ndef ALIAS(): pass\ndef main(): ALIAS()\n")
    record["call_graph"]["function_aliases"] = {"ALIAS": "_leaf"}
    before = deepcopy(record)
    graph = build_package_callgraph({"files": [record]})
    assert not _alias_edges(graph)
    assert any(edge.tier == TIER_RESOLVED_STATIC for edge in graph.edges)
    assert record == before
