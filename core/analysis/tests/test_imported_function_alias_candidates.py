"""Captured imported callable aliases remain cross-file candidates only."""
from copy import deepcopy

import pytest
from core.analysis.package_callgraph import KIND_FUNCTION_ALIAS, TIER_HEURISTIC_DYNAMIC, build_package_callgraph
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph, extract_call_graph_python
from core.inventory.extractors import PythonExtractor


def record(source, path):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def alias_edges(graph):
    return [edge for edge in graph.edges if edge.kind == KIND_FUNCTION_ALIAS]


@pytest.mark.parametrize("imported", ["from .helpers import leaf", "from pkg.helpers import leaf", "from .helpers import leaf as bound"])
def test_imported_alias_reaches_actual_cross_file_package_candidate(tmp_path, imported):
    target = "bound" if " as bound" in imported else "leaf"
    source = f"{imported}\nALIAS = {target}\ndef caller(): ALIAS()\n"
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg/__init__.py").write_text("")
    (root / "pkg/helpers.py").write_text("def leaf(): pass\n")
    (root / "pkg/consumer.py").write_text(source)
    inventory = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    consumer, = [file for file in inventory["files"] if file["path"] == "pkg/consumer.py"]
    assert consumer["call_graph"]["function_aliases"] == {"ALIAS": target}
    restored = FileCallGraph.from_dict(consumer["call_graph"])
    assert restored.function_aliases == {"ALIAS": target}
    assert restored.unresolved_call_observations
    graph = build_package_callgraph(inventory)
    edge, = alias_edges(graph)
    assert edge.tier == TIER_HEURISTIC_DYNAMIC
    caller, = [node for node in graph.nodes if node.name == "caller"]
    leaf, = [node for node in graph.nodes if node.name == "leaf"]
    assert edge.src == caller.node_id and edge.dst == leaf.node_id
    assert any(site.chain == ("ALIAS",) and site.line == 3 for site in graph.unresolved_calls)
    assert not any(edge.dst == leaf.node_id and edge.tier != TIER_HEURISTIC_DYNAMIC for edge in graph.edges)


@pytest.mark.parametrize("change", [
    "leaf = replacement\n", "del leaf\n", "import other as leaf\n",
    "from .other import leaf\n", "from .other import *\n", "def shadow(leaf): pass\n",
    "ALIAS = replacement\n", "escape(ALIAS)\n", "exec('opaque')\n",
    "def shadow():\n    ALIAS = replacement\n", "module.leaf = replacement\n",
])
def test_import_rebind_shadow_wildcard_escape_or_reflection_refuses(change):
    source = "from .helpers import leaf\nALIAS = leaf\n" + change + "def caller(): ALIAS()\n"
    graph = extract_call_graph_python(source)
    assert graph.function_aliases == {}
    assert any(item["reason"] == "function_value_alias" for item in graph.unresolved_call_observations)
    package = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record("def leaf(): pass\n", "pkg/helpers.py")]})
    assert not alias_edges(package)


@pytest.mark.parametrize("source", [
    "ALIAS = leaf\nfrom .helpers import leaf\ndef caller(): ALIAS()\n",
    "import pkg.helpers as helpers\nALIAS = helpers.leaf\ndef caller(): ALIAS()\n",
    "def caller():\n    from .helpers import leaf\n    ALIAS = leaf\n    ALIAS()\n",
])
def test_forward_module_receiver_and_local_aliases_stay_opaque(source):
    assert not extract_call_graph_python(source).function_aliases


@pytest.mark.parametrize("helper", ["def leaf(): pass\ndef leaf(): pass\n", "class leaf: pass\n", "value = 1\n"])
def test_duplicate_or_nonfunction_exports_cannot_make_callable_candidate(helper):
    source = "from .helpers import leaf\nALIAS = leaf\ndef caller(): ALIAS()\n"
    graph = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record(helper, "pkg/helpers.py")]})
    assert not alias_edges(graph)


def test_reexport_candidate_is_not_inferred_from_first_winning_export():
    source = "from pkg import leaf\nALIAS = leaf\ndef caller(): ALIAS()\n"
    graph = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record("from .helpers import leaf\n", "pkg/__init__.py"), record("def leaf(): pass\n", "pkg/helpers.py")]})
    assert not alias_edges(graph)


def test_module_layout_collisions_refuse_candidate_without_dropping_actual_call():
    source = "from pkg.helpers import leaf\nALIAS = leaf\ndef caller(): ALIAS()\n"
    files = [record(source, "pkg/consumer.py"), record("def leaf(): pass\n", "pkg/helpers.py")]
    duplicate = deepcopy(files[1])
    duplicate["path"] = "src/pkg/helpers.py"
    graph = build_package_callgraph({"files": [*files, duplicate]})
    assert not alias_edges(graph)
    assert any(site.chain == ("ALIAS",) for site in graph.unresolved_calls)
