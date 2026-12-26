"""Explicit imported module members can supply uncertain callable candidates."""
from copy import deepcopy

import pytest
from core.analysis.package_callgraph import KIND_FUNCTION_ALIAS, TIER_HEURISTIC_DYNAMIC, build_package_callgraph
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph, extract_call_graph_python, _estimate_call_graph_bytes
from core.inventory.extractors import PythonExtractor


def record(source, path):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def candidates(graph):
    return [edge for edge in graph.edges if edge.kind == KIND_FUNCTION_ALIAS]


def test_module_alias_reaches_actual_cross_file_package_candidate(tmp_path):
    source = "import pkg.helpers as helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n"
    root = tmp_path / "source"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg/__init__.py").write_text("")
    (root / "pkg/helpers.py").write_text("def leaf(): pass\n")
    (root / "pkg/consumer.py").write_text(source)
    inventory = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    consumer, = [file for file in inventory["files"] if file["path"] == "pkg/consumer.py"]
    assert consumer["call_graph"]["function_aliases"] == {"CALLBACK": "helpers.leaf"}
    restored = FileCallGraph.from_dict(consumer["call_graph"])
    assert restored.function_aliases == {"CALLBACK": "helpers.leaf"}
    assert restored.unresolved_call_observations
    assert _estimate_call_graph_bytes(restored) > 0
    graph = build_package_callgraph(inventory)
    edge, = candidates(graph)
    assert edge.tier == TIER_HEURISTIC_DYNAMIC
    caller, = [node for node in graph.nodes if node.name == "caller"]
    leaf, = [node for node in graph.nodes if node.name == "leaf"]
    assert edge.src == caller.node_id and edge.dst == leaf.node_id
    assert any(site.chain == ("CALLBACK",) and site.line == 3 for site in graph.unresolved_calls)
    assert not any(edge.dst == leaf.node_id and edge.tier != TIER_HEURISTIC_DYNAMIC for edge in graph.edges)


@pytest.mark.parametrize("change", [
    "helpers = replacement\n", "def replacement(): pass\nhelpers = replacement\n", "del helpers\n", "import other as helpers\n",
    "from .other import helpers\n", "from .other import *\n", "def shadow(helpers): pass\n",
    "helpers.leaf = replacement\n", "del helpers.leaf\n", "helpers.__dict__['leaf'] = replacement\n",
    "helpers.__dict__.update({'leaf': replacement})\n", "setattr(helpers, 'leaf', replacement)\n",
    "escape(helpers)\n", "OTHER = helpers\n", "def escape_module(): return helpers\n",
    "CALLBACK = replacement\n", "escape(CALLBACK)\n", "exec('opaque')\n",
    "def shadow(CALLBACK): pass\n", "def shadow():\n    helpers = replacement\n",
])
def test_module_rebind_shadow_mutation_escape_or_reflection_refuses(change):
    source = "import pkg.helpers as helpers\nCALLBACK = helpers.leaf\n" + change + "def caller(): CALLBACK()\n"
    graph = extract_call_graph_python(source)
    assert not graph.function_aliases
    assert any(item["reason"] == "function_value_alias" for item in graph.unresolved_call_observations)
    package = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record("def leaf(): pass\n", "pkg/helpers.py")]})
    assert not candidates(package)


@pytest.mark.parametrize("source", [
    "CALLBACK = helpers.leaf\nimport pkg.helpers as helpers\ndef caller(): CALLBACK()\n",
    "import pkg.helpers\nCALLBACK = pkg.helpers.leaf\ndef caller(): CALLBACK()\n",
    "from pkg import helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n",
    "helpers = factory()\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n",
    "if enabled:\n import pkg.helpers as helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n",
    "import pkg.helpers as helpers\ndef caller():\n CALLBACK = helpers.leaf\n CALLBACK()\n",
])
def test_forward_unbound_nested_or_dynamic_receiver_remains_opaque(source):
    graph = extract_call_graph_python(source)
    assert not graph.function_aliases
    assert any(item["reason"] == "function_value_alias" for item in graph.unresolved_call_observations)


@pytest.mark.parametrize("helper", ["def leaf(): pass\ndef leaf(): pass\n", "class leaf: pass\n", "value = 1\n"])
def test_ambiguous_or_nonfunction_module_member_has_no_candidate(helper):
    source = "import pkg.helpers as helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n"
    graph = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record(helper, "pkg/helpers.py")]})
    assert not candidates(graph)


def test_reexport_and_module_layout_collisions_have_no_candidate():
    source = "import pkg as helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n"
    records = [record(source, "pkg/consumer.py"), record("from .helpers import leaf\n", "pkg/__init__.py"), record("def leaf(): pass\n", "pkg/helpers.py")]
    assert not candidates(build_package_callgraph({"files": records}))
    source = "import pkg.helpers as helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n"
    records[0] = record(source, "pkg/consumer.py")
    duplicate = deepcopy(records[-1])
    duplicate["path"] = "src/pkg/helpers.py"
    assert not candidates(build_package_callgraph({"files": [*records, duplicate]}))


def test_qualified_alias_serialisation_is_bounded_and_atomic():
    graph = FileCallGraph(function_aliases={"CALLBACK": "helpers.leaf"})
    assert FileCallGraph.from_dict(graph.to_dict()).function_aliases == {"CALLBACK": "helpers.leaf"}
    for invalid in ({"CALLBACK": "helpers.leaf.deeper"}, {"CALLBACK": "helpers..leaf"},
                    {"CALLBACK": "helpers." + "x" * 257}, {"CALLBACK": ["helpers", "leaf"]}):
        payload = graph.to_dict()
        payload["function_aliases"] = invalid
        restored = FileCallGraph.from_dict(payload)
        assert restored.function_aliases == {} and restored.unresolved_parse_incomplete


def test_old_inventory_rebuilds_module_alias_facts_and_warm_cache(tmp_path):
    from core.inventory import save_checklist
    source = "import helpers\nCALLBACK = helpers.leaf\ndef caller(): CALLBACK()\n"
    root = tmp_path / "source"
    root.mkdir()
    (root / "helpers.py").write_text("def leaf(): pass\n")
    (root / "consumer.py").write_text(source)
    output = tmp_path / "inventory"
    first = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("python-function-alias=3|", "python-function-alias=2|")
    for file in old["files"]:
        file["call_graph"].pop("function_aliases", None)
    save_checklist(str(output), old)
    rebuilt = build_inventory(str(root), str(output), parallel=False)
    edge, = candidates(build_package_callgraph(rebuilt))
    assert edge.tier == TIER_HEURISTIC_DYNAMIC
    assert {f["path"]: f["sha256"] for f in first["files"]} == {f["path"]: f["sha256"] for f in rebuilt["files"]}
    warm = build_inventory(str(root), str(output), parallel=False)
    assert warm["files"] == rebuilt["files"]


@pytest.mark.parametrize("name", ["helpers", "CALLBACK"])
@pytest.mark.parametrize("binding", [
    "try:\n work()\nexcept Exception as {name}:\n pass\n",
    "match value:\n case {name}: pass\n",
    "match value:\n case [*{name}]: pass\n",
    "match value:\n case {{**{name}}}: pass\n",
    "def generic[{name}](): pass\n",
    "def generic[**{name}](): pass\n",
    "def generic[*{name}](): pass\n",
])
def test_string_field_binding_cannot_preserve_module_or_alias_candidate(name, binding):
    source = "import pkg.helpers as helpers\nCALLBACK = helpers.leaf\n" + binding.format(name=name) + "def caller(): CALLBACK()\n"
    graph = extract_call_graph_python(source)
    assert graph.function_aliases == {}
    assert graph.unresolved_call_observations
    package = build_package_callgraph({"files": [record(source, "pkg/consumer.py"), record("def leaf(): pass\n", "pkg/helpers.py")]})
    assert not candidates(package)


@pytest.mark.parametrize("name", ["leaf", "ALIAS"])
def test_pattern_binding_also_refuses_earlier_bare_callable_aliases(name):
    source = "def leaf(): pass\nALIAS = leaf\nmatch value:\n case " + name + ": pass\ndef caller(): ALIAS()\n"
    graph = extract_call_graph_python(source)
    assert graph.function_aliases == {} and graph.unresolved_call_observations
