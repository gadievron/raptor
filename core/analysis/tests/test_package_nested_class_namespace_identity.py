"""Module namespace ownership uses original Python inventory observations."""
from copy import deepcopy

import pytest

from core.analysis.package_callgraph import build_package_callgraph, TIER_RESOLVED_STATIC
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor


def _record(path, source):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def _graph(definitions, caller, damage=None):
    record = _record("pkg/mod.py", definitions)
    if damage:
        record = deepcopy(record)
        for row in record["call_graph"]["classes"]:
            if damage == "missing":
                row.pop("nested", None)
            elif damage == "malformed":
                row["nested"] = 0
    return build_package_callgraph({"files": [record, _record("pkg/client.py", caller)]})


def _targets(graph):
    nodes = {node.node_id: node for node in graph.nodes}
    return [(nodes[edge.dst].name, nodes[edge.dst].line, edge.tier)
            for edge in graph.edges
            if nodes[edge.src].file_path == "pkg/client.py"
            and nodes[edge.src].name == "caller"]


NESTED = "class Outer:\n    class Inner:\n        @staticmethod\n        def hidden(): pass\n"
TOP = "class Inner:\n    @staticmethod\n    def run(): pass\n"


@pytest.mark.parametrize("import_line,call", [
    ("from pkg.mod import Inner", "Inner.hidden()"),
    ("import pkg.mod as m", "m.Inner.hidden()"),
    ("from .mod import Inner", "Inner.hidden()"),
])
def test_nested_class_is_not_a_module_export(import_line, call):
    graph = _graph(NESTED, f"{import_line}\ndef caller():\n    {call}\n")
    assert _targets(graph) == []
    assert any(node.name == "Inner.hidden" for node in graph.nodes)
    assert graph.unresolved_calls


@pytest.mark.parametrize("definitions,line", [(TOP + NESTED, 3), (NESTED + TOP, 7)])
def test_top_level_same_bare_name_survives_without_nested_method_borrowing(definitions, line):
    graph = _graph(definitions, "from pkg.mod import Inner\ndef caller():\n    Inner.run()\n    Inner.hidden()\n")
    assert _targets(graph) == [("Inner.run", line, TIER_RESOLVED_STATIC)]
    assert graph.unresolved_calls


@pytest.mark.parametrize("damage", ["missing", "malformed"])
def test_legacy_or_malformed_scope_is_not_module_visibility_proof(damage):
    graph = _graph(TOP, "from pkg.mod import Inner\ndef caller():\n    Inner.run()\n", damage)
    assert _targets(graph) == []
    assert graph.unresolved_calls


def test_top_level_relative_import_positive():
    graph = _graph(TOP, "from .mod import Inner\ndef caller():\n    Inner.run()\n")
    assert _targets(graph) == [("Inner.run", 3, TIER_RESOLVED_STATIC)]


def test_real_outer_nested_access_remains_unqualified():
    graph = _graph(NESTED, "from pkg.mod import Outer\ndef caller():\n    Outer.Inner.hidden()\n")
    assert _targets(graph) == []
    assert graph.unresolved_calls


def test_function_local_class_retains_raw_body_without_module_export():
    definitions = "def outer():\n    class Inner:\n        @staticmethod\n        def hidden(): pass\n    Inner.hidden()\n"
    graph = _graph(definitions, "from pkg.mod import Inner\ndef caller():\n    Inner.hidden()\n")
    assert _targets(graph) == []
    assert any(node.name == "Inner.hidden" for node in graph.nodes)
    assert graph.unresolved_calls


@pytest.mark.parametrize("definitions", [
    "class Base:\n    @staticmethod\n    def run(): pass\nclass Target:\n    @staticmethod\n    def run(): pass\nclass Target(Base): pass\n",
    "class Base:\n    @staticmethod\n    def run(): pass\nclass Target(Base): pass\nclass Target:\n    @staticmethod\n    def run(): pass\n",
    "class Target:\n    @staticmethod\n    def run(): pass\nclass Target: pass\nclass Target: pass\n",
])
def test_repeated_module_class_name_cannot_combine_old_methods_and_new_bases(definitions):
    graph = _graph(definitions, "from pkg.mod import Target\ndef caller():\n    Target.run()\n")
    assert _targets(graph) == []
    assert any(node.name == "Target.run" for node in graph.nodes)
    assert graph.unresolved_calls
