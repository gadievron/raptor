"""Typed tables feed the existing heuristic-only package graph consumer."""
import pytest

from core.analysis.package_callgraph import build_package_callgraph, KIND_DICT_DISPATCH, TIER_HEURISTIC_DYNAMIC
from core.inventory.call_graph import extract_call_graph_python, INDIRECTION_BRACKET_DISPATCH, _DISPATCH_TABLE_VALUE_CAP
from core.inventory.extractors import PythonExtractor


def record(path, source):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def test_annotated_table_reaches_actual_package_graph_consumer():
    source = "def leaf(): pass\nTABLE: dict[str, object] = {'x': leaf}\ndef invoke(key): TABLE[key]()\n"
    fact = record("table.py", source)
    assert fact["call_graph"]["dispatch_tables"] == {"TABLE": [["leaf"]]}
    assert INDIRECTION_BRACKET_DISPATCH in fact["call_graph"]["indirection"]
    graph = build_package_callgraph({"files": [fact]})
    leaf, = [n for n in graph.nodes if n.name == "leaf"]
    invoke, = [n for n in graph.nodes if n.name == "invoke"]
    edges = [e for e in graph.callees_of(invoke.node_id) if e.dst == leaf.node_id]
    assert edges and all(e.kind == KIND_DICT_DISPATCH and e.tier == TIER_HEURISTIC_DYNAMIC for e in edges)


def test_imported_typed_table_keeps_definition_namespace():
    graph = build_package_callgraph({"files": [
        record("pkg/defs.py", "def leaf(): pass\nTABLE: dict = {'x': leaf}\n"),
        record("pkg/use.py", "from pkg.defs import TABLE\ndef invoke(key): TABLE[key]()\n"),
    ]})
    invoke, = [n for n in graph.nodes if n.name == "invoke"]
    leaf, = [n for n in graph.nodes if n.file_path == "pkg/defs.py" and n.name == "leaf"]
    edges = [e for e in graph.callees_of(invoke.node_id) if e.dst == leaf.node_id]
    assert edges and all(e.tier == TIER_HEURISTIC_DYNAMIC for e in edges)


@pytest.mark.parametrize("change", [
    "TABLE = opaque\n",
    "del TABLE\n",
    "TABLE['x'] = other\n",
    "TABLE.update(other)\n",
    "escape(TABLE)\n",
    "def shadow(TABLE): TABLE['x']()\n",
    "def shadow():\n    TABLE = {}\n    TABLE['x']()\n",
    "import other as TABLE\n",
    "exec('opaque')\n",
    "globals()['TABLE'].clear()\n",
    "setattr(module, 'TABLE', other)\n",
])
def test_rebound_shadowed_mutated_or_escaped_table_stays_opaque(change):
    source = "def leaf(): pass\nTABLE: dict = {'x': leaf}\n" + change + "def invoke(key): TABLE[key]()\n"
    graph = extract_call_graph_python(source)
    assert "TABLE" not in graph.dispatch_tables
    assert graph.subscript_calls and INDIRECTION_BRACKET_DISPATCH in graph.indirection


def test_annotated_table_value_cap_and_nonchain_values():
    values = ",".join(f"{i}: handler{i}" for i in range(_DISPATCH_TABLE_VALUE_CAP + 3))
    source = "TABLE: dict = {" + values + "}\nTABLE[key]()\n"
    graph = extract_call_graph_python(source)
    assert len(graph.dispatch_tables["TABLE"]) == _DISPATCH_TABLE_VALUE_CAP
    assert INDIRECTION_BRACKET_DISPATCH in graph.indirection
    graph = extract_call_graph_python("TABLE: dict = {'x': lambda: None}\nTABLE[key]()\n")
    assert not graph.dispatch_tables and graph.subscript_calls
