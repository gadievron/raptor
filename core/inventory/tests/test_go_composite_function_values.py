"""Composite value references retain uncertainty without invented calls."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, declaration, leaf="func leaf(){}"):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\n" + leaf + "\n" + declaration + "\nfunc main(){}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


@pytest.mark.parametrize("value", [
    "[]func(){leaf}",
    'map[string]func(){"run":leaf}',
    "struct{run func()}{run:leaf}",
    "[][]func(){{leaf}}",
], ids=["slice", "map", "struct", "nested"])
def test_composite_reference_keeps_absence_uncertain(tmp_path, value):
    inv = inventory(tmp_path, "var callbacks=" + value)
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["composite_function_value"] == 1
    assert graph["calls"] == []
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers


@pytest.mark.parametrize("value", ["[]int{1}", "struct{leaf int}{leaf:1}", 'map[string]int{"leaf":1}'])
def test_scalar_or_field_key_is_not_a_function_reference(tmp_path, value):
    inv = inventory(tmp_path, "var data=" + value)
    assert "composite_function_value" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_call_expression_element_stays_actual_call(tmp_path):
    inv = inventory(tmp_path, "var data=[]interface{}{leaf()}", "func leaf() int{return 1}")
    graph = inv["files"][0]["call_graph"]
    assert "composite_function_value" not in graph.get("quality_losses", {})
    assert len(graph["calls"]) == 1
    assert graph["calls"][0]["chain"] == ["leaf"]
