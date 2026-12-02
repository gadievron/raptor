"""Grouping cannot erase a Go function value or imply an invocation."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, body, result="", leaf="func leaf(){}"):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\n" + leaf + "\nfunc register(cb func()){}\nfunc Export() " + result + "{" + body + "}\nfunc main(){}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


@pytest.mark.parametrize("body,result,loss", [
    ("return ((leaf))", "func()", "returned_function_value"),
    ("value := ((leaf)); _ = value", "", "stored_function_value"),
    ("value := []func(){((leaf))}; _ = value", "", "composite_function_value"),
    ("register(((leaf)))", "", "function_value_argument"),
], ids=["return", "storage", "composite", "argument"])
def test_grouped_function_values_preserve_uncertainty(tmp_path, body, result, loss):
    inv = inventory(tmp_path, body, result)
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"][loss] == 1
    assert all(c["chain"] != ["leaf"] for c in graph["calls"])
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    assert callers_of(inv, target).unresolved_files == ("main.go",)
    assert not callers_of(inv, target).all_callers


def test_grouping_budget_discloses_loss(tmp_path):
    inv = inventory(tmp_path, "return " + "(" * 40 + "leaf" + ")" * 40, "func()")
    assert inv["files"][0]["call_graph"]["quality_losses"]["value_reference_grouping"] == 1
    assert entry_reachability(inv, InternalFunction("main.go", "leaf", 2)) == "uncertain"


def test_grouped_scalar_is_not_function_value(tmp_path):
    inv = inventory(tmp_path, "return ((1))", "int")
    losses = inv["files"][0]["call_graph"].get("quality_losses", {})
    assert not any(name in losses for name in ("returned_function_value", "value_reference_grouping"))


def test_actual_call_beneath_grouping_budget_is_retained(tmp_path):
    body = "value := []int{" + "(" * 40 + "leaf()" + ")" * 40 + "}; _ = value"
    inv = inventory(tmp_path, body, leaf="func leaf() int{return 1}")
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["value_reference_grouping"] == 1
    assert [call["chain"] for call in graph["calls"]] == [["leaf"]]
    assert callers_of(inv, InternalFunction("main.go", "leaf", 2)).all_callers
