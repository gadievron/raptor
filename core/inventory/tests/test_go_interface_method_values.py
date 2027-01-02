"""Known interface method values disclose loss without dispatch certainty."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def _inventory(tmp_path, parameter, body, result="", types="type Runner interface{Run()}"):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\n" + types + "\nfunc leaf(){}\nfunc Export(" + parameter + ") " + result + " {" + body + "}\nfunc main(){}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


@pytest.mark.parametrize("body,result", [
    ("return r.Run", "func()"),
    ("dispatch := r.Run; _ = dispatch", ""),
    ("var dispatch = r.Run; _ = dispatch", ""),
    ("var dispatch func(); dispatch = r.Run; _ = dispatch", ""),
    ("callbacks := []func(){r.Run}; _ = callbacks", ""),
], ids=["return", "short", "var", "assignment", "composite"])
def test_method_value_retains_uncertainty_without_call(tmp_path, body, result):
    inv = _inventory(tmp_path, "r Runner", body, result)
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["interface_method_value"] == 1
    assert graph["calls"] == []
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    target = InternalFunction("main.go", "leaf", 3)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers


@pytest.mark.parametrize("parameter,types", [
    ("r struct{Run int}", "type Runner interface{Run()}"),
    ("r Runner", "type Runner interface{Other()}"),
])
def test_unknown_selector_or_scalar_field_does_not_mint_method_loss(tmp_path, parameter, types):
    inv = _inventory(tmp_path, parameter, "value := r.Run; _ = value", types=types)
    assert "interface_method_value" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_actual_method_call_is_not_a_method_value(tmp_path):
    inv = _inventory(tmp_path, "r Runner", "r.Run(); leaf()")
    graph = inv["files"][0]["call_graph"]
    assert "interface_method_value" not in graph.get("quality_losses", {})
    assert len(graph["calls"]) == 2
    assert callers_of(inv, InternalFunction("main.go", "leaf", 3)).all_callers


@pytest.mark.parametrize("body", [
    "r=nil; value := r.Run; _ = value",
    "type Runner interface{Other()}; value := r.Run; _ = value",
    "value := Runner.Run; _ = value",
])
def test_rebinding_local_types_and_method_expressions_refuse_refinement(tmp_path, body):
    inv = _inventory(tmp_path, "r Runner", body)
    assert "interface_method_value" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_method_value_loss_rebuilds_stale_cache(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = _inventory(tmp_path, "r Runner", "return r.Run", "func()")
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|go-quality=9|", "|go-quality=5|")
    old["files"][0]["call_graph"]["quality_losses"].pop("interface_method_value")
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert second["files"][0]["call_graph"]["quality_losses"]["interface_method_value"] == 1
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
