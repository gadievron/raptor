"""Returned function values retain uncertainty without invented call edges."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, source):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text(source)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def test_returned_function_retains_actual_caller_uncertainty(tmp_path):
    inv = inventory(tmp_path, "package demo\nfunc leaf(){}\nfunc Export() func(){return leaf}\nfunc main(){}\n")
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["returned_function_value"] == 1
    assert graph["calls"] == []
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers


@pytest.mark.parametrize("body", ["return 1", "var leaf int; return leaf"])
def test_scalar_or_shadowed_returns_do_not_mint_function_escape(tmp_path, body):
    inv = inventory(tmp_path, "package demo\nfunc leaf(){}\nfunc Value() int{" + body + "}\nfunc main(){}\n")
    graph = inv["files"][0]["call_graph"]
    assert "returned_function_value" not in graph.get("quality_losses", {})


def test_direct_positive_edge_survives_escape_loss(tmp_path):
    inv = inventory(tmp_path, "package demo\nfunc leaf(){}\nfunc Export() func(){return leaf}\nfunc main(){leaf()}\n")
    assert entry_reachability(inv, InternalFunction("main.go", "leaf", 2)) == "reachable"


def test_old_inventory_rebuilds_return_escape_loss(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    source = "package demo\nfunc leaf(){}\nfunc Export() func(){return leaf}\nfunc main(){}\n"
    first = inventory(tmp_path, source)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|go-quality=8|", "|go-quality=2|")
    old["files"][0]["call_graph"]["quality_losses"].pop("returned_function_value")
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert second["files"][0]["call_graph"]["quality_losses"]["returned_function_value"] == 1
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
