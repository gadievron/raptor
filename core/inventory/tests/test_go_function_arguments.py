"""Ordinary function callback arguments do not prove execution absence."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, body):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\nfunc leaf(){}\nfunc register(cb func()){}\nfunc main(){" + body + "}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def test_ordinary_callback_retains_actual_absence_uncertainty(tmp_path):
    inv = inventory(tmp_path, "register(leaf)")
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["function_value_argument"] == 1
    assert [c["chain"] for c in graph["calls"]] == [["register"]]
    assert graph["calls"][0]["argument_identifiers"] == ["leaf"]
    assert FileCallGraph.from_dict(graph).to_dict() == graph


@pytest.mark.parametrize("body", ["register(nil)", "var leaf func(); register(leaf)"])
def test_scalar_and_shadowed_arguments_do_not_mint_function_loss(tmp_path, body):
    inv = inventory(tmp_path, body)
    assert "function_value_argument" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_direct_positive_call_survives_callback_loss(tmp_path):
    inv = inventory(tmp_path, "register(leaf); leaf()")
    assert entry_reachability(inv, InternalFunction("main.go", "leaf", 2)) == "reachable"
    assert callers_of(inv, InternalFunction("main.go", "leaf", 2)).all_callers


def test_callback_loss_rebuilds_stale_cache(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path, "register(leaf)")
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|go-quality=8|", "|go-quality=7|")
    old["files"][0]["call_graph"]["quality_losses"].pop("function_value_argument")
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert second["files"][0]["call_graph"]["quality_losses"]["function_value_argument"] == 1
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
