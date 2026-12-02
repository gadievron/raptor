"""Direct stored Go function references retain loss without synthetic calls."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, declarations, body):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\nfunc leaf(){}\n" + declarations + "\nfunc Export(){" + body + "}\nfunc main(){}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


@pytest.mark.parametrize("declarations,body", [
    ("var dispatch = leaf", ""),
    ("", "var dispatch = leaf; _ = dispatch"),
    ("", "dispatch := leaf; _ = dispatch"),
    ("var dispatch func()", "dispatch = leaf"),
    ("var dispatch func()", "dispatch, _ = leaf, 1"),
], ids=["package", "local-var", "local-short", "assignment", "parallel"])
def test_stored_function_values_keep_callers_uncertain(tmp_path, declarations, body):
    inv = inventory(tmp_path, declarations, body)
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["stored_function_value"] == 1
    assert graph["calls"] == []
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers


@pytest.mark.parametrize("body", ["dispatch := 1; _ = dispatch", "leaf := 1; dispatch := leaf; _ = dispatch"])
def test_scalar_and_shadowed_storage_do_not_mint_function_loss(tmp_path, body):
    inv = inventory(tmp_path, "", body)
    assert "stored_function_value" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_direct_call_stays_positive_with_storage(tmp_path):
    inv = inventory(tmp_path, "var dispatch = leaf", "leaf()")
    assert [(c["chain"], c["caller"]) for c in inv["files"][0]["call_graph"]["calls"]] == [(["leaf"], "Export")]
    assert callers_of(inv, InternalFunction("main.go", "leaf", 2)).all_callers


def test_storage_loss_survives_stale_inventory_rebuild(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path, "var dispatch = leaf", "")
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|go-quality=5|", "|go-quality=3|")
    old["files"][0]["call_graph"]["quality_losses"].pop("stored_function_value")
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert second["files"][0]["call_graph"]["quality_losses"]["stored_function_value"] == 1
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
