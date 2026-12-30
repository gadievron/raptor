"""Known interface callback arguments retain value-use loss, not calls."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, entry_reachability
from core.testing.reachability_state import isolated_reachability_caches

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, body, parameter="r Runner", types="type Runner interface{Run()}"):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    (root / "main.go").write_text("package demo\n" + types + "\nfunc leaf(){}\nfunc register(cb func()){}\nfunc Export(" + parameter + "){" + body + "}\nfunc main(){}\n")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def test_known_method_callback_argument_keeps_uncertainty(tmp_path):
    inv = inventory(tmp_path, "register(r.Run)")
    graph = inv["files"][0]["call_graph"]
    assert graph["quality_losses"]["interface_method_argument"] == 1
    assert [(c["chain"], c["caller"]) for c in graph["calls"]] == [(["register"], "Export")]
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    target = InternalFunction("main.go", "leaf", 3)
    assert entry_reachability(inv, target) == "uncertain"
    assert callers_of(inv, target).unresolved_files == ("main.go",)
    assert not callers_of(inv, target).all_callers


@pytest.mark.parametrize("body", ["r.Run()", "register(nil)", "r=nil; register(r.Run)"])
def test_call_scalar_and_rebound_controls_do_not_mint_callback_loss(tmp_path, body):
    inv = inventory(tmp_path, body)
    assert "interface_method_argument" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_function_valued_struct_field_is_not_attributed_to_interface(tmp_path):
    inv = inventory(tmp_path, "register(r.Run)", parameter="r struct{Run func()}")
    assert "interface_method_argument" not in inv["files"][0]["call_graph"].get("quality_losses", {})


def test_direct_call_positive_survives_callback_loss(tmp_path):
    inv = inventory(tmp_path, "register(r.Run); leaf()")
    assert callers_of(inv, InternalFunction("main.go", "leaf", 3)).all_callers


def test_callback_loss_rebuilds_stale_cache(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path, "register(r.Run)")
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|go-quality=9|", "|go-quality=6|")
    old["files"][0]["call_graph"]["quality_losses"].pop("interface_method_argument")
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert second["files"][0]["call_graph"]["quality_losses"]["interface_method_argument"] == 1
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
