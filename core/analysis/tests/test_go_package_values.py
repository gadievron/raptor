"""Package-level Go values are opaque calls, not missing entry edges."""
import pytest

from core.analysis import _reach_cache
from core.analysis.reachability import (
    InternalFunction, Verdict, callers_of, entry_reachability, function_called, _get_or_build_index,
)
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.testing.reachability_state import isolated_reachability_caches

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, sources):
    pytest.importorskip("tree_sitter_go")
    root = tmp_path / "source"
    root.mkdir()
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


@pytest.mark.parametrize("split", [False, True])
def test_package_value_call_cannot_prove_leaf_dead(tmp_path, split):
    sources = {"main.go": "package demo\nfunc leaf(){}\nfunc main(){dispatch()}\n"}
    if split:
        sources["values.go"] = "package demo\nvar dispatch = leaf\n"
    else:
        sources["main.go"] += "var dispatch = leaf\n"
    inv = inventory(tmp_path, sources)
    target = InternalFunction("main.go", "leaf", 2)
    assert entry_reachability(inv, target) == "uncertain"
    callers = callers_of(inv, target)
    assert callers.unresolved_files == ("main.go",)
    assert not callers.all_callers  # do not fabricate main -> leaf
    graph = next(f["call_graph"] for f in inv["files"] if f["path"] == "main.go")
    call, = graph["calls"]
    assert call["callee_status"] == ("known" if split else "unknown")
    assert FileCallGraph.from_dict(graph).to_dict() == graph
    assert function_called(inv, "external.unmentioned").verdict == Verdict.UNCERTAIN


@pytest.mark.parametrize("split", [False, True])
def test_package_callback_argument_retains_loss(tmp_path, split):
    sources = {"main.go": "package demo\nfunc leaf(){}\nfunc register(f func()){}\nfunc main(){register(dispatch)}\n"}
    if split:
        sources["values.go"] = "package demo\nvar dispatch = leaf\n"
    else:
        sources["main.go"] += "var dispatch = leaf\n"
    inv = inventory(tmp_path, sources)
    assert entry_reachability(inv, InternalFunction("main.go", "leaf", 2)) == "uncertain"
    assert not callers_of(inv, InternalFunction("main.go", "leaf", 2)).all_callers


def test_direct_edge_and_unused_scalar_values_keep_precision(tmp_path):
    inv = inventory(tmp_path, {"main.go": "package demo\nvar counter int\nconst version = 1\nfunc leaf(){}\nfunc main(){leaf()}\nfunc orphan(){}\n"})
    assert entry_reachability(inv, InternalFunction("main.go", "leaf", 4)) == "reachable"
    assert entry_reachability(inv, InternalFunction("main.go", "orphan", 6)) == "no_path_from_entry"
    definitions = inv["files"][0]["call_graph"]["definitions"]
    values = [d for d in definitions if d["kind"] == "package_value"]
    assert [d["name"] for d in values] == ["counter"]
    assert values[0]["id"] and values[0]["end_byte"] > values[0]["start_byte"]


def test_package_names_do_not_cross_directories(tmp_path):
    inv = inventory(tmp_path, {
        "a/values.go": "package demo\nvar dispatch func()\n",
        "b/main.go": "package demo\nfunc dispatch(){}\nfunc main(){dispatch()}\nfunc orphan(){}\n",
    })
    assert entry_reachability(inv, InternalFunction("b/main.go", "dispatch", 2)) == "reachable"
    assert entry_reachability(inv, InternalFunction("b/main.go", "orphan", 4)) == "no_path_from_entry"


def test_file_import_shadows_sibling_package_value(tmp_path):
    inv = inventory(tmp_path, {
        "values.go": "package demo\nvar http int\n",
        "main.go": 'package demo\nimport "net/http"\nfunc main(){http.Get("/")}\n',
    })
    assert function_called(inv, "net/http.Get").verdict == Verdict.CALLED


def test_test_only_value_does_not_mask_production_edge(tmp_path):
    inv = inventory(tmp_path, {
        "main.go": "package demo\nfunc dispatch(){}\nfunc main(){dispatch()}\n",
        "values_test.go": "package demo\nvar dispatch func()\n",
    })
    assert entry_reachability(inv, InternalFunction("main.go", "dispatch", 2)) == "reachable"


def test_local_interface_candidate_shadows_package_value(tmp_path):
    inv = inventory(tmp_path, {"main.go": "package demo\nvar h func()\ntype handler interface{ Serve() }\nfunc Run(h handler){h.Serve()}\nfunc orphan(){}\n"})
    graph = inv["files"][0]["call_graph"]
    assert graph["calls"][0]["callee_status"] == "candidate"
    assert not graph["quality_losses"]
    assert entry_reachability(inv, InternalFunction("main.go", "orphan", 5)) == "no_path_from_entry"


def test_package_value_loss_survives_cache_roundtrip(tmp_path):
    inv = inventory(tmp_path, {
        "main.go": "package demo\nfunc leaf(){}\nfunc main(){dispatch()}\n",
        "values.go": "package demo\nvar dispatch = leaf\n",
    })
    index = _get_or_build_index(inv, exclude_test_files=True)
    restored = _reach_cache._index_from_jsonable(_reach_cache._index_to_jsonable(index))
    assert restored.unresolved_files == {"main.go"}
    assert not restored.reverse.get(InternalFunction("main.go", "leaf", 2))
