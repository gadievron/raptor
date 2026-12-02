"""Pure namespace-prefix import lists remain atomic physical candidates."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, callees_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, imported, body="X\\F(); y\\h();"):
    pytest.importorskip("tree_sitter_php")
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.php").write_text("<?php namespace A\\One {function f(){}} namespace A\\Two {function h(){}} namespace B {" + imported + " function caller(){" + body + "}}")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def function(inv, qualified):
    record, = inv["files"]
    item, = [i for i in record["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])


@pytest.mark.parametrize("imported", ["use A\\{One as X,Two as Y};", "use A\\One as X,A\\Two as Y;"])
def test_namespace_list_reaches_actual_candidate_context(tmp_path, imported):
    inv = inventory(tmp_path, imported)
    record, = inv["files"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    assert [_namespace_call_targets(record, call, env) for call in record["call_graph"]["calls"]] == [([function(inv, "A.One.f")], False), ([function(inv, "A.Two.h")], False)]
    caller = function(inv, "B.caller")
    for name in ("A.One.f", "A.Two.h"):
        result = callers_of(inv, function(inv, name))
        assert caller in result.all_callers and result.definitive == ()
    assert callees_of(inv, caller).definitive == ()


@pytest.mark.parametrize("imported", [
    "use A\\{One as X,Two as x};",
    "use A\\One as X,A\\Two as x;",
    "use A\\{One as X,function f};",
    "use A\\One as X; use A\\{Two as x};",
])
def test_duplicate_or_mixed_namespace_lists_refuse_whole_map(tmp_path, imported):
    inv = inventory(tmp_path, imported)
    record, = inv["files"]
    assert not any(scope["imports"].get("php_namespace_aliases") for scope in record["call_graph"]["scopes"])


@pytest.mark.parametrize("count", [128, 129])
def test_namespace_group_budget_is_atomic(tmp_path, count):
    members = ",".join("One as n" + str(i) for i in range(count))
    inv = inventory(tmp_path, "use A\\{" + members + "};", "n127\\f();")
    record, = inv["files"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    call, = record["call_graph"]["calls"]
    expected = [function(inv, "A.One.f")] if count == 128 else []
    assert _namespace_call_targets(record, call, env) == (expected, False)


def test_namespace_lists_rebuild_stale_inventory(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path, "use A\\{One as X,Two as Y};")
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("symbols=7|", "symbols=6|")
    for scope in old["files"][0]["call_graph"]["scopes"]:
        scope["imports"].pop("php_namespace_aliases", None)
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert function(second, "B.caller") in callers_of(second, function(second, "A.Two.h")).all_callers
