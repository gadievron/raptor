"""PHP namespace-prefix imports apply only to qualified function syntax."""
import pytest
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.analysis.reachability import InternalFunction, callers_of, callees_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, imported="use A as X;", call="x\\F()", extra=""):
    pytest.importorskip("tree_sitter_php")
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.php").write_text("<?php namespace A {function f(){}} namespace B {" + imported + " function caller(){" + call + ";}}" + extra)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def function(inv, qualified):
    record, = inv["files"]
    item, = [i for i in record["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])


def targets(inv, qualified="B.caller"):
    record, = inv["files"]
    caller = function(inv, qualified)
    call, = [c for c in record["call_graph"]["calls"] if c["caller_definition_id"] == caller.definition_id]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    return _namespace_call_targets(record, call, env)


def test_qualified_function_prefix_reaches_actual_candidate_context(tmp_path):
    inv = inventory(tmp_path)
    target, caller = function(inv, "A.f"), function(inv, "B.caller")
    assert targets(inv) == ([target], False)
    assert caller in callers_of(inv, target).all_callers
    assert callers_of(inv, target).definitive == ()
    assert callees_of(inv, caller).definitive == ()
    graph = inv["files"][0]["call_graph"]
    assert graph["calls"][0]["lookup_mode"] == "php-qualified-function"
    assert FileCallGraph.from_dict(graph).to_dict() == graph


@pytest.mark.parametrize("call", ["X()", "X::f()", "\\X\\f()"], ids=["bare", "static", "absolute"])
def test_other_call_kinds_and_absolute_or_relative_syntax_do_not_expand(tmp_path, call):
    inv = inventory(tmp_path, call=call)
    assert targets(inv) == ([], False)
    assert callees_of(inv, function(inv, "B.caller")).definitive == ()


def test_function_import_alias_is_not_namespace_prefix(tmp_path):
    inv = inventory(tmp_path, imported="use function A\\f as X;")
    assert targets(inv) == ([], False)


def test_prefix_alias_does_not_leak_into_reopened_namespace(tmp_path):
    inv = inventory(tmp_path, extra=" namespace B {function later(){X\\f();}}")
    assert targets(inv)[0] == [function(inv, "A.f")]
    assert targets(inv, "B.later") == ([], False)


def test_duplicate_namespace_alias_refuses_map(tmp_path):
    inv = inventory(tmp_path, imported="use A as X; use Missing as x;")
    assert targets(inv) == ([], False)


def test_missing_namespace_target_is_not_external_certainty(tmp_path):
    inv = inventory(tmp_path, imported="use Missing as X;")
    assert targets(inv) == ([], False)


def test_namespace_prefix_facts_rebuild_stale_inventory(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("symbols=6|", "symbols=5|")
    for scope in old["files"][0]["call_graph"]["scopes"]:
        scope["imports"].pop("php_namespace_aliases", None)
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert targets(second) == ([function(second, "A.f")], False)
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]


@pytest.mark.parametrize("count", [128, 129])
def test_namespace_alias_budget_is_atomic(tmp_path, count):
    imported = " ".join("use A as n" + str(i) + ";" for i in range(count))
    inv = inventory(tmp_path, imported=imported, call="n127\\f()")
    expected = [function(inv, "A.f")] if count == 128 else []
    assert targets(inv) == (expected, False)
    if count == 129:
        record, = inv["files"]
        assert not any(scope["imports"].get("php_namespace_aliases") for scope in record["call_graph"]["scopes"])


def test_namespace_relative_call_retains_unrepresented_source_loss(tmp_path):
    inv = inventory(tmp_path, call="namespace\\X\\f()")
    graph = inv["files"][0]["call_graph"]
    assert graph["calls"] == []
    assert graph["lookup_complete"] is False
    assert any(region.get("reason") == "unrepresented_call" for region in graph["excluded_regions"])
    assert callees_of(inv, function(inv, "B.caller")).definitive == ()
    assert callers_of(inv, function(inv, "A.f")).definitive == ()
