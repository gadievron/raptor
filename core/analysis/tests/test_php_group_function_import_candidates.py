"""Function-only PHP groups produce atomic bounded candidate facts."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, callees_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, imported="use function A\\{f as alias, h};", body="alias(); h();"):
    pytest.importorskip("tree_sitter_php")
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.php").write_text("<?php namespace A {function f(){} function h(){}} namespace B {" + imported + " function caller(){" + body + "}}")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def function(inv, qualified):
    record, = inv["files"]
    item, = [i for i in record["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])


def test_group_targets_reach_actual_caller_context_without_certainty(tmp_path):
    inv = inventory(tmp_path)
    record, = inv["files"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    calls = record["call_graph"]["calls"]
    assert [_namespace_call_targets(record, call, env) for call in calls] == [([function(inv, "A.f")], False), ([function(inv, "A.h")], False)]
    caller = function(inv, "B.caller")
    for name in ("A.f", "A.h"):
        result = callers_of(inv, function(inv, name))
        assert caller in result.all_callers and result.definitive == ()
    assert callees_of(inv, caller).definitive == ()


@pytest.mark.parametrize("imported", [
    "use function A\\{f as alias, h as ALIAS};",
    "use A\\{function f as alias, const h};",
    "use A\\{f as alias, h};",
    "use const A\\{f as alias, h};",
])
def test_duplicate_mixed_class_and_const_groups_refuse_whole_map(tmp_path, imported):
    inv = inventory(tmp_path, imported)
    record, = inv["files"]
    scopes = [scope for scope in record["call_graph"]["scopes"] if scope["kind"] == "namespace" and scope["segments"] == ["B"]]
    assert scopes[0]["imports"].get("php_function_aliases_refused")
    assert "php_function_aliases" not in scopes[0]["imports"]


def test_group_over_budget_never_accepts_prefix(tmp_path):
    members = ",".join("f as a" + str(i) for i in range(129))
    inv = inventory(tmp_path, "use function A\\{" + members + "};", "a0();")
    record, = inv["files"]
    assert not any(scope["imports"].get("php_function_aliases") for scope in record["call_graph"]["scopes"])


def test_group_facts_rebuild_stale_inventory(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("symbols=7|", "symbols=3|")
    for scope in old["files"][0]["call_graph"]["scopes"]:
        scope["imports"].pop("php_function_aliases", None)
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert function(second, "B.caller") in callers_of(second, function(second, "A.h")).all_callers


def test_group_at_budget_boundary_retains_last_alias(tmp_path):
    members = ",".join("f as a" + str(i) for i in range(128))
    inv = inventory(tmp_path, "use function A\\{" + members + "};", "a127();")
    record, = inv["files"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    call, = record["call_graph"]["calls"]
    assert _namespace_call_targets(record, call, env) == ([function(inv, "A.f")], False)


def test_group_collision_discards_earlier_simple_import_candidates(tmp_path):
    inv = inventory(tmp_path, "use function A\\f as alias; use function A\\{h as ALIAS};")
    record, = inv["files"]
    assert not any(scope["imports"].get("php_function_aliases") for scope in record["call_graph"]["scopes"])
