"""Explicit PHP function imports provide bounded lexical candidates only."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, callees_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, imported="use function A\\f as alias;", call="alias()", extra=""):
    pytest.importorskip("tree_sitter_php")
    root = tmp_path / "source"
    root.mkdir()
    source = "<?php namespace A {function f(){}} namespace B {" + imported + " function caller(){" + call + ";}}" + extra
    (root / "owned.php").write_text(source)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def function(inv, qualified):
    record, = inv["files"]
    item, = [i for i in record["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])


def targets(inv, caller_name="B.caller"):
    record, = inv["files"]
    caller = function(inv, caller_name)
    call, = [c for c in record["call_graph"]["calls"] if c["caller_definition_id"] == caller.definition_id]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    return _namespace_call_targets(record, call, env)


@pytest.mark.parametrize("imported,call", [
    ("use function A\\f as alias;", "alias()"),
    ("use function A\\f;", "F()"),
    ("use function \\A\\f as ALIAS;", "alias()"),
])
def test_function_import_reaches_actual_candidate_context(tmp_path, imported, call):
    inv = inventory(tmp_path, imported, call)
    target, caller = function(inv, "A.f"), function(inv, "B.caller")
    assert targets(inv) == ([target], False)
    assert caller in callers_of(inv, target).all_callers
    assert callers_of(inv, target).definitive == ()
    assert callees_of(inv, caller).definitive == ()


@pytest.mark.parametrize("imported", [
    "use A\\f as alias;",
    "use A\\{function f as alias, const X};",
    "use function A\\f as alias, A\\f as other;",
    "use function A\\f as alias; use function A\\f as ALIAS;",
    "use function A\\f as alias; use Other;",
])
def test_unsupported_or_duplicate_imports_refuse_alias_map(tmp_path, imported):
    inv = inventory(tmp_path, imported)
    assert targets(inv) == ([], False)


def test_aliases_do_not_leak_to_reopened_namespace_part(tmp_path):
    inv = inventory(tmp_path, extra=" namespace B {function later(){alias();}}")
    assert targets(inv)[0] == [function(inv, "A.f")]
    assert targets(inv, "B.later") == ([], False)


def test_missing_import_target_is_not_external_certainty(tmp_path):
    inv = inventory(tmp_path, "use function Missing\\f as alias;")
    assert targets(inv) == ([], False)
    assert callees_of(inv, function(inv, "B.caller")).definitive == ()


def test_import_after_call_does_not_rewrite_earlier_lookup(tmp_path):
    inv = inventory(tmp_path, "", extra="")
    record, = inv["files"]
    # Exercise actual parser ordering with the declaration after the function.
    source = tmp_path / "source" / "owned.php"
    source.write_text("<?php namespace A {function f(){}} namespace B {function caller(){alias();} use function A\\f as alias;}")
    inv = build_inventory(str(source.parent), str(tmp_path / "inventory"), parallel=False)
    assert targets(inv) == ([], False)


def test_alias_map_cap_refuses_all_partial_candidates(tmp_path):
    imported = " ".join("use function A\\f as a" + str(i) + ";" for i in range(129))
    inv = inventory(tmp_path, imported, "a0()")
    assert targets(inv) == ([], False)
    record, = inv["files"]
    assert any(s["imports"].get("php_function_aliases_refused") for s in record["call_graph"]["scopes"])


def test_old_inventory_rebuilds_lexical_alias_facts(tmp_path):
    from copy import deepcopy
    from core.inventory import save_checklist
    first = inventory(tmp_path)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("symbols=4|", "symbols=2|")
    for scope in old["files"][0]["call_graph"]["scopes"]:
        scope["imports"].pop("php_function_aliases", None)
    save_checklist(str(tmp_path / "inventory"), old)
    second = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert targets(second) == ([function(second, "A.f")], False)
    third = build_inventory(str(tmp_path / "source"), str(tmp_path / "inventory"), parallel=False)
    assert third["files"][0]["call_graph"] == second["files"][0]["call_graph"]
