"""Absolute PHP source candidates survive unrelated incomplete imports."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, callees_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def inventory(tmp_path, call="\\A\\F()", target="function f(){}"):
    pytest.importorskip("tree_sitter_php")
    root = tmp_path / "source"
    root.mkdir()
    source = "<?php namespace A {" + target + "} namespace B {use function X\\g as imported; function caller(){" + call + ";}}"
    (root / "owned.php").write_text(source)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def function(inv, qualified):
    record, = inv["files"]
    item, = [i for i in record["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])


def test_absolute_casefold_candidate_reaches_actual_caller_context(tmp_path):
    inv = inventory(tmp_path)
    target, caller = function(inv, "A.f"), function(inv, "B.caller")
    record, = inv["files"]
    call, = record["call_graph"]["calls"]
    environment = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    candidates, complete = _namespace_call_targets(record, call, environment)
    assert candidates == [target]
    assert complete is False
    assert caller in callers_of(inv, target).all_callers
    assert callers_of(inv, target).definitive == ()
    assert callees_of(inv, caller).definitive == ()


@pytest.mark.parametrize("call", ["imported()", "\\A\\missing()"])
def test_relative_alias_and_missing_absolute_target_are_not_certified(tmp_path, call):
    inv = inventory(tmp_path, call)
    record, = inv["files"]
    site, = record["call_graph"]["calls"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    assert _namespace_call_targets(record, site, env) == ([], False)
    assert callees_of(inv, function(inv, "B.caller")).definitive == ()


def test_duplicate_absolute_targets_keep_all_candidates_without_winner(tmp_path):
    inv = inventory(tmp_path, target="function f(){} function f(){}")
    record, = inv["files"]
    site, = record["call_graph"]["calls"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    targets, complete = _namespace_call_targets(record, site, env)
    assert len(targets) == 2 and len({t.definition_id for t in targets}) == 2
    assert complete is False
    assert callees_of(inv, function(inv, "B.caller")).definitive == ()


@pytest.mark.parametrize("guard", ["parse", "scope_identity", "definition_identity"])
def test_absence_of_identity_or_parse_validity_refuses_candidates(tmp_path, guard):
    from copy import deepcopy
    inv = inventory(tmp_path)
    record, = inv["files"]
    site, = record["call_graph"]["calls"]
    env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
    record, env = deepcopy((record, env))
    if guard == "parse":
        record["call_graph"]["parse_errors"] = True
    elif guard == "scope_identity":
        env[3][record["path"]][site["scope_id"]]["identity_complete"] = False
    else:
        for candidates in env[1].values():
            for _, definition in candidates:
                definition["identity_complete"] = False
    assert _namespace_call_targets(record, site, env) == ([], False)


def test_candidate_lookup_does_not_change_source_graph_roundtrip(tmp_path):
    from core.inventory.call_graph import FileCallGraph
    inv = inventory(tmp_path)
    raw = inv["files"][0]["call_graph"]
    assert FileCallGraph.from_dict(raw).to_dict() == raw
    target = function(inv, "A.f")
    first = callers_of(inv, target)
    assert first == callers_of(inv, target)
    assert first.definitive == () and first.all_callers
