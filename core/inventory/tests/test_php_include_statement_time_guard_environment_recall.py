"""Public include-walk facts API: the PHP source shown here never executes."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import include_walk as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/include_walk.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_PHP_GUARD_ROOT"), os.getenv("ANALYSIS_PHP_GUARD_SHA"))


def _define(line, name, value, *, conditional=False, fallback=False):
    return {"line": line, "name": name, "value": value, "conditional": conditional,
            "fallback": fallback, "position": "file_scope"}


def _edge(line, target, *, conditional=False):
    return {"line": line, "keyword": "require_once", "shape": "literal",
            "conditional": conditional, "position": "file_scope",
            "literal_tail": target, "target": target}


def _guard(line, constant="APP"):
    return {"line": line, "kind": "conditional_abort",
            "guard_constant": constant, "guard_negated": True}


def _facts():
    # The primary source and row facts agree; controls below are facts-API
    # inputs, not invented claims of running a PHP parser or analyzer.
    source = ("<?php\n"
              "define('APP', './');\n"
              "if (!defined('APP')) die();\n"
              "define('LIB', 'lib/');\n"
              "require_once LIB . 'x.php';\n")
    edges = {"entry.php": [{"line": 5, "keyword": "require_once", "shape": "const_prefix",
                           "conditional": False, "position": "file_scope",
                           "const_name": "LIB", "literal_tail": "x.php"}],
             "lib/x.php": []}
    defines = {"entry.php": [_define(2, "APP", "./"), _define(4, "LIB", "lib/")]}
    meta = {"entry.php": {"parse_errors": False, "boundaries": [_guard(3)]},
            "lib/x.php": {"parse_errors": False, "boundaries": []}}
    return source, dict(entries=["entry.php"], edges_by_file=edges,
                        defines_by_file=defines, meta_by_file=meta,
                        tree_set=set(edges))


def _members(result, entry="entry.php"):
    return {member["file"]: member for member in result["prefixes"][entry]["members"]}


def test_own_preceding_define_keeps_later_source_include_member():
    source, facts = _facts()
    result = module.walk_entries(**facts)
    members = _members(result)
    resolutions = result["env_resolutions"]
    assert source.splitlines()[1] == "define('APP', './');"
    assert "lib/x.php" in members
    assert members["lib/x.php"]["guaranteed"] is True
    assert result["prefixes"]["entry.php"]["unresolved"] == []
    assert any("lib/x.php" in item["targets"] for item in resolutions.values())
    assert "boundary_line" not in members["entry.php"]


@pytest.mark.parametrize("mode", ["after-guard", "same-row", "conditional", "poisoned", "parse-error"],
                         ids=["after-guard", "same-row", "conditional", "poisoned", "parse-error"])
def test_unproved_earlier_binding_cannot_erase_the_guard(mode):
    _, facts = _facts()
    first = facts["defines_by_file"]["entry.php"][0]
    if mode == "after-guard":
        first["line"] = 4
    elif mode == "same-row":
        first["line"] = 3
    elif mode == "conditional":
        first["conditional"] = True
    elif mode == "poisoned":
        first["value"] = None
    elif mode == "parse-error":
        facts["meta_by_file"]["entry.php"]["parse_errors"] = True
    result = module.walk_entries(**facts)
    members = _members(result)
    assert "lib/x.php" not in members
    assert members["entry.php"]["boundary_line"] == 3
    assert result["prefixes"]["entry.php"]["unresolved"][0]["reason"] == "env_conflict"


@pytest.mark.parametrize("kind", ["terminator", "goto", "halt"], ids=["return", "goto", "halt"])
def test_real_earlier_boundary_is_never_retroactively_erased(kind):
    _, facts = _facts()
    facts["meta_by_file"]["entry.php"]["boundaries"].append({"line": 1, "kind": kind})
    result = module.walk_entries(**facts)
    members = _members(result)
    assert "lib/x.php" not in members
    assert members["entry.php"]["boundary_line"] == 1
    assert not result["prefixes"]["entry.php"]["closure_truncated"]


def test_conflicting_definition_before_future_guard_stays_poison_grade():
    _, facts = _facts()
    facts["meta_by_file"]["entry.php"]["boundaries"] = [_guard(4)]
    facts["defines_by_file"]["entry.php"] = [
        _define(2, "APP", "./"), _define(3, "APP", "other/"), _define(5, "LIB", "lib/")]
    facts["edges_by_file"]["entry.php"][0]["line"] = 6
    result = module.walk_entries(**facts)
    assert "lib/x.php" not in _members(result)
    assert _members(result)["entry.php"]["boundary_line"] == 4


def test_later_poison_cannot_reactivate_an_already_passed_noop_guard():
    _, facts = _facts()
    facts["defines_by_file"]["entry.php"].append(_define(4, "APP", "other/"))
    facts["edges_by_file"]["entry.php"] = [_edge(6, "lib/x.php")]
    result = module.walk_entries(**facts)
    members = _members(result)
    assert members["lib/x.php"]["guaranteed"] is True
    assert "boundary_line" not in members["entry.php"]


def test_other_later_guard_still_demotes_only_its_suffix():
    _, facts = _facts()
    facts["meta_by_file"]["entry.php"]["boundaries"].append(_guard(6, "MISSING"))
    facts["edges_by_file"]["entry.php"] = [_edge(5, "before.php"), _edge(7, "after.php")]
    facts["edges_by_file"].update({"before.php": [], "after.php": []})
    facts["tree_set"].update({"before.php", "after.php"})
    facts["meta_by_file"].update({p: {"boundaries": [], "parse_errors": False}
                                  for p in ("before.php", "after.php")})
    result = module.walk_entries(**facts)
    members = _members(result)
    assert members["before.php"]["guaranteed"] is True
    assert members["after.php"]["guaranteed"] is False
    assert members["entry.php"]["boundary_line"] == 6


def test_supported_conditional_fallback_can_supply_pre_guard_binding():
    _, facts = _facts()
    facts["defines_by_file"]["entry.php"][0].update(conditional=True, fallback=True)
    result = module.walk_entries(**facts)
    assert _members(result)["lib/x.php"]["guaranteed"] is True


def _with_bootstrap(facts, conditional):
    facts["defines_by_file"]["entry.php"] = [_define(4, "LIB", "lib/")]
    facts["defines_by_file"]["bootstrap.php"] = [_define(1, "APP", "./")]
    facts["edges_by_file"]["entry.php"].insert(0, _edge(2, "bootstrap.php", conditional=conditional))
    facts["edges_by_file"]["bootstrap.php"] = []
    facts["meta_by_file"]["bootstrap.php"] = {"boundaries": [], "parse_errors": False}
    facts["tree_set"].add("bootstrap.php")


def test_guaranteed_bootstrap_define_precedes_later_parent_guard():
    _, facts = _facts()
    _with_bootstrap(facts, False)
    result = module.walk_entries(**facts)
    assert _members(result)["lib/x.php"]["guaranteed"] is True


def test_conditional_bootstrap_does_not_promote_its_untrusted_define():
    _, facts = _facts()
    _with_bootstrap(facts, True)
    result = module.walk_entries(**facts)
    members = _members(result)
    assert members["bootstrap.php"]["guaranteed"] is False
    assert "lib/x.php" not in members
    assert members["entry.php"]["boundary_line"] == 3


def test_memo_replay_matches_individual_member_and_guard_decisions():
    _, facts = _facts()
    facts["edges_by_file"]["shared.php"] = facts["edges_by_file"].pop("entry.php")
    facts["defines_by_file"]["shared.php"] = facts["defines_by_file"].pop("entry.php")
    facts["meta_by_file"]["shared.php"] = facts["meta_by_file"].pop("entry.php")
    facts["edges_by_file"].update({"a.php": [_edge(1, "shared.php")], "b.php": [_edge(1, "shared.php")]})
    facts["meta_by_file"].update({p: {"boundaries": [], "parse_errors": False}
                                  for p in ("a.php", "b.php")})
    facts["tree_set"] = {"a.php", "b.php", "shared.php", "lib/x.php"}
    facts["entries"] = ["a.php", "b.php"]
    together = module.walk_entries(**facts)
    alone = module.walk_entries(**{**facts, "entries": ["b.php"]})
    assert "lib/x.php" in _members(together, "a.php")
    assert "lib/x.php" in _members(together, "b.php")
    assert _members(together, "b.php")["lib/x.php"]["guaranteed"] is True
    assert [(m["file"], m["guaranteed"]) for m in together["prefixes"]["b.php"]["members"]] == [
        (m["file"], m["guaranteed"]) for m in alone["prefixes"]["b.php"]["members"]]
    assert together["outcomes"].get("walk_memo_hits", 0) >= 1


@pytest.mark.parametrize("cap", ["statements", "members", "depth"], ids=["statements", "members", "depth"])
def test_original_limits_still_mark_partial_closure(cap, monkeypatch):
    _, facts = _facts()
    if cap == "statements":
        monkeypatch.setattr(module, "MAX_WALK_STMT_VISITS", 1)
    elif cap == "members":
        monkeypatch.setattr(module, "MAX_WALK_MEMBERS", 1)
    else:
        monkeypatch.setattr(module, "MAX_WALK_DEPTH", 0)
    result = module.walk_entries(**facts)
    assert result["prefixes"]["entry.php"]["closure_truncated"] is True
    assert result["prefixes"]["entry.php"]["class"] is None
    assert "lib/x.php" not in _members(result)
    if cap == "statements":
        assert result["budget_exhausted"] is True



def test_boundary_overflow_sentinel_still_blocks_later_constant_grounding():
    _, facts = _facts()
    facts["meta_by_file"]["entry.php"]["boundaries"].append({"line": 4, "kind": "overflow"})
    result = module.walk_entries(**facts)
    assert "lib/x.php" not in _members(result)
    assert _members(result)["entry.php"]["boundary_line"] == 4


def test_memo_replay_retains_an_active_boundary_for_each_includer():
    _, facts = _facts()
    facts["defines_by_file"]["entry.php"][0]["conditional"] = True
    facts["edges_by_file"]["shared.php"] = facts["edges_by_file"].pop("entry.php")
    facts["defines_by_file"]["shared.php"] = facts["defines_by_file"].pop("entry.php")
    facts["meta_by_file"]["shared.php"] = facts["meta_by_file"].pop("entry.php")
    facts["edges_by_file"].update({"a.php": [_edge(1, "shared.php")], "b.php": [_edge(1, "shared.php")]})
    facts["meta_by_file"].update({p: {"boundaries": [], "parse_errors": False}
                                  for p in ("a.php", "b.php")})
    facts["tree_set"] = {"a.php", "b.php", "shared.php", "lib/x.php"}
    facts["entries"] = ["a.php", "b.php"]
    together = module.walk_entries(**facts)
    alone = module.walk_entries(**{**facts, "entries": ["b.php"]})
    assert "lib/x.php" not in _members(together, "a.php")
    assert "lib/x.php" not in _members(together, "b.php")
    assert _members(together, "a.php")["shared.php"]["boundary_line"] == 3
    assert _members(together, "b.php")["shared.php"]["boundary_line"] == 3
    assert _members(alone, "b.php")["shared.php"]["boundary_line"] == 3
    assert together["outcomes"].get("walk_memo_hits", 0) >= 1


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
