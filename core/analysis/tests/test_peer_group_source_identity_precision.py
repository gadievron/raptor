"""A selected gap cannot borrow a type reference from another file's homonym."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import peer_groups as peers


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(peers.__file__).resolve()
    assert actual == root / "core/analysis/peer_groups.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_PEER_SOURCE_ROOT", "ANALYSIS_PEER_SOURCE_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial peer-source diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _check_origin()


def _inventory(records):
    return {"files": [{"path": file, "language": "python", "items": [{
        "kind": "function", "name": name, "line_start": 1, "line_end": 2,
        "metadata": {"parameters": [("value", kind)]},
    }]} for file, name, kind in records]}


def _functions(records):
    return [{"file": file, "name": name, "line": 1} for file, name in records]


def _resolve(inventory, functions, with_checklist):
    before_inventory, before_functions = copy.deepcopy(inventory), copy.deepcopy(functions)
    index = peers.type_ref_index_from_inventory(inventory)
    groups = peers.resolve_peer_groups(
        functions, type_ref_index=index,
        checklist=inventory if with_checklist else None,
    )
    assert inventory == before_inventory and functions == before_functions
    return index, [group for group in groups if group.sibling_type == "type_cohort"]


def _members(group):
    return {(member.file, member.function) for member in group.siblings}


@pytest.mark.parametrize("with_checklist", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_selected_unique_name_cannot_borrow_other_files_type_membership(with_checklist, reverse):
    records = [("a.py", "foo", "RequestAlpha"),
               ("b.py", "foo", "RequestBeta"),
               ("c.py", "bar", "RequestAlpha")]
    if reverse:
        records.reverse()
    inventory = _inventory(records)
    functions = _functions([("b.py", "foo"), ("c.py", "bar")])
    index, groups = _resolve(inventory, functions, with_checklist)
    assert index is None
    assert groups == []


@pytest.mark.parametrize("with_checklist", [False, True])
def test_unique_source_names_retain_type_membership_and_public_index_schema(with_checklist):
    inventory = _inventory([("a.py", "foo", "RequestAlpha"),
                            ("c.py", "bar", "RequestAlpha")])
    functions = _functions([("a.py", "foo"), ("c.py", "bar")])
    index, groups = _resolve(inventory, functions, with_checklist)
    assert index == {"RequestAlpha": [("bar", "param"), ("foo", "param")]}
    group, = groups
    assert group.group_id == "type_cohort:RequestAlpha"
    assert _members(group) == {("a.py", "foo"), ("c.py", "bar")}


@pytest.mark.parametrize("with_checklist", [False, True])
def test_full_selected_homonyms_remain_unresolved(with_checklist):
    records = [("a.py", "foo", "RequestAlpha"),
               ("b.py", "foo", "RequestBeta"),
               ("c.py", "bar", "RequestAlpha")]
    _index, groups = _resolve(_inventory(records), _functions([(f, n) for f, n, _ in records]), with_checklist)
    assert groups == []


def test_ambiguity_removes_only_the_unproved_name_not_other_cohort_members():
    inventory = _inventory([("a.py", "foo", "RequestAlpha"),
                            ("b.py", "foo", "RequestBeta"),
                            ("c.py", "bar", "RequestAlpha"),
                            ("d.py", "baz", "RequestAlpha")])
    functions = _functions([("b.py", "foo"), ("c.py", "bar"), ("d.py", "baz")])
    index, groups = _resolve(inventory, functions, True)
    assert index == {"RequestAlpha": [("bar", "param"), ("baz", "param")]}
    group, = groups
    assert _members(group) == {("c.py", "bar"), ("d.py", "baz")}


def test_untyped_homonym_still_prevents_cross_file_type_borrowing():
    inventory = _inventory([("a.py", "foo", "RequestAlpha"),
                            ("b.py", "foo", "RequestBeta"),
                            ("c.py", "bar", "RequestAlpha")])
    inventory["files"][1]["items"][0].pop("metadata")
    index, groups = _resolve(inventory, _functions([("b.py", "foo"), ("c.py", "bar")]), True)
    assert index is None and groups == []


def test_explicit_caller_supplied_bare_index_keeps_legacy_scope():
    functions = _functions([("b.py", "foo"), ("c.py", "bar")])
    index = {"RequestAlpha": [("foo", "param"), ("bar", "return"), ("missing", "param")]}
    groups = peers.resolve_peer_groups(functions, type_ref_index=index)
    group, = [group for group in groups if group.sibling_type == "type_cohort"]
    assert _members(group) == {("b.py", "foo"), ("c.py", "bar")}
    # Direct externally supplied bare-name refs have no full source identity
    # evidence. This correction does not silently reinterpret that API.


def test_absent_type_index_does_not_invent_type_membership():
    functions = _functions([("a.py", "foo"), ("c.py", "bar")])
    groups = peers.resolve_peer_groups(functions)
    assert not any(group.sibling_type == "type_cohort" for group in groups)


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_PEER_SOURCE_ROOT", "ANALYSIS_PEER_SOURCE_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial peer-source"):
        _check_origin()
