"""Known nonfunction inventory regions cannot inherit a legacy fuzzy function."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.lookup as lookup_module
from core.inventory.lookup import lookup_file_language, lookup_function

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    assert Path(lookup_module.__file__).resolve() == SRC / "core/inventory/lookup.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(lookup_module.__file__).read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_LOOKUP_REGION_ROOT"), os.getenv("ANALYSIS_LOOKUP_REGION_SHA"))


def _legacy(region=None, *, split=False, reverse=False, functions=False):
    fuzzy = {"name": "earlier", "kind": "function", "line_start": 2, "line_end": None}
    items = [fuzzy] + ([region] if region is not None else [])
    if reverse:
        items.reverse()
    field = "functions" if functions else "items"
    rows = ([{"path": "src/unit.py", "language": "python", field: [item]} for item in items]
            if split else [{"path": "src/unit.py", "language": "python", field: items}])
    return {"files": rows}, fuzzy


def test_known_global_region_has_no_legacy_fuzzy_function_owner():
    global_item = {"name": "g", "kind": "global", "line_start": 10, "line_end": 12}
    checklist, _ = _legacy(global_item)
    original = copy.deepcopy(checklist)
    result = lookup_function(checklist, "src/unit.py", 11)
    language = lookup_file_language(checklist, "src/unit.py")
    assert language == "python"
    assert checklist == original
    assert result is None


@pytest.mark.parametrize("kind", ["global", "macro", "class", "top_level"],
                         ids=["global", "macro", "class", "top-level"])
def test_known_nonfunction_extent_blocks_only_the_fuzzy_hint(kind):
    checklist, fuzzy = _legacy({"name": "region", "kind": kind, "line_start": 10, "line_end": 12})
    result = lookup_function(checklist, "src/unit.py", 11)
    before = lookup_function(checklist, "src/unit.py", 9)
    after = lookup_function(checklist, "src/unit.py", 13)
    assert result is None
    assert before is fuzzy and after is fuzzy


@pytest.mark.parametrize("split,reverse,functions", [
    (False, True, False), (True, False, False), (True, True, False), (True, True, True),
], ids=["reverse-items", "split", "split-reverse", "legacy-functions"])
def test_region_proof_is_independent_of_entry_order_and_legacy_container(split, reverse, functions):
    checklist, _ = _legacy({"name": "g", "kind": "global", "line_start": 10, "line_end": 12},
                           split=split, reverse=reverse, functions=functions)
    assert lookup_function(checklist, "src/unit.py", 11) is None


@pytest.mark.parametrize("split", [False, True], ids=["same-entry", "duplicate-entry"])
def test_real_exact_function_wins_even_inside_a_known_class_extent(split):
    checklist, _ = _legacy({"name": "C", "kind": "class", "line_start": 10, "line_end": 20}, split=split)
    exact = {"name": "method", "kind": "function", "line_start": 11, "line_end": 13}
    if split:
        checklist["files"].append({"path": "src/unit.py", "items": [exact]})
    else:
        checklist["files"][0]["items"].append(exact)
    assert lookup_function(checklist, "src/unit.py", 12) is exact


@pytest.mark.parametrize("region", [
    {"name": "g", "kind": "global", "line_start": 10},
    {"name": "unknown", "kind": "custom-unit", "line_start": 10, "line_end": 12},
    {"name": "other", "kind": "global", "line_start": 20, "line_end": 22},
    {"name": "unknown_extent", "kind": "global", "line_start": 12, "line_end": 10},
], ids=["spanless", "unclassified-kind", "outside-span", "reversed-span"])
def test_unknown_or_disjoint_regions_preserve_legacy_fuzzy_behavior(region):
    checklist, fuzzy = _legacy(region)
    assert lookup_function(checklist, "src/unit.py", 11) is fuzzy


def test_equal_exact_span_tie_and_partial_overlap_keep_existing_order():
    checklist, _ = _legacy({"name": "g", "kind": "global", "line_start": 10, "line_end": 12})
    first = {"name": "first", "kind": "function", "line_start": 10, "line_end": 14}
    equal = dict(first, name="equal")
    overlap = {"name": "overlap", "kind": "function", "line_start": 11, "line_end": 16}
    checklist["files"][0]["items"].extend([first, equal, overlap])
    assert lookup_function(checklist, "src/unit.py", 12) is first


def test_exact_nested_span_still_dominates_outer_function():
    checklist, _ = _legacy({"name": "g", "kind": "global", "line_start": 10, "line_end": 12})
    outer = {"name": "outer", "kind": "function", "line_start": 5, "line_end": 20}
    inner = {"name": "inner", "kind": "function", "line_start": 10, "line_end": 12}
    checklist["files"][0]["items"].extend([outer, inner])
    assert lookup_function(checklist, "src/unit.py", 11) is inner


def test_stamped_handler_exact_enclosure_is_unchanged():
    handler = {"name": "interstitial:10-12", "kind": "interstitial",
               "line_start": 10, "line_end": 12, "script_handler": True}
    checklist, _ = _legacy(handler)
    assert lookup_function(checklist, "src/unit.py", 11) is handler


@pytest.mark.parametrize("stamp", [False, None, "true"], ids=["false", "missing", "non-bool"])
def test_nonhandler_interstitial_extent_cannot_donate_a_fuzzy_function(stamp):
    region = {"name": "interstitial:10-12", "kind": "interstitial", "line_start": 10, "line_end": 12}
    if stamp is not None:
        region["script_handler"] = stamp
    checklist, _ = _legacy(region)
    assert lookup_function(checklist, "src/unit.py", 11) is None


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_origin_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
