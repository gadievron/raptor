"""Malformed collection shapes do not escape the pure metadata lookup."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("value", [1, True])
def test_noniterable_invariants_field_has_no_matching_entry(value: object) -> None:
    assert _invariant_receipt({"invariants": value}, "Used <= Capacity") is None


@pytest.mark.parametrize("kind", ["list", "tuple", "iterator"])
def test_original_iterable_collections_retain_the_matching_entry(kind: str) -> None:
    entry = {
        "statement": "Used <= Capacity",
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": "Used <= Capacity"},
    }
    collection: object
    if kind == "list":
        collection = [entry]
    elif kind == "tuple":
        collection = (entry,)
    else:
        collection = iter([entry])
    assert _invariant_receipt({"invariants": collection}, "Used <= Capacity") is entry


@pytest.mark.parametrize("value", ["unexpected", {"unused": "Used <= Capacity"}])
def test_iterables_without_entry_objects_remain_unmatched(value: object) -> None:
    assert _invariant_receipt({"invariants": value}, "Used <= Capacity") is None
