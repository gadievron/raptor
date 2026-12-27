"""Receipt comparisons cannot borrow a fragment of a member identifier."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    "State.Used <= Capacity",
    "State->Used <= Capacity",
    "State->field.Used <= Capacity",
    "Used <= Capacity->Next",
])
def test_member_fragment_does_not_match_another_comparison(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize(("statement", "invariant"), [
    ("State.Used <= Capacity", "State.Used <= Capacity"),
    ("State->Used <= Capacity", "State->Used <= Capacity"),
    ("Used <= Capacity->Next", "Used <= Capacity->Next"),
    ("invariant: State->Used <= State.Capacity (contract)", "State->Used <= State.Capacity"),
])
def test_complete_member_comparisons_retain_the_original_entry(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry
