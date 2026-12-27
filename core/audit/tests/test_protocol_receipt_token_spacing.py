"""Statement whitespace cannot create a different identifier or number."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Use d <= Capacity", "Used <= Capacity"),
    ("Used <= Capa city", "Used <= Capacity"),
    ("Used <= 1 0", "Used <= 10"),
    ("Used <= sizeof(unsignedint)", "Used <= sizeof(unsigned int)"),
])
def test_word_spacing_does_not_create_another_comparison(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Used \t <= \n Capacity", "Used<=Capacity"),
    ("invariant: State \t -> \n Used <= State . Capacity (contract)", "State->Used<=State.Capacity"),
    ("Used<=sizeof(unsigned \t int)", "Used <= sizeof(unsigned int)"),
    ("the invariant Used <= Capacity holds", "Used <= Capacity"),
])
def test_valid_spacing_and_bounded_prose_retain_the_original_entry(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry
