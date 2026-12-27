"""Receipt whitespace cannot join separate comparison punctuation tokens."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("operator", ["<=", ">=", "==", "!="])
@pytest.mark.parametrize("separated_side", ["statement", "invariant"])
def test_separated_comparison_punctuation_does_not_match_one_operator(
    operator: str, separated_side: str,
) -> None:
    joined = f"Used {operator} Capacity"
    separated = f"Used {operator[0]} \t {operator[1]} Capacity"
    statement = separated if separated_side == "statement" else joined
    invariant = separated if separated_side == "invariant" else joined
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None


@pytest.mark.parametrize("operator", ["<=", ">=", "==", "!=", "<", ">"])
def test_whitespace_around_complete_comparison_operator_keeps_the_entry(operator: str) -> None:
    statement = f"the invariant Used \t {operator} \n Capacity holds"
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, f"Used{operator}Capacity") is entry
