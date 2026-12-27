"""Receipt text compaction preserves a separated minus token boundary."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Used--Offset <= Capacity", "Used - -Offset <= Capacity"),
    ("Used <= Base--Offset", "Used <= Base - -Offset"),
])
def test_adjacent_minus_spelling_does_not_match_separated_tokens(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Used - \t -Offset <= Capacity", "Used - -Offset <= Capacity"),
    ("Used <= Base - \n -Offset", "Used <= Base - -Offset"),
    ("Used - Offset <= Capacity", "Used-Offset<=Capacity"),
    ("Used + -Offset <= Capacity", "Used+-Offset<=Capacity"),
])
def test_equivalent_token_spacing_retains_the_original_entry(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry
