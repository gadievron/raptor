"""Receipt identity retains an escaped continuation around the comparison."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    r"\Used <= Capacity",
    r"Offset\+Used <= Capacity",
    r"Used <= Capacity\+Offset",
    "Used <= Capacity\\\n+Offset",
])
def test_escaped_continuation_does_not_receipt_an_independent_comparison(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize("statement", [
    r"C:\notes (invariant): Used <= Capacity",
    r"the invariant Used <= Capacity holds; path C:\notes",
])
def test_path_text_away_from_comparison_boundaries_keeps_the_entry(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
