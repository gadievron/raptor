"""Pure metadata lookup requires stored invariant statement text."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    ["Used <= Capacity"],
    {"text": "Used <= Capacity"},
])
def test_container_statement_does_not_supply_comparison_text(statement: object) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": "Used <= Capacity"},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


def test_nontext_statement_does_not_shadow_a_text_statement() -> None:
    invalid = {
        "statement": ["Used <= Capacity"],
        "provenance": "study_receipt",
        "receipt": {"file": "other.md", "quote": "Used <= Capacity"},
    }
    valid = {
        "statement": "invariant: Used <= Capacity (contract)",
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": "Used <= Capacity"},
    }
    assert _invariant_receipt({"invariants": [invalid, valid]}, "Used <= Capacity") is valid


@pytest.mark.parametrize("statement", [None, False, 7])
def test_other_nontext_statement_values_remain_unmatched(statement: object) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": "Used <= Capacity"},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
