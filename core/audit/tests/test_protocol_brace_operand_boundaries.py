"""A constructed RHS value cannot supply a plain-name comparison receipt."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("operand", ["Capacity{}", "Capacity {index}"])
def test_constructed_operand_is_not_the_plain_name(operand: str) -> None:
    statement = f"Used <= {operand}"
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize("operand", ["Capacity{}", "Capacity {index}"])
def test_full_constructed_operand_retains_original_receipt(operand: str) -> None:
    statement = f"Used <= {operand}"
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize("operand", ["Capacity{}", "Capacity {index}"])
def test_later_independent_match_retains_original_receipt(operand: str) -> None:
    statement = f"Used <= {operand}; Used <= Capacity"
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
