"""Receipt comparisons do not shorten postfix call or index operands."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    "Used <= Capacity()",
    "Used <= Capacity (index)",
    "Used <= Capacity[index]",
    "Used <= Capacity [index]",
])
def test_postfix_operand_is_not_the_plain_field(statement: str) -> None:
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize("statement", [
    "Used <= Capacity",
    "(Used <= Capacity)",
    "Required: Used <= Capacity; Other <= Limit()",
    "Other <= Limit[index]; Used <= Capacity",
])
def test_independent_comparison_keeps_original_receipt(statement: str) -> None:
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry


@pytest.mark.parametrize("operand", ["Capacity()", "Capacity[index]"])
def test_full_postfix_comparison_keeps_its_own_receipt(operand: str) -> None:
    statement = f"Used <= {operand}"
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize("operand", ["Capacity()", "Capacity[index]"])
def test_later_independent_match_is_not_hidden_by_a_postfix_prefix(operand: str) -> None:
    statement = f"Used <= {operand}; Used <= Capacity"
    entry = {"statement": statement, "provenance": "verbatim", "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
