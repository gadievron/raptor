"""Numeric separator tails cannot become different invariant operands."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    "1'234 < Count",
    "12'345 <= Count",
    "-1'234 < Count",
    "0xAB'CD < Limit",
    "0b10'11 < Limit",
    "1'234 + Used < Capacity",
])
def test_left_preprocessing_number_is_not_a_suffix_operand(text: str) -> None:
    assert extract_invariants(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    ("'234 < Count'", "234 < Count"),
    ('"234 < Count"', "234 < Count"),
    ("'Used < Capacity'", "Used < Capacity"),
    ("234 < Count", "234 < Count"),
    ("Used + 234 < Capacity", "Used + 234 < Capacity"),
])
def test_quote_frames_and_complete_operands_are_preserved(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]
