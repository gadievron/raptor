"""Hypothesis comparisons retain RHS brace-initializer context."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "if Used <= Capacity{}",
    "when Used <= Capacity {index}",
    "assuming Used <= Capacity{index}",
    "where Used <= Capacity {first, second}",
])
def test_constructed_rhs_is_not_a_plain_name_condition(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text", [
    "if Used <= Capacity",
    "if (Used <= Capacity) { update(); }",
    "when (Used <= Capacity) { update(); }",
    "if Used <= Capacity{}; when Used <= Limit",
])
def test_complete_independent_condition_is_preserved(text: str) -> None:
    expected = "Used <= Limit" if "Limit" in text else "Used <= Capacity"
    out = _extract_conditions_from_hypothesis(text)
    assert [condition.text for condition in out] == [expected]
    assert all(condition.source == "hypothesis" for condition in out)
