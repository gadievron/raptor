"""Hypothesis numeric token boundaries do not change extracted bounds."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "if Count < 1'234",
    "when Count <= 12'345",
    "where Count < 0xAB'CD",
    "provided that Count == 0x1'B",
])
def test_numeric_separator_does_not_create_a_shorter_condition(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    ("if Count < 1234", "Count < 1234"),
    ("when Count <= 0xABCD", "Count <= 0xABCD"),
    ("'if Count < 1234'", "Count < 1234"),
    ('"if Count < Limit"', "Count < Limit"),
    ("if (Count < 1234)", "Count < 1234"),
])
def test_complete_numbers_and_quoted_prose_remain_available(text: str, expected: str) -> None:
    conditions = _extract_conditions_from_hypothesis(text)
    assert [condition.text for condition in conditions] == [expected]
    assert all(condition.source == "hypothesis" for condition in conditions)
