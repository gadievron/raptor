"""Recognized hypothesis phrases retain their meaning across ordinary whitespace."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize(("text", "expected"), [
    ("provided\tthat Used <= Capacity", "Used <= Capacity"),
    ("provided  that (Used <= Capacity)", "Used <= Capacity"),
    ("Value is not\tnull", "Value != NULL"),
    ("Count must\tbe positive", "Count > 0"),
    ("Count is greater\tthan zero", "Count > 0"),
    ("Count is greater than\nzero", "Count > 0"),
    ("provided that Used <= Capacity", "Used <= Capacity"),
    ("Value is not null", "Value != NULL"),
    ("Count must be non-negative", "Count >= 0"),
])
def test_recognized_phrase_keeps_whitespace_separation(text: str, expected: str) -> None:
    out = _extract_conditions_from_hypothesis(text)
    assert [condition.text for condition in out] == [expected]
    assert all(condition.source == "hypothesis" for condition in out)


@pytest.mark.parametrize("text", [
    "providedthat Used <= Capacity",
    "Value is notnull",
    "Count mustbe positive",
    "Count is greaterthanzero",
    "not provided\tthat (Used <= Capacity)",
])
def test_joined_words_and_negated_context_remain_excluded(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []
