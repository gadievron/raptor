"""An incomplete unary operator word is not a complete comparison operand."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "if Count < not Limit",
    "when Count <= compl Limit",
    "where Count < not 0",
    "provided that Count == compl 0",
])
def test_unary_operator_word_cannot_end_a_shortened_operand(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    ("if Count < not", "Count < not"),
    ("if Count < compl", "Count < compl"),
    ("if Count < cannot holds", "Count < cannot"),
    ("if Count < Not holds", "Count < Not"),
])
def test_complete_names_and_case_sensitive_operator_words_are_preserved(text: str, expected: str) -> None:
    assert [condition.text for condition in _extract_conditions_from_hypothesis(text)] == [expected]
