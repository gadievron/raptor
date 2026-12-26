"""Word and symbolic XOR contexts cannot become independent prose atoms."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("phrase", ["Count is positive", "Ptr is non-null"])
@pytest.mark.parametrize("operator", ["xor", "XOR", "^"])
@pytest.mark.parametrize("template", ["{phrase} {operator} Other", "Other {operator} {phrase}"])
def test_xor_context_does_not_contribute_a_positive_operand(
    phrase: str, operator: str, template: str,
) -> None:
    assert _extract_conditions_from_hypothesis(template.format(phrase=phrase, operator=operator)) == []


@pytest.mark.parametrize("phrase,expected", [
    ("Count is positive", "Count > 0"),
    ("Ptr is non-null", "Ptr != NULL"),
    ("XorCount is positive", "XorCount > 0"),
    ("Ptr is non-null xorPtr", "Ptr != NULL"),
])
def test_plain_atoms_and_word_prefixes_are_unchanged(phrase: str, expected: str) -> None:
    conditions = _extract_conditions_from_hypothesis(phrase)
    assert [condition.text for condition in conditions] == [expected]
    assert all(condition.source == "hypothesis" for condition in conditions)
