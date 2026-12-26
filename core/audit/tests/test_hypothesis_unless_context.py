"""A prose atom under unless must not lose its negative context."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("phrase", [
    "Count is positive", "Count is non-negative", "Ptr is non-null",
])
@pytest.mark.parametrize("template", ["unless {}", "UNLESS ({})", "unless (({}))"])
def test_unless_context_does_not_become_a_positive_atom(phrase: str, template: str) -> None:
    assert _extract_conditions_from_hypothesis(template.format(phrase)) == []


@pytest.mark.parametrize("phrase", [
    "Count is positive", "Count is non-negative", "Ptr is non-null",
])
@pytest.mark.parametrize("template", ["{} unless Other", "({}) unless Other", "{} UNLESS Other"])
def test_trailing_unless_context_is_not_dropped(phrase: str, template: str) -> None:
    assert _extract_conditions_from_hypothesis(template.format(phrase)) == []


@pytest.mark.parametrize("phrase,expected", [
    ("Count is positive", "Count > 0"),
    ("Count is non-negative", "Count >= 0"),
    ("Ptr is non-null", "Ptr != NULL"),
    ("UnlessCount is positive", "UnlessCount > 0"),
    ("UnlessPtr is non-null", "UnlessPtr != NULL"),
    ("Count is positive unlessCount", "Count > 0"),
    ("Ptr is non-null unlessPtr", "Ptr != NULL"),
])
def test_ordinary_atoms_and_identifier_prefixes_are_preserved(phrase: str, expected: str) -> None:
    conditions = _extract_conditions_from_hypothesis(phrase)
    assert [condition.text for condition in conditions] == [expected]
    assert all(condition.source == "hypothesis" for condition in conditions)
