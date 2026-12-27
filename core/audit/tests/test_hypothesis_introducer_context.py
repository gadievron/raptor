"""Parenthesized introducers cannot conceal the candidate's outer context."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "not assuming(Ptr is non-null)",
    "NOT assuming((Count is positive))",
    "unless provided that(Count is positive)",
    "object->assuming(Ptr is non-null)",
    "object->where(Count is positive)",
])
def test_introducer_wrapper_keeps_its_outer_qualifier(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text,expected", [
    ("assuming(Ptr is non-null)", "Ptr != NULL"),
    ("assuming((Count is positive))", "Count > 0"),
    ("provided that(Count is positive)", "Count > 0"),
    ("(note) assuming(Ptr is non-null)", "Ptr != NULL"),
    ("when (Count > 0)", "Count > 0"),
])
def test_unqualified_introducer_wrappers_keep_original_predicates(
    text: str, expected: str,
) -> None:
    assert [c.text for c in _extract_conditions_from_hypothesis(text)] == [expected]


@pytest.mark.parametrize("text", [
    "not assuming (Ptr is non-null)",
    "unless provided that (Count is positive)",
    "object->assuming (Ptr is non-null)",
])
def test_spaced_introducer_wrapper_keeps_its_outer_qualifier(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text,expected", [
    ("assuming (Ptr is non-null)", "Ptr != NULL"),
    ("provided that (Count is positive)", "Count > 0"),
])
def test_spaced_unqualified_introducer_remains_available(text: str, expected: str) -> None:
    assert [c.text for c in _extract_conditions_from_hypothesis(text)] == [expected]
