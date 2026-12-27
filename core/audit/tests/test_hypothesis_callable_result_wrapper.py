"""Callable results and indexed callables do not expose prose predicates."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "factory()(if Count > 0)",
    "callbacks[0](Value is non-null)",
    "(*callback)(Value is positive)",
])
def test_callable_expression_wrapper_is_not_extracted(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text,expected", [
    ("(note) (if Count > 0)", "Count > 0"),
    ("[note] (Value is non-null)", "Value != NULL"),
    ("assuming(Value is positive)", "Value > 0"),
])
def test_separate_prose_groups_keep_their_boundary(text: str, expected: str) -> None:
    assert [c.text for c in _extract_conditions_from_hypothesis(text)] == [expected]
