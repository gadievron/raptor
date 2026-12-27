"""Call-shaped wrappers do not supply standalone hypothesis predicates."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "emit(if Count > 0)",
    "emit((if Count > 0))",
    "emit(Value is non-null)",
    "emit(Value is positive)",
    "record.emit(if Count > 0)",
])
def test_call_wrapped_predicate_is_not_extracted(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text,expected", [
    ("if Count > 0", "Count > 0"),
    ("if (Count > 0)", "Count > 0"),
    ("(if Count > 0)", "Count > 0"),
    ("Value is non-null", "Value != NULL"),
    ("(Value is positive)", "Value > 0"),
    ("assuming(Value is non-null)", "Value != NULL"),
    ("provided that(Value is positive)", "Value > 0"),
])
def test_original_prose_wrappers_remain_supported(text: str, expected: str) -> None:
    assert [c.text for c in _extract_conditions_from_hypothesis(text)] == [expected]
