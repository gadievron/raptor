"""Escaped continuation context must stay with its hypothesis predicate."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "if Count < Limit " + "\\" + "\n+ Offset",
    "when Count < Limit " + "\\" + "\nand Ready",
    "where Count < Limit " + "\\" + "\r\n|| Ready",
    "if Count < Limit" + "\\",
    "\\" + "if Count < Limit",
])
def test_escaped_context_does_not_create_an_independent_condition(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize("text", [
    "if Count < Limit",
    "if (Count < Limit)",
    "'if Count < Limit'",
    "in C:\\cache, if Count < Limit",
    "if Count < Limit in C:\\cache",
])
def test_complete_condition_and_distant_path_prose_are_preserved(text: str) -> None:
    conditions = _extract_conditions_from_hypothesis(text)
    assert [condition.text for condition in conditions] == ["Count < Limit"]
