"""Unsupported mathematical operator context is not surrounding prose."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


@pytest.mark.parametrize("text", [
    "if Count < Limit ≤ Other",
    "when Count < Limit ∧ Ready",
    "¬(if Count < Limit)",
    "if (Count < Limit) × Scale",
])
def test_unicode_operator_context_does_not_change_the_predicate(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    ("• if Count < Limit", "Count < Limit"),
    ("if Count < Limit。", "Count < Limit"),
    ("if Counté < Limité", "Counté < Limité"),
    ("if Count < Limit.", "Count < Limit"),
])
def test_prose_punctuation_and_complete_identifiers_remain_available(text: str, expected: str) -> None:
    assert [condition.text for condition in _extract_conditions_from_hypothesis(text)] == [expected]


@pytest.mark.parametrize("text", [
    "if Count < Limit\u0301",
    "if Count < Limit\u200dSuffix",
    "pré\u0301if Count < Limit",
    "\u200dif Count < Limit",
])
def test_unicode_identifier_boundary_does_not_create_a_fragment(text: str) -> None:
    assert _extract_conditions_from_hypothesis(text) == []
