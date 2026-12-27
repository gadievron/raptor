"""Explicit prose labels are not arithmetic continuation operators."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text, expected", [
    ("the invariant:\n-Count <= Limit", "-Count <= Limit"),
    ("the invariant:\n-1 <= Count", "-1 <= Count"),
    ("the invariant:\r\n-Count+Offset <= Limit", "-Count+Offset <= Limit"),
    ("documented bound:\n   - 1 <= Count", "- 1 <= Count"),
])
def test_negative_comparison_after_explicit_label_is_preserved(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]


def test_labeled_negative_comparison_is_not_dropped_before_another_statement() -> None:
    assert extract_invariants("the invariant:\n-1 <= Count; Used <= Capacity") == [
        "-1 <= Count", "Used <= Capacity",
    ]


def test_labeled_negative_comparison_is_not_dropped_after_another_statement() -> None:
    assert extract_invariants("Used <= Capacity; the invariant:\n-1 <= Count") == [
        "Used <= Capacity", "-1 <= Count",
    ]


@pytest.mark.parametrize("text", [
    "Count +\n-Offset <= Limit",
    "Count <=\n-Limit",
    "Flag ? Value:\n-Count <= Limit",
    "label:\n--Count <= Limit",
    "label:\n+Count <= Limit",
])
def test_actual_continuation_or_unsupported_operator_remains_declined(text: str) -> None:
    assert extract_invariants(text) == []
