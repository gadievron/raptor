"""Escaped continuations cannot become independent comparison candidates."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    "note // comment \\\nCount <= Limit",
    "Count <= Limit\\\ncontinued",
    "source \\\r\nCount <= Limit",
    "source \\ \t\nCount <= Limit",
    "Count <= Limit\\",
    "\\Count <= Limit",
    "Count <= Limit\n\\continued",
    "Count <= Limit \\\nUsed <= Capacity",
])
def test_escaped_fragment_does_not_make_an_invariant(text: str) -> None:
    assert extract_invariants(text) == []


def test_independent_statement_after_continuation_is_preserved() -> None:
    text = "source \\\nCount <= Limit; Used <= Capacity"
    assert extract_invariants(text) == ["Used <= Capacity"]


def test_independent_statement_before_continuation_is_preserved() -> None:
    text = "Used <= Capacity; source \\\nCount <= Limit"
    assert extract_invariants(text) == ["Used <= Capacity"]


@pytest.mark.parametrize("text", [
    r"directory C:\project keeps Count <= Limit",
    r"directory C:\project: Count <= Limit",
])
def test_interior_path_separators_in_prose_remain_supported(text: str) -> None:
    assert extract_invariants(text) == ["Count <= Limit"]
