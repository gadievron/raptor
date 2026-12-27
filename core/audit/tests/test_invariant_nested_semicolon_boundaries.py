"""Nested separators must not turn control predicates into invariants."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    "for (; Count <= Limit; ++Count) {}",
    "for (Count = 0; Count <= Limit; ++Count) {}",
    "wrapper([; Count <= Limit;])",
])
def test_nested_semicolon_predicate_is_not_an_invariant(text):
    assert extract_invariants(text) == []


def test_independent_comparison_after_nested_statement_remains_available():
    text = "for (; Count <= Limit; ++Count) {}; Used <= Capacity"
    assert extract_invariants(text) == ["Used <= Capacity"]


def test_independent_comparison_before_nested_statement_remains_available():
    text = "Used <= Capacity; for (; Count <= Limit; ++Count) {}"
    assert extract_invariants(text) == ["Used <= Capacity"]
