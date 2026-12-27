"""Unsupported brace wrappers cannot contribute a different comparison."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    "{Count <= Limit}",
    "wrapper{Count <= Limit}",
    "{\nCount <= Limit\n}",
    "wrapper{; Count <= Limit;}",
    "Count <= Limit {Other}",
    "wrapper{Part; Count <= Limit; Other}",
])
def test_brace_wrapped_fragment_is_not_an_invariant(text: str) -> None:
    assert extract_invariants(text) == []


def test_independent_comparison_after_brace_wrapper_is_preserved() -> None:
    text = "wrapper{Part; Count <= Limit; Other}; Used <= Capacity"
    assert extract_invariants(text) == ["Used <= Capacity"]


def test_independent_comparison_before_brace_wrapper_is_preserved() -> None:
    text = "Used <= Capacity; wrapper{Count <= Limit; Other}"
    assert extract_invariants(text) == ["Used <= Capacity"]
