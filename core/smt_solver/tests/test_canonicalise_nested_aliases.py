"""Nested aliases normalize as text without claiming downstream syntax."""

import pytest

from core.smt_solver.canonicalise import canonicalise


@pytest.mark.parametrize(
    "text, expected",
    [
        pytest.param("(x equals y) equals (1)", "(x == y) == (1)", id="nested-equals"),
        pytest.param("(x exceeds y) equals (1)", "(x > y) == (1)", id="nested-exceeds"),
        pytest.param("(x below y) equals (1)", "(x < y) == (1)", id="nested-below"),
        pytest.param("(x equals y) equals +1", "(x == y) == +1", id="unary-positive-rhs"),
        pytest.param("(x equals y) equals -1", "(x == y) == -1", id="unary-negative-rhs"),
        pytest.param("(x is equal to y) equals (1)", "(x == y) == (1)", id="long-equality-synonym"),
        pytest.param("(x is greater than y) equals (1)", "(x > y) == (1)", id="long-greater-synonym"),
        pytest.param("(x is less than y) equals (1)", "(x < y) == (1)", id="long-less-synonym"),
    ],
)
def test_nested_aliases_normalize_once_and_stay_stable(text, expected):
    once = canonicalise(text)
    assert once == expected
    assert canonicalise(once) == expected
