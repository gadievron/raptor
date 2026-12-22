"""Explicit integer bit patterns wrap before numeral serialization."""

import pytest

from core.smt_solver import mk_val
from core.smt_solver.availability import z3


@pytest.mark.parametrize("value,expected", [
    (1 << 20000, 0),
    ((1 << 20000) + 37, 37),
    (-(1 << 20000), 0),
    (-(1 << 20000) - 37, 219),
    (-256, 0), (-255, 1), (-1, 255),
    (0, 0), (255, 255), (256, 0), (257, 1),
], ids=["large-positive-zero", "large-positive-low-bits",
        "large-negative-zero", "large-negative-low-bits",
        "negative-equal-width", "negative-neighbor", "minus-one",
        "zero", "maximum", "wrap-zero", "wrap-one"])
def test_modular_integer_value(value, expected):
    assert z3.simplify(mk_val(value, 8)).as_long() == expected
