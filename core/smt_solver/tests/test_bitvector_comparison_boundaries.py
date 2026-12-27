"""Finite accepted-input checks for public bitvector comparison routing.

Explicit width/signedness model only; no C promotions, source ABI, parser,
coercion or solver-SAT/source-proof claim. Original real Z3 seam only.
"""
import operator

import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver import ge, gt, le, lt, mk_val  # noqa: E402


@pytest.mark.parametrize("width", [1, 8, 64])
@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("relation", ["le", "lt", "ge", "gt"])
def test_public_comparisons_match_finite_integer_boundary_oracle(width, signed, relation):
    modulus = 2 ** width
    sign_boundary = modulus // 2
    raw_values = sorted({0, sign_boundary - 1, sign_boundary, modulus - 1})
    compare = {"le": le, "lt": lt, "ge": ge, "gt": gt}[relation]
    integer_compare = {"le": operator.le, "lt": operator.lt,
                       "ge": operator.ge, "gt": operator.gt}[relation]
    # Each raw pattern has an independently specified integer interpretation.
    interpreted = {raw: raw - modulus if signed and raw >= sign_boundary else raw
                   for raw in raw_values}
    for left in raw_values:
        for right in raw_values:
            expected = integer_compare(interpreted[left], interpreted[right])
            expression = compare(mk_val(left, width), mk_val(right, width), signed=signed)
            actual = z3.simplify(expression)
            assert z3.is_true(actual) or z3.is_false(actual)
            assert z3.is_true(actual) is expected, (relation, width, signed, left, right)
