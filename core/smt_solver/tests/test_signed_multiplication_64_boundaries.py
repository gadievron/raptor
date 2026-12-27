"""Finite signed64 overflow boundaries, not source-language definedness proof.

Width1 already has exhaustive coverage in test_operand_contracts; these cases
only add the missing explicit64 frame through the existing public csem API.
"""
import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver.csem import smul_overflows  # noqa: E402


@pytest.mark.parametrize("left,right", [
    pytest.param(-(2 ** 63), 0, id="minimum-times-zero"),
    pytest.param(2 ** 63 - 1, 0, id="maximum-times-zero"),
    pytest.param(-(2 ** 63), 1, id="minimum-times-one"),
    pytest.param(2 ** 63 - 1, 1, id="maximum-times-one"),
    pytest.param(-(2 ** 63), -1, id="minimum-times-minus-one"),
    pytest.param(-1, -(2 ** 63), id="minus-one-times-minimum"),
    pytest.param(2 ** 63 - 1, -1, id="maximum-times-minus-one"),
    pytest.param(-(2 ** 63), 2, id="minimum-times-two"),
    pytest.param(2 ** 63 - 1, 2, id="maximum-times-two"),
    pytest.param(-(2 ** 62), 2, id="negative-factor-two-last-safe"),
    pytest.param(-(2 ** 62) - 1, 2, id="negative-factor-two-first-overflow"),
    pytest.param(2 ** 62 - 1, 2, id="positive-factor-two-last-safe"),
    pytest.param(2 ** 62, 2, id="positive-factor-two-first-overflow"),
    pytest.param(-1, -1, id="minus-one-squared"),
    pytest.param(0, -1, id="zero-times-minus-one"),
])
def test_signed64_product_overflow_matches_unbounded_integer_oracle(left, right):
    low, high = -(2 ** 63), 2 ** 63 - 1
    assert low <= left <= high and low <= right <= high
    # Unbounded Python multiplication/range membership, no wrapped product,
    # bitvector-derived oracle, solver result, or copied native predicate.
    product = left * right
    expected = not low <= product <= high
    actual = z3.simplify(smul_overflows(z3.BitVecVal(left, 64), z3.BitVecVal(right, 64)))
    assert z3.is_true(actual) or z3.is_false(actual)
    assert z3.is_true(actual) is expected, (left, right, product)
