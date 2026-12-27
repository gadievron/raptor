"""Finite signed64 overflow boundaries; mathematical integers are the oracle.

These are SMT bitvector API checks, without a C ABI or source-program claim.
"""
import operator

import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver import csem  # noqa: E402

MIN = -(2 ** 63)
MAX = 2 ** 63 - 1


@pytest.mark.parametrize("operation,left,right", [
    pytest.param("add", MAX, 0, id="add-max-zero"),
    pytest.param("add", MAX, 1, id="add-max-one-overflow"),
    pytest.param("add", MAX - 1, 1, id="add-adjacent-max-safe"),
    pytest.param("add", MIN, 0, id="add-min-zero"),
    pytest.param("add", MIN, -1, id="add-min-minus-one-overflow"),
    pytest.param("add", MIN + 1, -1, id="add-adjacent-min-safe"),
    pytest.param("add", MIN, MAX, id="add-opposite-extremes"),
    pytest.param("add", MAX, MAX, id="add-two-maxima-overflow"),
    pytest.param("add", MIN, MIN, id="add-two-minima-overflow"),
    pytest.param("add", 0, 0, id="add-zero-zero"),
    pytest.param("add", 1, -1, id="add-unit-cancellation"),
    pytest.param("add", 1, MAX, id="add-reversed-positive-overflow"),
    pytest.param("add", -1, MIN, id="add-reversed-negative-overflow"),
    pytest.param("sub", MAX, 0, id="sub-max-zero"),
    pytest.param("sub", MAX, -1, id="sub-max-minus-one-overflow"),
    pytest.param("sub", MAX - 1, -1, id="sub-adjacent-max-safe"),
    pytest.param("sub", MIN, 0, id="sub-min-zero"),
    pytest.param("sub", MIN, 1, id="sub-min-one-overflow"),
    pytest.param("sub", MIN + 1, 1, id="sub-adjacent-min-safe"),
    pytest.param("sub", 0, MIN, id="sub-negate-min-overflow"),
    pytest.param("sub", 0, MAX, id="sub-negate-max-safe"),
    pytest.param("sub", MAX, MIN, id="sub-extreme-positive-overflow"),
    pytest.param("sub", MIN, MAX, id="sub-extreme-negative-overflow"),
    pytest.param("sub", MIN, MIN, id="sub-min-cancellation"),
    pytest.param("sub", MAX, MAX, id="sub-max-cancellation"),
    pytest.param("sub", -1, MAX, id="sub-reaches-min-safe"),
    pytest.param("sub", -1, MIN, id="sub-reaches-max-safe"),
    pytest.param("sub", 0, 0, id="sub-zero-zero"),
])
def test_signed64_add_sub_overflow_matches_integer_range(operation, left, right):
    arithmetic = {"add": operator.add, "sub": operator.sub}[operation]
    predicate = {"add": csem.sadd_overflows, "sub": csem.ssub_overflows}[operation]
    mathematical_result = arithmetic(left, right)
    expected = not MIN <= mathematical_result <= MAX
    actual = z3.simplify(predicate(z3.BitVecVal(left, 64), z3.BitVecVal(right, 64)))
    assert z3.is_true(actual) or z3.is_false(actual), actual
    assert z3.is_true(actual) is expected, (operation, left, right, mathematical_result)
