"""Finite total-SMT right-shift values; not C shift-definedness proof.

Counts at/above width deliberately exercise total bitvector values. C-language
validity and implementation-defined signed shifts are separate obligations.
"""
import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver.csem import ashr, lshr  # noqa: E402


@pytest.mark.parametrize("width", [8, 64])
@pytest.mark.parametrize("operation", ["ashr", "lshr"])
def test_public_right_shift_total_values_match_integer_boundary_oracle(width, operation):
    modulus = 2 ** width
    signbit = modulus // 2
    raw_values = [0, signbit - 1, signbit, modulus - 1]
    amounts = [0, 1, width - 1, width, width + 1]
    shift = {"ashr": ashr, "lshr": lshr}[operation]
    for raw in raw_values:
        negative = raw >= signbit
        integer = raw - modulus if operation == "ashr" and negative else raw
        for amount in amounts:
            # Saturation is decided first: no host shift/power by an invalid
            # amount is evaluated. The remaining denominator is bounded.
            if amount >= width:
                expected = modulus - 1 if operation == "ashr" and negative else 0
            else:
                expected = (integer // (2 ** amount)) % modulus
            actual = z3.simplify(shift(z3.BitVecVal(raw, width), z3.BitVecVal(amount, width)))
            assert actual.as_long() == expected, (operation, width, raw, amount)
