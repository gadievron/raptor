"""Finite exact cast bit patterns, not C ABI or source-cast semantics.

The original4/8 exhaustive cases remain elsewhere. These cases add only
cross-width1/64 transitions through the existing public csem.cast API.
"""
import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver.csem import cast  # noqa: E402


@pytest.mark.parametrize("source_width,target_width", [
    pytest.param(1, 8, id="one-to-byte"),
    pytest.param(1, 64, id="one-to-wide"),
    pytest.param(8, 1, id="byte-to-one"),
    pytest.param(8, 64, id="byte-to-wide"),
    pytest.param(64, 1, id="wide-to-one"),
    pytest.param(64, 8, id="wide-to-byte"),
])
@pytest.mark.parametrize("source_signed", [False, True])
def test_cast_cross_width_boundaries_match_uniform_integer_oracle(source_width, target_width, source_signed):
    source_modulus = 2 ** source_width
    source_signbit = source_modulus // 2
    raw_values = sorted({0, 1, source_signbit - 1, source_signbit, source_modulus - 1})
    target_modulus = 2 ** target_width
    for raw in raw_values:
        integer = raw - source_modulus if source_signed and raw >= source_signbit else raw
        # One mathematical rule for every transition, with no branch selecting
        # extension, truncation or equal-width implementation behavior.
        expected = integer % target_modulus
        actual = z3.simplify(cast(z3.BitVecVal(raw, source_width), target_width,
                                  from_signed=source_signed))
        assert actual.size() == target_width
        assert actual.as_long() == expected, (source_width, target_width, source_signed, raw)
