"""Optional min/max result types must survive the outer expression.

These are conditional uniform-width bitvector model contracts, not source ABI
or native C typing proofs. Ordinary collection needs no diagnostic envvars.
"""

import pytest

from core.smt_solver import BVProfile
from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility


def solve(text, width, reduce, enabled=True):
    return check_path_feasibility(
        [PathCondition(text, 0)], profile=BVProfile(width, True),
        reduce_constraints=reduce, use_call_summaries=enabled,
    )


@pytest.mark.parametrize("callee", ["min", "max", "MIN", "MAX"])
@pytest.mark.parametrize("width", [8, 32])
@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("predicate", ["nonnegative", "negative", "shift"])
def test_unsigned_minmax_result_preserves_converted_type(callee, width, reduce, predicate):
    high = 1 << (width - 1)
    second = high + 1 if callee.lower() == "min" else 1
    call = f"{callee}({hex(high)}, {hex(second)})"
    text, expected = {
        "nonnegative": (f"{call} >= 0", True),
        "negative": (f"{call} < 0", False),
        "shift": (f"({call} >> 1) == {hex(high >> 1)}", True),
    }[predicate]
    result = solve(text, width, reduce)
    assert result.feasible is expected, result
    assert result.summary_axioms == [f"summary: {call}"]


@pytest.mark.parametrize("callee", ["min", "max", "MIN", "MAX"])
@pytest.mark.parametrize("reduce", [False, True])
def test_signed_result_still_uses_signed_comparisons_and_shift(callee, reduce):
    # Both signed arguments keep the result signed; min and max return -1.
    result = solve(f"({callee}(-1, -1) >> 1) == -1", 8, reduce)
    assert result.feasible is True
    assert len(result.summary_axioms) == 1


@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("call,enabled", [
    ("max(0x80, 1)", False),
    ("max(0x80)", True),
    ("max(inner(), 1)", True),
    ("max(value / 2, 1)", True),
])
def test_disabled_or_unadmitted_summary_retains_opaque_result(call, enabled, reduce):
    result = solve(f"{call} < 0", 8, reduce, enabled)
    assert result.feasible is True
    assert not result.summary_axioms


@pytest.mark.parametrize("callee", ["min", "max", "MIN", "MAX"])
def test_unsigned_type_survives_arithmetic_on_result(callee):
    second = "0x81" if callee.lower() == "min" else "1"
    result = solve(f"{callee}(0x80, {second}) + 0 >= 0", 8, False)
    assert result.feasible is True, result
