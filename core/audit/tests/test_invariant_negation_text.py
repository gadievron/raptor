"""Negated comparison text retains the operands admitted by the parser."""

import pytest

from core.audit.invariant_smt import negate_comparison


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_negation_formats_stored_comparison_operands(behavior: str) -> None:
    class Comparison(str):
        def __getitem__(self, index: object) -> str:
            if behavior == "raise":
                raise RuntimeError("custom comparison slicing must not run")
            return "Other"

    assert negate_comparison(Comparison("Count <= Limit")) == "Count > Limit"
