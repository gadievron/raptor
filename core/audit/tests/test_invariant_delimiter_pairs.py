"""Mismatched groups cannot manufacture later independent comparisons."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    "wrapper(]; Count <= Limit",
    "wrapper[); Count <= Limit",
    "wrapper{); Count <= Limit",
    "wrapper([)]; Count <= Limit",
    "wrapper({)}; Count <= Limit",
    "wrapper[{]}; Count <= Limit",
])
def test_mismatched_group_does_not_restart_candidate_discovery(text: str) -> None:
    assert extract_invariants(text) == []
