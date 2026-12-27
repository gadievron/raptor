"""Outer witness mappings in result records are independent snapshots."""

from collections.abc import Callable

import pytest

from core.audit.condition_smt import (
    AuthBypassResult,
    HypothesisDisproofResult,
    IntegerNarrowingResult,
    LockDisciplineResult,
    ResourceLeakResult,
)

Result = (
    AuthBypassResult | HypothesisDisproofResult | IntegerNarrowingResult
    | LockDisciplineResult | ResourceLeakResult
)


@pytest.mark.parametrize(
    "factory",
    [AuthBypassResult, HypothesisDisproofResult, IntegerNarrowingResult,
     LockDisciplineResult, ResourceLeakResult],
)
@pytest.mark.parametrize("direction", ["record", "result"])
def test_outer_mapping_is_independent(
    factory: Callable[[], Result], direction: str,
) -> None:
    result = factory()
    result.witness = {"Count": 1}
    record = result.to_dict()
    assert record["witness"] == {"Count": 1}
    if direction == "record":
        record["witness"].clear()
        assert result.witness == {"Count": 1}
        assert result.to_dict()["witness"] == {"Count": 1}
    else:
        result.witness.clear()
        assert record["witness"] == {"Count": 1}


@pytest.mark.parametrize(
    "factory",
    [AuthBypassResult, HypothesisDisproofResult, IntegerNarrowingResult,
     LockDisciplineResult, ResourceLeakResult],
)
def test_absent_mapping_remains_omitted(factory: Callable[[], Result]) -> None:
    assert "witness" not in factory().to_dict()
