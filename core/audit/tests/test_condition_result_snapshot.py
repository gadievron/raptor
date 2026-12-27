"""Scalar condition-result records are independent data snapshots."""

from collections.abc import Callable

import pytest

from core.audit.condition_smt import (
    PathFeasibilityResult,
    SignedMismatchResult,
    SmtSufficiencyResult,
)

Result = SmtSufficiencyResult | PathFeasibilityResult | SignedMismatchResult


@pytest.mark.parametrize(
    "factory,field",
    [
        (lambda: SmtSufficiencyResult("guard", concrete_values={"label": "original"}), "concrete_values"),
        (lambda: SmtSufficiencyResult("guard", witness={"Count": 1}), "witness"),
        (lambda: PathFeasibilityResult(witness={"Count": 1}), "witness"),
        (lambda: SignedMismatchResult(witness={"Count": 1}), "witness"),
    ],
    ids=["sufficiency-values", "sufficiency-witness", "path-witness", "mismatch-witness"],
)
@pytest.mark.parametrize("direction", ["record", "result"])
def test_mapping_snapshot_is_independent(
    factory: Callable[[], Result], field: str, direction: str,
) -> None:
    result = factory()
    mapping = getattr(result, field)
    expected = mapping.copy()
    record = result.to_dict()
    assert record[field] == expected
    if direction == "record":
        record[field].clear()
        assert mapping == expected
        assert result.to_dict()[field] == expected
    else:
        mapping.clear()
        assert record[field] == expected


@pytest.mark.parametrize(
    "factory",
    [lambda: SmtSufficiencyResult("guard"), PathFeasibilityResult, SignedMismatchResult],
    ids=["sufficiency", "path", "mismatch"],
)
def test_empty_mappings_remain_omitted(factory: Callable[[], Result]) -> None:
    record = factory().to_dict()
    assert "witness" not in record
    assert "concrete_values" not in record
