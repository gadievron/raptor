"""Malformed completeness records cannot establish a feasibility verdict."""

import pytest

from core.audit.path_feasibility import PathCondition, _feasibility_from_sweep
from core.audit.sweep import SweepResult


@pytest.mark.parametrize("field_name", ["unknown", "unknown_reasons"])
@pytest.mark.parametrize("value", [None, False, 0, "", {}])
@pytest.mark.parametrize("supplied_scope", [False, True])
@pytest.mark.parametrize("feasible", [False, True])
def test_present_completeness_fields_must_be_arrays(
    field_name: str, value: object, supplied_scope: bool, feasible: bool,
) -> None:
    details: dict[str, object] = {field_name: value}
    if supplied_scope:
        details.update(oracle_scope="supplied-predicates", feasible=feasible)
    record = SweepResult("smt", "record", "condition", "confirmed" if feasible else "refuted",
                         details=details)
    conditions = [PathCondition("Count > 0")]
    result = _feasibility_from_sweep(record, conditions)
    assert result.feasible is None
    assert field_name in result.error
    assert "expected a list" in result.error
    assert result.conditions is conditions


@pytest.mark.parametrize("details", [{}, {"unknown": []}, {"unknown_reasons": []},
                                      {"unknown": [], "unknown_reasons": []}])
@pytest.mark.parametrize("feasible", [False, True])
def test_legacy_absence_and_valid_empty_arrays_retain_the_verdict(
    details: dict[str, object], feasible: bool,
) -> None:
    record = SweepResult("smt", "record", "condition", "confirmed" if feasible else "refuted",
                         details=details)
    result = _feasibility_from_sweep(record, [])
    assert result.feasible is feasible
    assert result.error == ""


@pytest.mark.parametrize("field_name", ["unknown", "unknown_reasons"])
@pytest.mark.parametrize("feasible", [False, True])
def test_nonempty_valid_arrays_keep_subset_verdict_policy(field_name: str, feasible: bool) -> None:
    details: dict[str, object] = {"oracle_scope": "supplied-predicates", "feasible": feasible,
                                 field_name: ["unencoded"] if field_name == "unknown" else [{}]}
    record = SweepResult("smt", "record", "condition", "inconclusive", details=details)
    result = _feasibility_from_sweep(record, [])
    assert result.feasible is (None if feasible else False)
    assert result.error == ""
