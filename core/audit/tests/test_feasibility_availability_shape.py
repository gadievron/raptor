"""Present availability metadata has a Boolean data contract."""

import pytest

from core.audit.path_feasibility import _feasibility_from_sweep
from core.audit.sweep import SweepResult


def _record(outcome: str, details: dict[str, object]) -> SweepResult:
    return SweepResult("smt", "record", "condition", outcome, details=details)


@pytest.mark.parametrize("value", [None, 0, "false", [], {}])
@pytest.mark.parametrize("feasible", [False, True])
@pytest.mark.parametrize("scoped", [False, True])
def test_present_nonboolean_availability_is_not_a_verdict(
    value: object, feasible: bool, scoped: bool,
) -> None:
    details: dict[str, object] = {"smt_available": value}
    if scoped:
        details.update(oracle_scope="supplied-predicates", feasible=feasible)
    record = _record("confirmed" if feasible else "refuted", details)
    result = _feasibility_from_sweep(record, [])
    assert result.feasible is None
    assert "smt_available" in result.error
    assert "expected a boolean" in result.error


@pytest.mark.parametrize("available", [False, True])
@pytest.mark.parametrize("feasible", [False, True])
@pytest.mark.parametrize("scoped", [False, True])
def test_boolean_availability_retains_original_result(
    available: bool, feasible: bool, scoped: bool,
) -> None:
    details: dict[str, object] = {"smt_available": available}
    if scoped:
        details.update(oracle_scope="supplied-predicates", feasible=feasible)
    result = _feasibility_from_sweep(
        _record("confirmed" if feasible else "refuted", details), [],
    )
    assert result.feasible is (feasible if available else None)
    assert result.error == ""


@pytest.mark.parametrize("feasible", [False, True])
@pytest.mark.parametrize("scoped", [False, True])
def test_absent_legacy_marker_keeps_existing_result(feasible: bool, scoped: bool) -> None:
    details: dict[str, object] = {}
    if scoped:
        details.update(oracle_scope="supplied-predicates", feasible=feasible)
    result = _feasibility_from_sweep(
        _record("confirmed" if feasible else "refuted", details), [],
    )
    assert result.feasible is feasible
    assert result.error == ""


def test_existing_operation_error_keeps_precedence() -> None:
    record = _record("confirmed", {"smt_available": "false"})
    record.errors = ["original error"]
    result = _feasibility_from_sweep(record, [])
    assert result.feasible is None
    assert result.error == "original error"
