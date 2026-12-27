"""Optional diagnostic failures preserve managed unknown outcomes."""

import pytest

from core.smt_solver import path_feasibility as paths
from core.smt_solver.rejection import Rejection, RejectionKind
from core.smt_solver.session import query_budget, solver_reason_unknown

z3 = pytest.importorskip("z3")


def expired_result() -> paths.PathSMTResult:
    conditions = [paths.PathCondition(text, index) for index, text in enumerate(
        ("Value > 0", "Value < 3")
    )]
    with query_budget(0):
        return paths.check_path_feasibility(conditions, reduce_constraints=False)


@pytest.mark.parametrize("exception_type", [AttributeError, RuntimeError, z3.Z3Exception])
def test_optional_detail_failures_keep_each_unknown_condition(
    monkeypatch: pytest.MonkeyPatch, exception_type: type[Exception],
) -> None:
    def unavailable_detail(_solver: object) -> str:
        raise exception_type("optional detail unavailable")

    monkeypatch.setattr(paths, "solver_reason_unknown", unavailable_detail)
    result = expired_result()
    assert result.feasible is None and result.wp_complete is False
    assert result.unknown == ["Value > 0", "Value < 3"]
    assert [reason.text for reason in result.unknown_reasons] == result.unknown
    assert [reason.kind for reason in result.unknown_reasons] == [RejectionKind.SOLVER_TIMEOUT] * 2
    assert [reason.detail for reason in result.unknown_reasons] == ["", ""]


def test_successful_detail_reads_preserve_condition_order_and_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[object] = []

    def recorded_detail(solver: object) -> str:
        seen.append(solver)
        return solver_reason_unknown(solver)

    monkeypatch.setattr(paths, "solver_reason_unknown", recorded_detail)
    result = expired_result()
    assert result.feasible is None
    assert len(seen) == 2 and seen[0] is seen[1]
    assert [reason.text for reason in result.unknown_reasons] == ["Value > 0", "Value < 3"]
    assert [reason.detail for reason in result.unknown_reasons] == [
        "SMT reason_unknown: shared query budget exhausted (timeout)",
    ] * 2


def test_optional_detail_type_errors_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    def invalid_detail(_solver: object) -> str:
        raise TypeError("invalid detail call")

    monkeypatch.setattr(paths, "solver_reason_unknown", invalid_detail)
    with pytest.raises(TypeError, match="invalid detail call"):
        expired_result()


def test_rejection_construction_failures_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenRejection(Rejection):
        def __init__(self, _text: str, _kind: RejectionKind, _detail: str) -> None:
            raise RuntimeError("rejection construction failed")

    monkeypatch.setattr(paths, "Rejection", BrokenRejection)
    with pytest.raises(RuntimeError, match="rejection construction failed"):
        expired_result()
