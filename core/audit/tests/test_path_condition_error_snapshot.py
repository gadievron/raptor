"""Failed input processing returns an inconclusive result from one snapshot.

Every condition is invalid or iteration fails before any sweep/query call.
"""

from collections.abc import Iterator

import pytest

from core.audit.path_feasibility import PathCondition, check_path_feasibility


class FalseConditions(list[PathCondition]):
    def __bool__(self) -> bool:
        return False


class RaisingTruthConditions(list[PathCondition]):
    def __bool__(self) -> bool:
        raise RuntimeError("condition truth hook invoked")


class SingleReadConditions(list[PathCondition]):
    reads = 0

    def __iter__(self) -> Iterator[PathCondition]:
        self.reads += 1
        if self.reads > 1:
            raise RuntimeError("condition sequence read twice")
        return list.__iter__(self)


class ChangingConditions(list[PathCondition]):
    reads = 0

    def __iter__(self) -> Iterator[PathCondition]:
        self.reads += 1
        return list.__iter__(self) if self.reads == 1 else iter(())


class FailedConditions(list[PathCondition]):
    def __iter__(self) -> Iterator[PathCondition]:
        raise RuntimeError("condition sequence unavailable")


class BrokenDetailError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("exception formatting unavailable")


class BrokenDetailConditions(list[PathCondition]):
    def __iter__(self) -> Iterator[PathCondition]:
        raise BrokenDetailError()


@pytest.mark.parametrize("conditions_type", [
    FalseConditions, RaisingTruthConditions, SingleReadConditions, ChangingConditions, list,
])
def test_failed_condition_admission_retains_one_original_snapshot(
    conditions_type: type[list[PathCondition]],
) -> None:
    invalid = PathCondition("")
    rows = conditions_type([invalid])
    result = check_path_feasibility(rows)
    assert result.feasible is None
    assert "non-empty string" in result.error
    assert result.conditions == [invalid]
    assert result.conditions[0] is invalid
    assert result.conditions is not rows
    if isinstance(rows, (SingleReadConditions, ChangingConditions)):
        assert rows.reads == 1


def test_failed_sequence_iteration_is_an_inconclusive_error() -> None:
    result = check_path_feasibility(FailedConditions([PathCondition("")]))
    assert result.feasible is None
    assert result.conditions == []
    assert "condition sequence unavailable" in result.error


def test_unrenderable_iteration_error_does_not_replace_the_result() -> None:
    result = check_path_feasibility(BrokenDetailConditions([PathCondition("")]))
    assert result.feasible is None
    assert result.conditions == []
    assert "exception detail unavailable" in result.error
