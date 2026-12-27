"""Optional result status values retain their nullable-text shape."""

import pytest

from core.audit.condition_smt import IntegerNarrowingResult, _result_from_child


@pytest.mark.parametrize("value", [[], {}, 0, True])
def test_nontext_status_is_not_reconstructed(value: object) -> None:
    assert _result_from_child(IntegerNarrowingResult, {"solver_status": value}) is None


@pytest.mark.parametrize("value", [None, "", "unknown", "unmodeled"])
def test_nullable_text_status_is_preserved(value: str | None) -> None:
    result = _result_from_child(IntegerNarrowingResult, {"solver_status": value})
    assert isinstance(result, IntegerNarrowingResult)
    assert result.solver_status is value
