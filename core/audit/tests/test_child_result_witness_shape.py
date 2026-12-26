"""Optional result witness values retain their mapping-or-null shape."""

import pytest

from core.audit.condition_smt import (
    AuthBypassResult, IntegerNarrowingResult, LockDisciplineResult,
    ResourceLeakResult, SignedMismatchResult, _result_from_child,
)

Result = (
    SignedMismatchResult | AuthBypassResult | LockDisciplineResult
    | ResourceLeakResult | IntegerNarrowingResult
)

RESULT_TYPES = [
    SignedMismatchResult, AuthBypassResult, LockDisciplineResult,
    ResourceLeakResult, IntegerNarrowingResult,
]


@pytest.mark.parametrize("cls", RESULT_TYPES)
@pytest.mark.parametrize("value", [[], "not-a-mapping", 0])
def test_nonmapping_witness_is_not_reconstructed(cls: type[Result], value: object) -> None:
    assert _result_from_child(cls, {"witness": value}) is None


@pytest.mark.parametrize("cls", RESULT_TYPES)
@pytest.mark.parametrize("value", [None, {}, {"Count": 1}])
def test_mapping_or_null_witness_is_preserved(cls: type[Result], value: object) -> None:
    result = _result_from_child(cls, {"witness": value})
    assert type(result) is cls
    assert result.witness is value
