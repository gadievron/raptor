"""Result reconstruction preserves the boolean field data contract."""

import pytest

from core.audit.condition_smt import (
    AuthBypassResult, IntegerNarrowingResult, LockDisciplineResult,
    ResourceLeakResult, SignedMismatchResult, _result_from_child,
)

CASES = [
    (SignedMismatchResult, "mismatch"),
    (AuthBypassResult, "applicable"),
    (AuthBypassResult, "bypass_found"),
    (LockDisciplineResult, "applicable"),
    (LockDisciplineResult, "violation_found"),
    (ResourceLeakResult, "applicable"),
    (ResourceLeakResult, "leak_found"),
    (IntegerNarrowingResult, "narrowing_found"),
]


@pytest.mark.parametrize("cls,field", CASES)
@pytest.mark.parametrize("value", ["not-a-boolean", 0, None])
def test_nonboolean_field_is_not_reconstructed(
    cls: type, field: str, value: object,
) -> None:
    assert _result_from_child(cls, {field: value}) is None


@pytest.mark.parametrize("cls,field", CASES)
@pytest.mark.parametrize("value", [False, True])
def test_boolean_field_is_preserved(cls: type, field: str, value: bool) -> None:
    result = _result_from_child(cls, {field: value})
    assert type(result) is cls
    assert getattr(result, field) is value


@pytest.mark.parametrize("cls", [
    SignedMismatchResult, AuthBypassResult, LockDisciplineResult,
    ResourceLeakResult, IntegerNarrowingResult,
])
def test_omitted_fields_keep_dataclass_defaults(cls: type) -> None:
    assert _result_from_child(cls, {}) == cls()


def test_unexpected_fields_remain_rejected() -> None:
    assert _result_from_child(SignedMismatchResult, {"unexpected": 1}) is None
