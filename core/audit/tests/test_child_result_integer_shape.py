"""Integer result metadata is reconstructed without implicit coercion."""

import pytest

from core.audit.condition_smt import (
    AuthBypassResult,
    IntegerNarrowingResult,
    LockDisciplineResult,
    ResourceLeakResult,
    _result_from_child,
)

ResultType = AuthBypassResult | IntegerNarrowingResult | LockDisciplineResult | ResourceLeakResult
CASES = [
    (AuthBypassResult, "early_return_line"),
    (LockDisciplineResult, "acquire_line"),
    (ResourceLeakResult, "alloc_line"),
    (IntegerNarrowingResult, "source_width"),
]


@pytest.mark.parametrize(("cls", "field_name"), CASES)
@pytest.mark.parametrize("value", [None, False, 1.0, "1", {}, []])
def test_invalid_integer_metadata_is_not_reconstructed(
    cls: type[ResultType], field_name: str, value: object,
) -> None:
    assert _result_from_child(cls, {field_name: value}) is None


@pytest.mark.parametrize(("cls", "field_name"), CASES)
@pytest.mark.parametrize("value", [0, -1, 12])
def test_integer_metadata_is_preserved(
    cls: type[ResultType], field_name: str, value: int,
) -> None:
    result = _result_from_child(cls, {field_name: value})
    assert isinstance(result, cls)
    assert getattr(result, field_name) == value
    assert type(getattr(result, field_name)) is int


@pytest.mark.parametrize(("cls", "field_name"), CASES)
def test_omitted_integer_metadata_retains_default(
    cls: type[ResultType], field_name: str,
) -> None:
    result = _result_from_child(cls, {})
    assert isinstance(result, cls)
    assert getattr(result, field_name) == 0
