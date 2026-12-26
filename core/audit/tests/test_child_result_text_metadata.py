"""Text metadata follows declared result fields without coercion."""

import pytest

from core.audit.condition_smt import (
    AuthBypassResult,
    IntegerNarrowingResult,
    LockDisciplineResult,
    ResourceLeakResult,
    SignedMismatchResult,
    _result_from_child,
)

ResultType = (
    AuthBypassResult | IntegerNarrowingResult | LockDisciplineResult
    | ResourceLeakResult | SignedMismatchResult
)
CASES = [
    (SignedMismatchResult, "variable"),
    (AuthBypassResult, "guard_text"),
    (LockDisciplineResult, "lock_type"),
    (ResourceLeakResult, "alloc_var"),
    (ResourceLeakResult, "alloc_func"),
    (IntegerNarrowingResult, "source_type"),
    (IntegerNarrowingResult, "dest_type"),
]


@pytest.mark.parametrize(("cls", "field_name"), CASES)
@pytest.mark.parametrize("value", [None, 0, False, [], {}])
def test_invalid_text_metadata_is_not_reconstructed(
    cls: type[ResultType], field_name: str, value: object,
) -> None:
    assert _result_from_child(cls, {field_name: value}) is None


@pytest.mark.parametrize(("cls", "field_name"), CASES)
@pytest.mark.parametrize("value", ["", "stored text", "line one\nline two"])
def test_text_metadata_is_preserved(
    cls: type[ResultType], field_name: str, value: str,
) -> None:
    result = _result_from_child(cls, {field_name: value})
    assert isinstance(result, cls)
    assert getattr(result, field_name) == value


@pytest.mark.parametrize(("cls", "field_name"), CASES)
def test_omitted_text_metadata_retains_default(
    cls: type[ResultType], field_name: str,
) -> None:
    result = _result_from_child(cls, {})
    assert isinstance(result, cls)
    assert getattr(result, field_name) == ""
