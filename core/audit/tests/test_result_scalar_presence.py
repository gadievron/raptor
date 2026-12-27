"""Optional scalar metadata presence follows stored values in result records."""

import pytest

from core.audit.condition_smt import (
    AuthBypassResult,
    IntegerNarrowingResult,
    LockDisciplineResult,
    ResourceLeakResult,
    SignedMismatchResult,
)

ResultType = (
    AuthBypassResult | IntegerNarrowingResult | LockDisciplineResult
    | ResourceLeakResult | SignedMismatchResult
)


class HiddenText(str):
    def __bool__(self) -> bool:
        return False


class InventedText(str):
    def __bool__(self) -> bool:
        return True


class RaisedText(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual text truth called")


class HiddenInteger(int):
    def __bool__(self) -> bool:
        return False


class InventedInteger(int):
    def __bool__(self) -> bool:
        return True


class RaisedInteger(int):
    def __bool__(self) -> bool:
        raise AssertionError("virtual integer truth called")


TEXT_FIELDS = [
    (SignedMismatchResult, "variable"),
    (AuthBypassResult, "guard_text"),
    (LockDisciplineResult, "lock_type"),
    (ResourceLeakResult, "alloc_var"),
    (ResourceLeakResult, "alloc_func"),
    (IntegerNarrowingResult, "source_type"),
    (IntegerNarrowingResult, "dest_type"),
]
INTEGER_FIELDS = [
    (AuthBypassResult, "early_return_line"),
    (LockDisciplineResult, "acquire_line"),
    (LockDisciplineResult, "return_line"),
    (ResourceLeakResult, "alloc_line"),
    (ResourceLeakResult, "return_line"),
    (IntegerNarrowingResult, "source_width"),
    (IntegerNarrowingResult, "dest_width"),
    (IntegerNarrowingResult, "assign_line"),
]


@pytest.mark.parametrize(("cls", "field_name"), TEXT_FIELDS)
@pytest.mark.parametrize("wrapper", [HiddenText, InventedText, RaisedText])
@pytest.mark.parametrize("text", ["", "stored"])
def test_text_presence_uses_stored_content(
    cls: type[ResultType], field_name: str, wrapper: type[str], text: str,
) -> None:
    value = wrapper(text)
    record = cls()
    setattr(record, field_name, value)
    result = record.to_dict()
    if text:
        assert result[field_name] is value
    else:
        assert field_name not in result


@pytest.mark.parametrize(("cls", "field_name"), INTEGER_FIELDS)
@pytest.mark.parametrize("wrapper", [HiddenInteger, InventedInteger, RaisedInteger])
@pytest.mark.parametrize("number", [0, 12])
def test_integer_presence_uses_stored_value(
    cls: type[ResultType], field_name: str, wrapper: type[int], number: int,
) -> None:
    value = wrapper(number)
    record = cls()
    setattr(record, field_name, value)
    result = record.to_dict()
    if number:
        assert result[field_name] is value
    else:
        assert field_name not in result
