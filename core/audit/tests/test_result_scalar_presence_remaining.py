"""Remaining optional result metadata keeps stored scalar presence."""

from collections.abc import Callable

import pytest

from core.audit.condition_smt import (
    EarlyReleaseResult,
    HypothesisDisproofResult,
    LockDomainResult,
    NullPropagationResult,
    SmtSufficiencyResult,
)
from core.audit.tests.test_result_scalar_presence import (
    HiddenInteger,
    HiddenText,
    InventedInteger,
    InventedText,
    RaisedInteger,
    RaisedText,
)

ResultType = (
    EarlyReleaseResult | HypothesisDisproofResult | LockDomainResult
    | NullPropagationResult | SmtSufficiencyResult
)


def sufficiency_record() -> SmtSufficiencyResult:
    return SmtSufficiencyResult(guard_text="data-only")


TEXT_FIELDS = [
    (sufficiency_record, "error"),
    (sufficiency_record, "oracle"),
    (NullPropagationResult, "var_name"),
    (NullPropagationResult, "source_func"),
    (EarlyReleaseResult, "lock_type"),
    (EarlyReleaseResult, "variable"),
    (LockDomainResult, "field"),
    (LockDomainResult, "lock1"),
    (LockDomainResult, "lock2"),
    (HypothesisDisproofResult, "error"),
]
INTEGER_FIELDS = [
    (NullPropagationResult, "assign_line"),
    (NullPropagationResult, "deref_line"),
    (EarlyReleaseResult, "acquire_line"),
    (EarlyReleaseResult, "release_line"),
    (EarlyReleaseResult, "use_line"),
    (LockDomainResult, "access1_line"),
    (LockDomainResult, "access2_line"),
]


@pytest.mark.parametrize(("factory", "field_name"), TEXT_FIELDS)
@pytest.mark.parametrize("wrapper", [HiddenText, InventedText, RaisedText])
@pytest.mark.parametrize("text", ["", "stored"])
def test_remaining_text_presence_uses_stored_content(
    factory: Callable[[], ResultType], field_name: str, wrapper: type[str], text: str,
) -> None:
    value = wrapper(text)
    record = factory()
    setattr(record, field_name, value)
    result = record.to_dict()
    if text:
        assert result[field_name] is value
    else:
        assert field_name not in result


@pytest.mark.parametrize(("factory", "field_name"), INTEGER_FIELDS)
@pytest.mark.parametrize("wrapper", [HiddenInteger, InventedInteger, RaisedInteger])
@pytest.mark.parametrize("number", [0, 12])
def test_remaining_integer_presence_uses_stored_value(
    factory: Callable[[], ResultType], field_name: str, wrapper: type[int], number: int,
) -> None:
    value = wrapper(number)
    record = factory()
    setattr(record, field_name, value)
    result = record.to_dict()
    if number:
        assert result[field_name] is value
    else:
        assert field_name not in result
