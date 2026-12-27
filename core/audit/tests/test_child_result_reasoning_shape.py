"""Pure result reconstruction preserves the declared reasoning text contract."""

import pytest

from core.audit.condition_smt import SignedMismatchResult, _result_from_child


@pytest.mark.parametrize("value", [None, False, 0, [], {}])
def test_invalid_reasoning_is_not_reconstructed(value: object) -> None:
    assert _result_from_child(SignedMismatchResult, {"reasoning": value}) is None


@pytest.mark.parametrize("value", ["", "explanation", "line one\nline two"])
def test_reasoning_text_is_preserved(value: str) -> None:
    result = _result_from_child(SignedMismatchResult, {"reasoning": value})
    assert isinstance(result, SignedMismatchResult)
    assert result.reasoning == value


def test_omitted_reasoning_retains_default() -> None:
    result = _result_from_child(SignedMismatchResult, {})
    assert isinstance(result, SignedMismatchResult)
    assert result.reasoning == ""
