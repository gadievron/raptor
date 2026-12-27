"""Check-name metadata is reconstructed only from string lists."""

import pytest

from core.audit.condition_smt import AuthBypassResult, _result_from_child


@pytest.mark.parametrize("value", [None, "not-a-list", {}, 0, [None], [0], [{}]])
def test_invalid_check_names_are_not_reconstructed(value: object) -> None:
    assert _result_from_child(AuthBypassResult, {"bypassed_checks": value}) is None


@pytest.mark.parametrize("value", [[], ["check"], ["first", "second"]])
def test_string_lists_are_preserved(value: list[str]) -> None:
    result = _result_from_child(AuthBypassResult, {"bypassed_checks": value})
    assert isinstance(result, AuthBypassResult)
    assert result.bypassed_checks is value


def test_omitted_check_names_keep_factory_default() -> None:
    result = _result_from_child(AuthBypassResult, {})
    assert isinstance(result, AuthBypassResult)
    assert result.bypassed_checks == []
