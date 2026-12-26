"""Explicit ABI selections freeze stored metadata without conversion hooks."""

import pytest

from core.audit.integer_abi import select_integer_abi
from core.smt_solver.integer_abi import INTEGER_ABIS


@pytest.mark.parametrize("raising", [False, True])
def test_named_selection_uses_stored_name_before_sentinel(raising: bool) -> None:
    class Selection(str):
        def __eq__(self, other: object) -> bool:
            if raising:
                raise RuntimeError("custom selection comparison must not run")
            return True

    result = select_integer_abi(Selection("lp64"))
    assert type(result) is str
    assert result == "lp64"


def test_named_selection_returns_plain_stored_text() -> None:
    class Selection(str):
        def __str__(self) -> str:
            return "unknown"

    result = select_integer_abi(Selection("lp64"))
    assert type(result) is str
    assert result == "lp64"


@pytest.mark.parametrize("raising", [False, True])
def test_record_selection_does_not_compare_to_string_sentinel(raising: bool) -> None:
    class Record(dict[str, object]):
        def __eq__(self, other: object) -> bool:
            if raising:
                raise RuntimeError("record/string comparison must not run")
            return True

    expected = INTEGER_ABIS["lp64"].record()
    result = select_integer_abi(Record(expected))
    assert type(result) is dict
    assert result == expected


def test_explicit_unknown_selection_remains_disabled() -> None:
    assert select_integer_abi("unknown") == "unknown"
