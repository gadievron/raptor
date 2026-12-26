"""Invariant comparison entry points read stored text without conversion hooks."""

import pytest

from core.audit.invariant_smt import _ParseError, _parse_invariant


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_invariant_parser_reads_stored_comparison(behavior: str) -> None:
    class Invariant(str):
        def strip(self, chars: str | None = None, /) -> str:
            if behavior == "raise":
                raise RuntimeError("custom invariant strip must not run")
            return "Other == 0"

    assert _parse_invariant(Invariant("Count <= Limit")) == (("var", "Count"), "<=", ("var", "Limit"))


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_invariant_parse_error_uses_stored_text(behavior: str) -> None:
    class Invariant(str):
        def __repr__(self) -> str:
            if behavior == "raise":
                raise RuntimeError("custom invariant repr must not run")
            return "'Other == 0'"

    with pytest.raises(_ParseError) as caught:
        _parse_invariant(Invariant("Count"))
    assert str(caught.value) == "not a comparison: 'Count'"
