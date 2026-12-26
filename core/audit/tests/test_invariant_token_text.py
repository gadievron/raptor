"""Expression token admission and budgets use stored source characters."""

import pytest

from core.audit.invariant_expression import MAX_TEXT_CHARS, ParseError, parse_expr


class _FalseLengthText(str):
    def __len__(self) -> int:
        return 0


@pytest.mark.parametrize("behavior", ["space", "raise"])
def test_variable_tokens_use_stored_characters(behavior: str) -> None:
    class Source(str):
        def __getitem__(self, index: object) -> str:
            if behavior == "raise":
                raise RuntimeError("custom token lookup must not run")
            return " "

    assert parse_expr(Source("Count")) == ("var", "Count")


def test_variable_text_cannot_disappear_through_length_hook() -> None:
    assert parse_expr(_FalseLengthText("Count")) == ("var", "Count")


def test_text_budget_uses_stored_length() -> None:
    with pytest.raises(ParseError, match="text budget"):
        parse_expr(_FalseLengthText("X" * (MAX_TEXT_CHARS + 1)))


def test_plain_exact_text_budget_remains_supported() -> None:
    text = "X" * MAX_TEXT_CHARS
    assert parse_expr(text) == ("var", text)
