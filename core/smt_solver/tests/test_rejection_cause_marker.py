"""Cause annotations are distinguished from ordinary diagnostic text."""

import pytest

from core.smt_solver.config import BV_C_UINT8
from core.smt_solver.rejection import (
    Rejection, RejectionKind, parse_literal_value, propagate,
)

KIND = RejectionKind.UNRECOGNIZED_OPERAND


@pytest.mark.parametrize("detail", [
    "diagnostic mentions (in: but has no cause",
    "literal '(in: 'first')' was refused",
    "bad (in:)",
])
def test_marker_text_does_not_suppress_inner_cause(detail: str) -> None:
    result = propagate("outer", Rejection("inner", KIND, detail, "hint"))
    assert result.detail == detail + " (in: 'inner')"
    assert result.text == "outer"
    assert result.kind is KIND
    assert result.hint == "hint"


def test_literal_diagnostic_retains_marker_shaped_token_cause() -> None:
    inner = parse_literal_value("(in:", BV_C_UINT8)
    assert isinstance(inner, Rejection)
    result = propagate("outer", inner)
    assert result.detail == "token '(in:' is not a hex or decimal literal (in: '(in:')"
    assert result.text == "outer"


@pytest.mark.parametrize("inner", ["first", "a'b", "quote' and slash\\"])
def test_generated_cause_suffix_stays_idempotent(inner: str) -> None:
    first = propagate("middle", Rejection(inner, KIND, "bad", "hint"))
    second = propagate("outer", first)
    assert second.detail == first.detail
    assert second.text == "outer"
    assert second.hint == "hint"


@pytest.mark.parametrize("control", ["\n", "\r", "\x00"])
def test_raw_control_text_is_not_existing_cause(control: str) -> None:
    detail = "bad (in: 'first" + control + "second')"
    result = propagate("outer", Rejection("inner", KIND, detail))
    assert result.detail == detail + " (in: 'inner')"


def test_attached_marker_text_is_not_existing_cause() -> None:
    detail = "token(in: 'first')"
    result = propagate("outer", Rejection("inner", KIND, detail))
    assert result.detail == detail + " (in: 'inner')"


@pytest.mark.parametrize("inner", ["a\nb", "a\rb", "a\x00b"])
def test_escaped_control_cause_stays_idempotent(inner: str) -> None:
    first = propagate("middle", Rejection(inner, KIND, "bad"))
    second = propagate("outer", first)
    assert second.detail == first.detail


def test_cause_without_detail_prefix_stays_idempotent() -> None:
    first = propagate("middle", Rejection("inner", KIND))
    second = propagate("outer", first)
    assert second.detail == "(in: 'inner')"
