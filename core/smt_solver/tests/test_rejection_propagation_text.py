"""Rejection propagation uses stored characters for anchors and cause text."""

import pytest

from core.smt_solver.rejection import Rejection, RejectionKind, propagate


KIND = RejectionKind.UNRECOGNIZED_OPERAND


def test_propagation_returns_plain_outer_anchor() -> None:
    class Outer(str):
        def __str__(self) -> str:
            raise RuntimeError("custom anchor conversion must not run")

    result = propagate(Outer("outer"), Rejection("inner", KIND, "bad", "hint"))
    assert type(result.text) is str
    assert result.text == "outer"
    assert result.detail == "bad (in: 'inner')"
    assert result.hint == "hint"
    assert result.kind is KIND


def test_propagation_uses_stored_inner_text_representation() -> None:
    class Inner(str):
        def __repr__(self) -> str:
            raise RuntimeError("custom cause representation must not run")

    result = propagate("outer", Rejection(Inner("inner"), KIND, "bad"))
    assert result.detail == "bad (in: 'inner')"


def test_propagation_bounds_stored_inner_text_length() -> None:
    class Inner(str):
        def __len__(self) -> int:
            return 0

    result = propagate("outer", Rejection(Inner("x" * 96), KIND, "bad"))
    assert result.detail == "bad (in: '" + "x" * 77 + "...')"


@pytest.mark.parametrize("detail,expected", [
    ("bad", "bad (in: 'inner')"),
    ("bad (in: 'first')", "bad (in: 'first')"),
])
def test_propagation_detects_existing_cause_in_stored_detail(detail: str, expected: str) -> None:
    class Detail(str):
        def __contains__(self, value: object) -> bool:
            return isinstance(value, str) and not str.__contains__(self, value)

    result = propagate("outer", Rejection("inner", KIND, Detail(detail)))
    assert type(result.detail) is str
    assert result.detail == expected
