"""Literal rejection anchors preserve the enclosing expression's stored text."""

import pytest

from core.smt_solver.config import BVProfile
from core.smt_solver.rejection import Rejection, RejectionKind, parse_literal_value


@pytest.mark.parametrize("token,kind", [
    ("999", RejectionKind.LITERAL_OUT_OF_RANGE),
    ("012", RejectionKind.LITERAL_AMBIGUOUS),
    ("unknown", RejectionKind.UNRECOGNIZED_OPERAND),
])
@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_literal_rejection_uses_stored_outer_text(token: str, kind: RejectionKind, behavior: str) -> None:
    calls: list[str] = []

    class Outer(str):
        def __str__(self) -> str:
            calls.append("string")
            if behavior == "raise":
                raise RuntimeError("custom source conversion must not run")
            return "Count == 0"

    original = "Count == " + token
    result = parse_literal_value(token, BVProfile(8, False), outer_text=Outer(original))
    assert isinstance(result, Rejection)
    assert type(result.text) is str
    assert result.text == original
    assert result.kind is kind
    assert calls == []
