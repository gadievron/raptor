"""A receipt for a larger expression cannot support only its comparison suffix."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("operator", ["+", "-", "*", "/", "%", "&", "|", "^", "<=", ">=", "==", "!="])
@pytest.mark.parametrize("side", ["left", "right"])
def test_operator_continuation_does_not_receipt_a_smaller_comparison(operator: str, side: str) -> None:
    statement = (
        f"Margin {operator} Used <= Capacity" if side == "left"
        else f"Used <= Capacity {operator} Margin"
    )
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize("bullet", ["+", "-", "*"])
def test_leading_list_marker_does_not_change_the_comparison(bullet: str) -> None:
    statement = f"{bullet} Used <= Capacity"
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
