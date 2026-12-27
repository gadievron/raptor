"""Receipt identity retains complete apostrophe-separated operand tokens."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Used <= 1'234", "Used <= 1"),
    ("Used <= 0xA'BC", "Used <= 0xA"),
    ("1'234 <= Capacity", "234 <= Capacity"),
    ("0xA'BC <= Capacity", "BC <= Capacity"),
])
def test_attached_separator_cannot_lend_a_shorter_operand_receipt(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize(("statement", "invariant"), [
    ("'Used <= Capacity'", "Used <= Capacity"),
    ("the invariant 'Used <= Capacity' holds", "Used <= Capacity"),
    ("invariant: 'Used <= Capacity' (from spec)", "Used <= Capacity"),
    ("the invariant 'Used <= 1'234' holds", "Used <= 1'234"),
])
def test_ordinary_quoted_prose_retains_the_original_entry(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry


@pytest.mark.parametrize(("separated", "joined"), [
    ("Used <= 1 ' 234", "Used <= 1'234"),
    ("0xA ' BC <= Capacity", "0xA'BC <= Capacity"),
])
@pytest.mark.parametrize("separated_side", ["statement", "invariant"])
def test_spaced_apostrophe_tokens_do_not_become_attached_operands(
    separated: str, joined: str, separated_side: str,
) -> None:
    statement = separated if separated_side == "statement" else joined
    invariant = separated if separated_side == "invariant" else joined
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is None
