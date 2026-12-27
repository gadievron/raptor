"""Receipt identity retains complete scope-qualified names and tokens."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    "Protocol::Used <= Capacity",
    "Protocol :: Used <= Capacity",
    "Used <= Capacity::Limit",
    "Used <= Capacity :: Limit",
])
def test_scope_qualified_fragment_does_not_receipt_an_unqualified_comparison(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
    assert _invariant_receipt({"invariants": [entry]}, statement) is entry


@pytest.mark.parametrize(("separated", "joined"), [
    ("Protocol : : Used <= Capacity", "Protocol::Used <= Capacity"),
    ("Used <= Capacity : : Limit", "Used <= Capacity::Limit"),
])
@pytest.mark.parametrize("separated_side", ["statement", "invariant"])
def test_separated_colons_do_not_become_a_scope_token(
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


@pytest.mark.parametrize("statement", [
    "invariant: Used <= Capacity",
    "protocol contract: Used <= Capacity (from spec)",
])
def test_single_colon_prose_label_retains_the_original_entry(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry
