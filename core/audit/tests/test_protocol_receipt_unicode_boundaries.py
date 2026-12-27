"""Receipt statement lookup retains complete Unicode identifier names."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    "PrefixéUsed <= Capacity",
    "Prefix漢Used <= Capacity",
    "Used <= CapacityéSuffix",
    "Used <= Capacity٢",
])
def test_unicode_word_continuation_does_not_match_another_comparison(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize(("statement", "invariant"), [
    ("PrefixéUsed <= Capacity", "PrefixéUsed <= Capacity"),
    ("invariant: Usedé <= Capacityé (contract)", "Usedé <= Capacityé"),
])
def test_complete_unicode_comparisons_retain_the_original_entry(statement: str, invariant: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry


@pytest.mark.parametrize("statement", ["Prefix_Used <= Capacity", "Used <= Capacity.member"])
def test_existing_ascii_and_member_suffix_boundaries_remain_unmatched(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
