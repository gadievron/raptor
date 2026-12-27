"""Invariant provenance must be the stored text label, not a coerced object."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("provenance", [True, 1, 1.5, ["llm_prior"], {"source": "study_receipt"}])
def test_nontext_provenance_does_not_supply_an_invariant_receipt(provenance: object) -> None:
    entry = {"statement": "Used <= Capacity", "provenance": provenance, "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize("provenance", [None, False, 0, "", "llm_prior"])
def test_absent_or_prior_provenance_remains_unreceipted(provenance: object) -> None:
    entry = {"statement": "Used <= Capacity", "provenance": provenance, "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


@pytest.mark.parametrize("provenance", ["study_receipt", "operator_annotation", "external_doc"])
def test_valid_text_labels_retain_the_original_entry(provenance: str) -> None:
    entry = {"statement": "Used <= Capacity", "provenance": provenance, "receipt": {"file": "notes.md"}}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry


@pytest.mark.parametrize("receipt", [None, False, {}, ""])
def test_receipt_presence_policy_is_unchanged(receipt: object) -> None:
    entry = {"statement": "Used <= Capacity", "provenance": "study_receipt", "receipt": receipt}
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None


def test_invalid_provenance_does_not_hide_a_later_valid_entry() -> None:
    invalid = {
        "statement": "Used <= Capacity", "provenance": {"source": "study_receipt"},
        "receipt": {"file": "invalid.md"},
    }
    valid = {
        "statement": "Used <= Capacity", "provenance": "study_receipt", "receipt": {"file": "notes.md"},
    }
    assert _invariant_receipt({"invariants": [invalid, valid]}, "Used <= Capacity") is valid
