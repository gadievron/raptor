"""Attached literal frames cannot lend their embedded comparison a receipt."""

import pytest

from core.audit.protocol_state import _invariant_receipt


@pytest.mark.parametrize("statement", [
    'L"Count < Limit"',
    'u"Count < Limit"',
    'U"Count < Limit"',
    'u8"Count < Limit"',
    '"Count < Limit"_tag',
    "'Count < Limit'_tag",
])
def test_attached_literal_frame_does_not_receipt_the_embedded_comparison(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Count < Limit") is None


@pytest.mark.parametrize("statement", [
    '"Count < Limit"',
    'the invariant "Count < Limit" holds',
    'invariant: "Count < Limit" (from spec)',
    "the invariant 'Count < Limit' holds",
])
def test_ordinary_literal_quote_prose_retains_the_original_entry(statement: str) -> None:
    entry = {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }
    assert _invariant_receipt({"invariants": [entry]}, "Count < Limit") is entry
