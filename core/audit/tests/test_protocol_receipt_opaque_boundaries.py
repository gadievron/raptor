"""Opaque text cannot supply an independent comparison receipt."""

import pytest

from core.audit.protocol_state import _invariant_receipt


def _entry(statement: str) -> dict[str, object]:
    return {
        "statement": statement,
        "provenance": "study_receipt",
        "receipt": {"file": "notes.md", "quote": statement},
    }


@pytest.mark.parametrize("statement", [
    'Tag == "prefix; Count <= Limit; suffix"',
    "Tag == 'prefix; Count <= Limit; suffix'",
    'Tag == `prefix; Count <= Limit; suffix`',
    'Tag == value /* prefix; Count <= Limit; suffix */',
    'Tag == value // prefix; Count <= Limit; suffix',
    'Tag == `prefix;\nCount <= Limit;\nsuffix`',
    'Tag == value /* prefix;\nCount <= Limit;\nsuffix */',
    'Tag == R"tag(prefix; Count <= Limit; suffix)tag"',
    "Tag == L'unfinished; Count <= Limit",
    "Tag == u'unfinished; Count <= Limit",
    "Tag == U'unfinished; Count <= Limit",
    "Tag == u8'unfinished; Count <= Limit",
    "Tag == Base + L'unfinished; Count <= Limit",
    'Tag == "Count <= Limit"',
    "Tag == 'Count <= Limit'",
    'Tag == `Count <= Limit`',
    'R"tag(Count <= Limit)tag"',
])
def test_opaque_comparison_does_not_supply_an_independent_receipt(statement: str) -> None:
    assert _invariant_receipt({"invariants": [_entry(statement)]}, "Count <= Limit") is None


@pytest.mark.parametrize("statement", [
    'Tag == "prefix; Count <= Limit; suffix"; Used <= Capacity',
    'Used <= Capacity; Tag == "prefix; Count <= Limit; suffix"',
    "Count <= Limit follows L's rule; Used <= Capacity",
])
def test_independent_comparison_beside_opaque_or_possessive_text_keeps_its_entry(statement: str) -> None:
    entry = _entry(statement)
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry


@pytest.mark.parametrize(("statement", "invariant"), [
    ("Count <= Limit doesn't change", "Count <= Limit"),
    ("Count <= Limit isn't altered", "Count <= Limit"),
    ("Count <= Limit won't change", "Count <= Limit"),
    ("the invariant Count <= Limit can't fail", "Count <= Limit"),
    ("the invariant `Count <= L` holds", "Count <= L"),
    ("Count <= Limit follows L's rule", "Count <= Limit"),
    ("Tag == L';'; Count <= Limit", "Count <= Limit"),
])
def test_prose_frames_contractions_and_closed_characters_keep_the_entry(statement: str, invariant: str) -> None:
    entry = _entry(statement)
    assert _invariant_receipt({"invariants": [entry]}, invariant) is entry
