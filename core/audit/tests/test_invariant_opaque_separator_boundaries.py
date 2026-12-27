"""Separators inside opaque text cannot create a new invariant premise."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    'Tag == "prefix; Count <= Limit; suffix"',
    "Tag == 'prefix; Count <= Limit; suffix'",
    'Tag == `prefix; Count <= Limit; suffix`',
    'Tag == value /* prefix; Count <= Limit; suffix */',
    'Tag == value // prefix; Count <= Limit; suffix',
    'Tag == `prefix;\nCount <= Limit;\nsuffix`',
    'Tag == value /* prefix;\nCount <= Limit;\nsuffix */',
    'Tag == R"tag(prefix; Count <= Limit; suffix)tag"',
])
def test_opaque_separator_does_not_make_an_independent_invariant(text: str) -> None:
    assert extract_invariants(text) == []


def test_independent_statement_after_quoted_text_is_preserved() -> None:
    text = 'Tag == "prefix; Count <= Limit; suffix"; Used <= Capacity'
    assert extract_invariants(text) == ["Used <= Capacity"]


def test_independent_statement_before_quoted_text_is_preserved() -> None:
    text = 'Used <= Capacity; Tag == "prefix; Count <= Limit; suffix"'
    assert extract_invariants(text) == ["Used <= Capacity"]


@pytest.mark.parametrize("text", [
    "Count <= Limit doesn't change",
    "Count <= Limit isn't altered",
    "Count <= Limit won't change",
    "the invariant Count <= Limit can't fail",
    "the invariant `Count <= L` holds",
    "Count <= Limit follows L's rule",
])
def test_prose_apostrophes_and_quote_frames_remain_supported(text: str) -> None:
    expected = "Count <= L" if "Count <= L`" in text else "Count <= Limit"
    assert extract_invariants(text) == [expected]


def test_prefixed_character_separator_keeps_following_statement() -> None:
    text = "Tag == L';'; Count <= Limit"
    assert extract_invariants(text) == ["Count <= Limit"]


@pytest.mark.parametrize("text", [
    "Tag == L'unfinished; Count <= Limit",
    "Tag == u'unfinished; Count <= Limit",
    "Tag == U'unfinished; Count <= Limit",
    "Tag == u8'unfinished; Count <= Limit",
    "Tag == Base + L'unfinished; Count <= Limit",
])
def test_unfinished_rhs_prefixed_literal_does_not_restart_discovery(text: str) -> None:
    assert extract_invariants(text) == []


def test_prose_possessive_before_independent_statement_is_preserved() -> None:
    text = "Count <= Limit follows L's rule; Used <= Capacity"
    assert extract_invariants(text) == ["Count <= Limit", "Used <= Capacity"]
