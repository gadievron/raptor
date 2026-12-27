"""Text literal prefixes are not new invariant operand identifiers."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("prefix", ["L", "u", "U", "u8", "R", "u8R", "uR", "UR", "LR"])
def test_string_prefix_is_not_an_identifier_operand(prefix: str) -> None:
    assert extract_invariants(f'Count <= {prefix}"label"') == []


@pytest.mark.parametrize("prefix", ["L", "u", "U", "u8"])
def test_character_prefix_is_not_an_identifier_operand(prefix: str) -> None:
    assert extract_invariants(f"Count <= {prefix}'x'") == []


@pytest.mark.parametrize("text", [
    'Count <= Base + L"label"',
    'Count <= Base+u8R"tag(label)tag"',
])
def test_prefixed_literal_does_not_end_a_shortened_operand(text: str) -> None:
    assert extract_invariants(text) == []


@pytest.mark.parametrize("text, expected", [
    ("Count <= L", "Count <= L"),
    ("Count <= R holds", "Count <= R"),
    ('the invariant "Count <= L" holds', "Count <= L"),
    ("the invariant 'Count <= R' holds", "Count <= R"),
])
def test_plain_prefix_names_and_quoted_prose_remain_supported(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]
