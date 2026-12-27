"""Discovery retains signed terms already admitted by the expression reader."""

import pytest

from core.audit.invariant_smt import _parse_invariant, extract_invariants


@pytest.mark.parametrize("text, expected", [
    ("Count + -Offset <= Limit", "Count + -Offset <= Limit"),
    ("Count+-Offset <= Limit", "Count+-Offset <= Limit"),
    ("Count - -Offset <= Limit", "Count - -Offset <= Limit"),
    ("Count-\t-Offset <= Limit", "Count- -Offset <= Limit"),
    ("Count <= Base + -Offset", "Count <= Base + -Offset"),
    ("Count <= Base+-Offset", "Count <= Base+-Offset"),
    ("Count <= Base - -Offset", "Count <= Base - -Offset"),
    ("Count <= Base-\t-Offset", "Count <= Base- -Offset"),
    ("-Count + -Offset <= Limit", "-Count + -Offset <= Limit"),
    ("Count <= -Base + -Offset", "Count <= -Base + -Offset"),
])
def test_existing_signed_chain_is_discovered_complete(text: str, expected: str) -> None:
    _parse_invariant(text)
    assert extract_invariants(text) == [expected]


def test_signed_chain_is_not_dropped_from_multiple_statements() -> None:
    assert extract_invariants("Count + -Offset <= Limit; Used <= Capacity") == [
        "Count + -Offset <= Limit", "Used <= Capacity",
    ]


@pytest.mark.parametrize("text, expected", [
    ("the invariant:\nCount + -Offset <= Limit", "Count + -Offset <= Limit"),
    ("the invariant:\nCount <= Base + -Offset", "Count <= Base + -Offset"),
])
def test_signed_chain_retains_supported_labels(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]


@pytest.mark.parametrize("text", [
    "Count--Offset <= Limit",
    "Count <= Base--Offset",
    "Count++Offset <= Limit",
    "Count <= Base++Offset",
    "Count + +Offset <= Limit",
    "Count <= Base + +Offset",
])
def test_update_tokens_and_unsupported_unary_plus_remain_declined(text: str) -> None:
    assert extract_invariants(text) == []
