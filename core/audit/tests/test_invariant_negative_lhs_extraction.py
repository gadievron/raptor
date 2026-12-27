"""Discovery retains left-hand signs accepted by the expression reader."""

import pytest

from core.audit.invariant_smt import _parse_invariant, extract_invariants


@pytest.mark.parametrize("text", [
    "-1 <= Count",
    "-2 < Count",
    "-Count <= Limit",
    "-State->Count <= Limit",
    "-1 + Offset <= Limit",
    "- 1 <= Count",
    "-Count+Offset <= Limit",
])
def test_existing_signed_lhs_is_discovered_without_losing_its_sign(text: str) -> None:
    _parse_invariant(text)
    assert extract_invariants(text) == [text]


@pytest.mark.parametrize("text, expected", [
    ("the invariant: -Count <= Limit holds", "-Count <= Limit"),
    ("-1 <= Count always", "-1 <= Count"),
])
def test_signed_lhs_retains_supported_prose(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]


def test_negative_lhs_is_not_dropped_from_multiple_statements() -> None:
    assert extract_invariants("-1 <= Count; Used <= Capacity") == [
        "-1 <= Count", "Used <= Capacity",
    ]


@pytest.mark.parametrize("text", ["--Count <= Limit", "+Count <= Limit"])
def test_unsupported_lhs_update_or_unary_plus_is_not_admitted(text: str) -> None:
    assert extract_invariants(text) == []
