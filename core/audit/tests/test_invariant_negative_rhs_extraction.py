"""Discovery retains right-hand signs already accepted by the expression reader."""

import pytest

from core.audit.invariant_smt import _parse_invariant, extract_invariants


@pytest.mark.parametrize("text", [
    "Count >= -1",
    "Count > -2",
    "Count <= -Limit",
    "Count <= -State->Limit",
    "Count <= -1 + Offset",
    "Count <= - 1",
    "Count <= -Limit+Offset",
])
def test_existing_signed_rhs_is_discovered_without_losing_its_sign(text: str) -> None:
    _parse_invariant(text)
    assert extract_invariants(text) == [text]


@pytest.mark.parametrize("text, expected", [
    ("the invariant Count >= -1 holds", "Count >= -1"),
    ("Count <= -Limit always", "Count <= -Limit"),
    ("the invariant:\nCount >= -1", "Count >= -1"),
])
def test_signed_rhs_retains_supported_prose(text: str, expected: str) -> None:
    assert extract_invariants(text) == [expected]


def test_negative_bound_is_not_dropped_from_multiple_statements() -> None:
    assert extract_invariants("Count >= -1; Used <= Capacity") == [
        "Count >= -1", "Used <= Capacity",
    ]


@pytest.mark.parametrize("text", ["Count <= --Limit", "Count <= +Limit"])
def test_unsupported_update_or_unary_plus_is_not_admitted(text: str) -> None:
    assert extract_invariants(text) == []
