"""Opaque data cannot mint comparisons through splitlines separators."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("separator", ["\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"])
@pytest.mark.parametrize("frame", ["backtick", "quoted", "comment"])
def test_opaque_line_separator_does_not_expose_inner_comparison(separator: str, frame: str) -> None:
    content = f"note{separator}Count < Limit{separator}tail"
    if frame == "backtick":
        text = f"`{content}`"
    elif frame == "quoted":
        text = f'"{content}"'
    else:
        text = f"/* {content} */"
    assert extract_invariants(text) == []


@pytest.mark.parametrize("separator", ["\n", "\r\n", "\u2028", "\x85"])
def test_genuine_line_separator_preserves_independent_comparisons(separator: str) -> None:
    assert extract_invariants(f"Count < Limit{separator}Size <= Capacity") == [
        "Count < Limit", "Size <= Capacity",
    ]
