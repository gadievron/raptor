"""Attached literal tokens are not ordinary invariant quote frames."""

import pytest

from core.audit.invariant_smt import extract_invariants


@pytest.mark.parametrize("text", [
    'L"Count < Limit"',
    'u"Count < Limit"',
    'U"Count < Limit"',
    'u8"Count < Limit"',
    '"Count < Limit"_tag',
    "'Count < Limit'_tag",
])
def test_attached_literal_frame_does_not_expose_a_comparison(text: str) -> None:
    assert extract_invariants(text) == []
