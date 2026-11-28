"""Elapsed formatting must round, not truncate, at unit boundaries."""

from __future__ import annotations

import pytest

from core.reporting.formatting import format_elapsed


@pytest.mark.parametrize("seconds,expected", [
    (45, "45s"),
    (59.4, "59s"),
    # Truncation displayed 59.6s as "59s" while 60.0 jumped to "1m 0s";
    # rounding keeps the boundary monotone.
    (59.6, "1m 0s"),
    (60, "1m 0s"),
    (3599.7, "1h 0m"),
    (3600, "1h 0m"),
    (3721, "1h 2m"),
])
def test_boundary_rounding(seconds: float, expected: str) -> None:
    assert format_elapsed(seconds) == expected
