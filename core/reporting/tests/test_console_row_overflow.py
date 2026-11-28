"""A row longer than the column spec must not kill the table render."""

from __future__ import annotations

from core.reporting.console import render_console_table


def test_overlong_row_cells_are_clamped_not_fatal() -> None:
    result = render_console_table(
        columns=["A", "B"],
        rows=[("1", "2", "orphan-cell"), ("3", "4")],
    )
    assert "1" in result and "4" in result
    # The extra cell has no column to land in and is dropped.
    assert "orphan-cell" not in result
