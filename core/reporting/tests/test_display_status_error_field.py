"""Display status must test the error VALUE, not field presence."""

from __future__ import annotations

from core.reporting.formatting import get_display_status


def test_explicit_null_error_is_not_an_error() -> None:
    # Serializers that emit the field unconditionally ship an explicit
    # null; presence alone must not display every such finding as
    # "Error (unknown)".
    status = get_display_status({"error": None, "status": "confirmed"})
    assert not status.startswith("Error")
    assert status == "Confirmed"


def test_real_error_still_reports() -> None:
    status = get_display_status({"error": "boom", "error_type": "timeout"})
    assert status == "Error (timeout)"
