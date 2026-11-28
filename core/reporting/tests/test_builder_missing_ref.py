"""A finding that missed the ref-minting contract must not kill reporting.

``occurrence_ref`` is minted by the adapters. The operator summary is
built best-effort (it catches snapshot validation failure), yet its
row builder indexed the field bare, so one finding without it crashed
the whole summary. It now fails toward an unresolvable empty ref.
``build_document`` stays loud by design: it serialises the context via
``snapshot_id``, whose validation refuses missing refs up front.
"""

from __future__ import annotations

import pytest

from core.reporting.builders import build_document
from core.reporting.document import ReportContext
from core.reporting.summary import build_operator_summary


def _context() -> ReportContext:
    return ReportContext(
        kind="scan",
        run_id="run-1",
        state="completed",
        findings=[{
            "rule_id": "rule-x",
            "file": "src/a.c",
            "status": "confirmed",
            # no occurrence_ref
        }],
    )


def test_summary_degrades_to_empty_ref() -> None:
    summary = build_operator_summary(_context())
    (row,) = summary.rows
    assert row["occurrence_ref"] == ""
    assert row["rule"] == "rule-x"


def test_document_build_still_validates_refs_loudly() -> None:
    with pytest.raises(ValueError, match="occurrence references"):
        build_document(_context())
