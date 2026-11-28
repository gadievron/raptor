"""The exemplar-block ``max_bytes`` contract must hold for ONE entry.

Both render loops cap the block by dropping trailing entries, but the
single-entry fallback returned the block as-is: one oversized entry (a
~2000-char code fence plus summaries) escaped the budget by up to ~4x,
crowding the finding's own context out of the prompt. The fallback now
hard-caps the bytes with an explicit elision marker, closing an open
code fence at the cut so the marker stays visible.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from core.labeled_attempts import view
from core.labeled_attempts.view import (
    Oracle,
    OutcomeStatus,
    VerifiedOutcome,
    render_retrieved_exemplars,
    render_verified_exemplars,
)

_FINDING = {"id": "f-1"}


def _outcome() -> VerifiedOutcome:
    return VerifiedOutcome(
        finding_id="f-1",
        oracle=Oracle.SANDBOX,
        status=OutcomeStatus.VERIFIED,
        reproducible=True,
    )


def _exemplar(code_chars: int) -> SimpleNamespace:
    return SimpleNamespace(
        exemplar_id="ex-1",
        finding_summary="heap overflow in parser",
        tier="exploit",
        evidence="sanitizer report",
        environment="",
        distilled_summary="",
        exploit_code="x = 1  # payload line\n" * (code_chars // 22 + 1),
    )


def test_single_oversized_verified_entry_is_byte_capped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(view, "_render_one", lambda scored: "A" * 5000)
    block = render_verified_exemplars(
        _FINDING, [_outcome()], max_bytes=512,
    )
    assert block
    assert len(block.encode("utf-8")) <= 512
    assert "truncated to byte budget" in block


def test_single_oversized_retrieved_entry_is_byte_capped() -> None:
    block = render_retrieved_exemplars([_exemplar(2000)], max_bytes=512)
    assert block
    assert len(block.encode("utf-8")) <= 512
    assert "truncated to byte budget" in block
    # The cut landed inside the code fence; it must be re-closed so
    # the elision marker is not swallowed by an open fence.
    assert block.count(view._CODE_FENCE) % 2 == 0


def test_under_budget_block_is_untouched() -> None:
    block = render_verified_exemplars(_FINDING, [_outcome()])
    assert block
    assert "truncated to byte budget" not in block


def test_dropping_entries_still_preferred_over_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(view, "_render_one", lambda scored: "B" * 400)
    block = render_verified_exemplars(
        _FINDING, [_outcome(), _outcome(), _outcome()], max_bytes=700,
    )
    assert block
    assert len(block.encode("utf-8")) <= 700
    # One whole entry fits the budget, so no truncation marker.
    assert "B" * 400 in block
    assert "truncated to byte budget" not in block
