"""Mixed-precision ``ts`` stamps must order on the instant they denote.

Rows written before ``now_iso`` gained microseconds carry
second-precision stamps. Raw lexicographic compare ordered the legacy
form AFTER every microsecond stamp inside the same second
(``"Z" > "."``), so a strictly older legacy row won every same-second
latest-wins election against a current row.
"""

from __future__ import annotations

import core.coverage.journal as journal_mod
from core.coverage.journal import ReviewJournalEntry


def _entry(ts: str, verdict: str = "clean") -> ReviewJournalEntry:
    return ReviewJournalEntry(
        ts=ts,
        run_id="run-x",
        file="src/a.c",
        function="fn",
        verdict=verdict,
        source_hash="abc123",
    )


def test_order_key_pads_legacy_second_precision() -> None:
    assert journal_mod._ts_order_key(
        "2026-01-01T00:00:01Z") == "2026-01-01T00:00:01.000000Z"


def test_order_key_passes_through_everything_else() -> None:
    micro = "2026-01-01T00:00:01.500000Z"
    assert journal_mod._ts_order_key(micro) == micro
    assert journal_mod._ts_order_key("") == ""
    assert journal_mod._ts_order_key("not a stamp") == "not a stamp"


def test_same_second_election_prefers_the_newer_microsecond_row() -> None:
    legacy = _entry("2026-01-01T00:00:01Z", verdict="clean")
    newer = _entry("2026-01-01T00:00:01.500000Z", verdict="vulnerable")
    for order in ([legacy, newer], [newer, legacy]):
        best = journal_mod._latest_collapse(order)
        assert best[newer.key].verdict == "vulnerable"


def test_later_second_legacy_row_still_wins() -> None:
    legacy_later = _entry("2026-01-01T00:00:02Z", verdict="vulnerable")
    micro_earlier = _entry(
        "2026-01-01T00:00:01.900000Z", verdict="clean")
    best = journal_mod._latest_collapse([legacy_later, micro_earlier])
    assert best[legacy_later.key].verdict == "vulnerable"
