"""Re-homing must not destroy a mover squatting on another's new key.

``rehome_legacy_keys`` placed rows while still walking: when row A's
new-format key was currently occupied by row B — itself sitting under
a legacy spelling and due to move elsewhere — A's placement ran the
latest-wins overwrite against B before B's own re-home, so one of the
two rows vanished from the index even though both proper homes were
free. Collecting every move before any placement makes the walk
order irrelevant.
"""

from __future__ import annotations

from typing import Any

from core.coverage.journal import (
    ReviewJournalEntry,
    now_iso,
    rehome_legacy_keys,
)


def _entry(file: str, function: str, ts: str) -> ReviewJournalEntry:
    return ReviewJournalEntry(
        ts=ts,
        run_id="run-x",
        file=file,
        function=function,
        verdict="clean",
        source_hash="abc123",
    )


def _squatter_index(
    *, incoming_newer: bool,
) -> tuple[dict[str, Any], str, str]:
    ts_old, ts_new = now_iso(), now_iso()
    a = _entry("src/a.c", "fa", ts_new if incoming_newer else ts_old)
    b = _entry("src/b.c", "fb", ts_old if incoming_newer else ts_new)
    key_a, key_b = a.index_key, b.index_key
    # A sits under a legacy spelling; B squats on A's destination
    # (B's own legacy spelling happens to equal A's current key).
    index: dict[str, Any] = {"legacy:a": a.to_dict(), key_a: b.to_dict()}
    return index, key_a, key_b


def test_squatter_due_to_move_is_rehomed_not_overwritten() -> None:
    index, key_a, key_b = _squatter_index(incoming_newer=True)
    moved = rehome_legacy_keys(index)
    assert moved == 2
    assert set(index) == {key_a, key_b}
    assert index[key_a]["function"] == "fa"
    assert index[key_b]["function"] == "fb"


def test_mover_blocked_by_newer_squatter_still_lands() -> None:
    # The squatter is NEWER: pre-fix A was popped from its legacy key
    # without ever being placed (latest-wins refused the overwrite),
    # so A vanished while its proper home was free.
    index, key_a, key_b = _squatter_index(incoming_newer=False)
    moved = rehome_legacy_keys(index)
    assert moved == 2
    assert set(index) == {key_a, key_b}
    assert index[key_a]["function"] == "fa"
    assert index[key_b]["function"] == "fb"
