"""Prerequisite expansion must survive hostile pack shapes.

The bundle builder recursed on ``by_id[required]``: a prerequisite id
absent from the filtered pack (edition-filtered out, or simply unknown)
raised ``KeyError`` out of ``lookup``, and a prerequisite cycle
recursed forever — an entry joins the bundle only after its
prerequisites, so bundle membership alone never terminated the cycle.
The shipped pack has neither shape today; these tests pin the resolver
against packs that do.
"""

from __future__ import annotations

from core.language_reference.resolver import (
    ReferenceContext,
    ReferenceEntry,
    _lookup_cached,
)


def _entry(
    entry_id: str,
    prerequisites: tuple[str, ...] = (),
    editions: tuple[str, ...] = ("c11",),
) -> ReferenceEntry:
    return ReferenceEntry(
        entry_id=entry_id, version=1, language="c", editions=editions,
        title=f"title {entry_id}", topics=("topic",),
        summary="summary", rule="rule", conditions=("condition",),
        required_target_facts=(), citations=("cite",),
        prerequisites=prerequisites,
    )


def _resolve(pack: tuple[ReferenceEntry, ...], entry_id: str):
    return _lookup_cached(
        frozenset(), ReferenceContext("c", "c11"), entry_id, pack, "test",
    )


def test_prerequisite_cycle_terminates() -> None:
    pack = (_entry("a", prerequisites=("b",)),
            _entry("b", prerequisites=("a",)))
    answer = _resolve(pack, "a")
    assert answer.status == "answered"
    assert [e.entry_id for e in answer.entries] == ["b", "a"]


def test_self_prerequisite_terminates() -> None:
    answer = _resolve((_entry("a", prerequisites=("a",)),), "a")
    assert answer.status == "answered"
    assert [e.entry_id for e in answer.entries] == ["a"]


def test_unknown_prerequisite_id_is_skipped() -> None:
    answer = _resolve((_entry("a", prerequisites=("missing",)),), "a")
    assert answer.status == "answered"
    assert [e.entry_id for e in answer.entries] == ["a"]


def test_edition_filtered_prerequisite_is_skipped() -> None:
    # The prerequisite exists in the pack but not for this edition, so
    # the filtered view cannot carry it; the lookup still answers with
    # the applicable entry instead of crashing.
    pack = (_entry("a", prerequisites=("c99-only",)),
            _entry("c99-only", editions=("c99",)))
    answer = _resolve(pack, "a")
    assert answer.status == "answered"
    assert [e.entry_id for e in answer.entries] == ["a"]
