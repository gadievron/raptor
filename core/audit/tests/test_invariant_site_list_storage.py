"""Aggregate invariant records serialize the list's stored site objects."""

from collections.abc import Iterator

import pytest

from core.audit.invariant_smt import InvariantPreservationResult, SiteResult


@pytest.mark.parametrize("mode", ["hide", "raise", "replace", "invent"])
def test_site_records_follow_stored_list(mode: str) -> None:
    calls: list[str] = []
    first = SiteResult(line=3, code="first", verdict="unknown", model={"Count": 1})
    second = SiteResult(line=7, code="second", verdict="unknown")
    other = SiteResult(line=99, code="other", verdict="unknown")

    class Sites(list[SiteResult]):
        def __iter__(self) -> Iterator[SiteResult]:
            calls.append("iter")
            if mode == "raise":
                raise RuntimeError("virtual site iteration must not run")
            return iter([other]) if mode in {"replace", "invent"} else iter(())

    stored = [] if mode == "invent" else [first, second]
    result = InvariantPreservationResult(
        outcome="inconclusive", invariant="Count > 0", sites=Sites(stored),
    )
    record = result.to_dict()
    expected_lines = [] if mode == "invent" else [3, 7]
    assert [site["line"] for site in record["sites"]] == expected_lines
    assert record["outcome"] == "inconclusive"
    assert record["invariant"] == "Count > 0"
    assert calls == []
    if expected_lines:
        assert [site["code"] for site in record["sites"]] == ["first", "second"]
        record["sites"][0]["model"]["Count"] = 2
        assert first.model == {"Count": 1}
