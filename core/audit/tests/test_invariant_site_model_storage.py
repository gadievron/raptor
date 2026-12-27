"""Site model metadata copies preserve stored scalar entries."""

from collections.abc import Iterator

import pytest

from core.audit.invariant_smt import SiteResult


@pytest.mark.parametrize("raising", [False, True])
def test_model_snapshot_uses_stored_entries(raising: bool) -> None:
    calls: list[str] = []

    class Metadata(dict[str, int]):
        def __iter__(self) -> Iterator[str]:
            return super().__iter__()

        def __getitem__(self, key: str) -> int:
            calls.append(key)
            if raising:
                raise RuntimeError("metadata lookup must not run")
            return 2

    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", model=Metadata(Count=1))
    record = result.to_dict()
    assert record["model"] == {"Count": 1}
    assert type(record["model"]) is dict
    assert calls == []


@pytest.mark.parametrize("mode", ["hide", "raise", "invent"])
def test_model_presence_uses_stored_entries(mode: str) -> None:
    calls: list[str] = []

    class Metadata(dict[str, int]):
        def __bool__(self) -> bool:
            calls.append("bool")
            if mode == "raise":
                raise RuntimeError("metadata truth hook must not run")
            return mode == "invent"

    values = {} if mode == "invent" else {"Count": 1}
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", model=Metadata(values))
    record = result.to_dict()
    if mode == "invent":
        assert "model" not in record
    else:
        assert record["model"] == values
    assert calls == []
