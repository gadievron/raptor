"""ABI record resolution uses stored fields rather than virtual lookup views."""

from collections.abc import Iterator

import pytest

from core.smt_solver.integer_abi import INTEGER_ABIS, resolve_integer_abi


class _RecordView(dict[str, object]):
    def __init__(self, stored: dict[str, object], viewed: dict[str, object], *, raising: bool = False) -> None:
        super().__init__(stored)
        self.viewed = viewed
        self.raising = raising

    def __iter__(self) -> Iterator[str]:
        return iter(dict.keys(self))

    def __getitem__(self, key: str) -> object:
        if self.raising:
            raise RuntimeError("custom ABI field lookup must not run")
        return self.viewed[key]


@pytest.mark.parametrize("raising", [False, True])
def test_abi_resolution_uses_stored_record_fields(raising: bool) -> None:
    stored = INTEGER_ABIS["lp64"].record()
    viewed = INTEGER_ABIS["llp64"].record()
    result = resolve_integer_abi(_RecordView(stored, viewed, raising=raising))
    assert result is not None
    assert result.record() == stored


def test_invalid_stored_abi_source_cannot_be_hidden_by_lookup_view() -> None:
    valid = INTEGER_ABIS["lp64"].record()
    stored = dict(valid)
    stored["source"] = "unrecognized-origin"
    assert resolve_integer_abi(_RecordView(stored, valid)) is None
