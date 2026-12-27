"""Verdict reconstruction reads stored list entries without virtual dispatch."""

import pytest

from core.audit.condition_smt import _verdict_tuple_from_child


class HiddenLength(list[object]):
    def __len__(self) -> int:
        return 0


class RaisedLength(list[object]):
    def __len__(self) -> int:
        raise AssertionError("virtual length called")


class RaisedLookup(list[object]):
    def __getitem__(self, key):
        raise AssertionError("virtual lookup called")


class ReplacedLookup(list[object]):
    def __getitem__(self, key):
        return [False, "replacement", None, "replacement-tag"][key]


class RaisedIteration(list[object]):
    def __iter__(self):
        raise AssertionError("virtual iteration called")


@pytest.mark.parametrize("cls", [HiddenLength, RaisedLength, RaisedLookup, ReplacedLookup, RaisedIteration])
@pytest.mark.parametrize("tagged", [False, True])
def test_verdict_uses_stored_entries(cls: type[list[object]], tagged: bool) -> None:
    witness = {"stored": 1}
    values: list[object] = [True, "stored explanation", witness]
    if tagged:
        values.append("stored-tag")
    result = _verdict_tuple_from_child(cls(values))
    assert result is not None
    assert result == tuple(values)
    assert result[2] is witness


@pytest.mark.parametrize("values", [[], [True, "short"], [True, "long", None, "tag", "extra"]])
def test_stored_invalid_arity_is_rejected(values: list[object]) -> None:
    assert _verdict_tuple_from_child(RaisedLength(values)) is None
