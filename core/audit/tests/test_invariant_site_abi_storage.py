"""Site ABI metadata copies preserve the dictionary's stored fields."""

from collections.abc import Iterator

import pytest

from core.audit.invariant_smt import SiteResult


@pytest.mark.parametrize("raising", [False, True])
def test_abi_snapshot_uses_stored_dictionary_values(raising: bool) -> None:
    calls: list[str] = []

    class Metadata(dict[str, str | int]):
        def __iter__(self) -> Iterator[str]:
            return super().__iter__()

        def __getitem__(self, key: str) -> str | int:
            calls.append(key)
            if raising:
                raise RuntimeError("metadata lookup must not run")
            return 32 if key == "long_bits" else super().__getitem__(key)

    metadata = Metadata(name="lp64", long_bits=64)
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", integer_abi=metadata)
    record = result.to_dict()
    assert record["integer_abi"] == {"name": "lp64", "long_bits": 64}
    assert type(record["integer_abi"]) is dict
    assert calls == []
    record["integer_abi"]["long_bits"] = 16
    assert dict.__getitem__(metadata, "long_bits") == 64


def test_empty_abi_mapping_remains_present_and_independent() -> None:
    metadata: dict[str, int] = {}
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", integer_abi=metadata)
    record = result.to_dict()
    assert record["integer_abi"] == {}
    record["integer_abi"]["long_bits"] = 64
    assert metadata == {}
