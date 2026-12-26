"""Malformed metadata reports its location without invoking repr hooks."""

import pytest

from packages.exploit_feasibility.smt_path import _normalise_conditions


class BrokenRepresentation:
    def __repr__(self) -> str:
        raise RuntimeError("metadata representation callback invoked")


class BrokenDictionary(dict[str, object]):
    def __repr__(self) -> str:
        raise RuntimeError("metadata representation callback invoked")


@pytest.mark.parametrize("mode", [
    "dictionary-text", "dictionary-legacy", "dictionary-missing",
    "nested-text", "nested-legacy", "nested-missing",
])
def test_invalid_metadata_reports_value_error_without_representation(mode: str) -> None:
    values: dict[str, object] = {}
    if mode.endswith("text"):
        values["text"] = None
    elif mode.endswith("legacy"):
        values["condition"] = ""
    metadata: dict[str, object]
    if mode.startswith("dictionary"):
        metadata = BrokenDictionary(values)
    else:
        metadata = values
        metadata["unrelated"] = BrokenRepresentation()
    with pytest.raises(ValueError, match="condition dict at index 1 is missing 'text'") as caught:
        _normalise_conditions(["Value > 0", metadata])
    assert "legacy 'condition'" in str(caught.value)
