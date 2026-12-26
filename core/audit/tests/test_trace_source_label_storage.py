"""Trace source labels use stored string presence without changing fallback policy."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_flow_trace


class HiddenTruth(str):
    def __bool__(self) -> bool:
        return False


class InventedTruth(str):
    def __bool__(self) -> bool:
        return True


class RaisedTruth(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual source truth called")


@pytest.mark.parametrize("cls", [HiddenTruth, InventedTruth, RaisedTruth])
@pytest.mark.parametrize("text", ["", "stored source"])
@pytest.mark.parametrize("field_name", ["definition", "file"])
def test_source_label_uses_stored_text(cls: type[str], text: str, field_name: str) -> None:
    source = cls(text)
    step = {"path_conditions": ["stored condition"], field_name: source}
    result = _extract_conditions_from_flow_trace({"steps": [step]})
    assert len(result) == 1
    assert result[0].text == "stored condition"
    if text:
        assert result[0].source is source
    else:
        assert result[0].source == ""
        assert type(result[0].source) is str


@pytest.mark.parametrize("value", [None, 0])
@pytest.mark.parametrize("field_name", ["definition", "file"])
def test_existing_falsey_source_fallback_is_preserved(value: object, field_name: str) -> None:
    step = {"path_conditions": ["stored condition"], field_name: value}
    result = _extract_conditions_from_flow_trace({"steps": [step]})
    assert len(result) == 1
    assert result[0].source == ""
