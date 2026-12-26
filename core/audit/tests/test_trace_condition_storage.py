"""Trace metadata reads stored conditions without invoking models."""

from collections.abc import Iterator

import pytest

from core.audit.path_feasibility import PathCondition, _extract_conditions_from_flow_trace


class HiddenStrip(str):
    def strip(self, chars: str | None = None) -> str:
        return ""


class InventedStrip(str):
    def strip(self, chars: str | None = None) -> str:
        return "invented"


class RaisedStrip(str):
    def strip(self, chars: str | None = None) -> str:
        raise AssertionError("virtual strip called")


class HiddenIteration(list[object]):
    def __iter__(self) -> Iterator[object]:
        return iter([])


class ReplacedIteration(list[object]):
    def __iter__(self) -> Iterator[object]:
        return iter(["replacement"])


class RaisedIteration(list[object]):
    def __iter__(self) -> Iterator[object]:
        raise AssertionError("virtual iteration called")


class HiddenGet(dict[str, object]):
    def get(self, key, default=None):
        return default


class ReplacedGet(dict[str, object]):
    def get(self, key, default=None):
        if key == "text":
            return "replacement"
        if key == "negated":
            return False
        return default


class RaisedGet(dict[str, object]):
    def get(self, key, default=None):
        raise AssertionError("virtual mapping get called")


@pytest.mark.parametrize("cls", [HiddenStrip, InventedStrip, RaisedStrip])
@pytest.mark.parametrize("text", ["  ", "stored condition"])
def test_condition_admission_uses_stored_text(cls: type[str], text: str) -> None:
    value = cls(text)
    condition = PathCondition(value)
    if text.strip():
        assert condition.to_smt_condition() is value
    else:
        with pytest.raises(ValueError, match="non-empty"):
            condition.to_smt_condition()


@pytest.mark.parametrize("cls", [HiddenIteration, ReplacedIteration, RaisedIteration])
@pytest.mark.parametrize("level", ["conditions", "steps"])
def test_trace_collection_reads_stored_entries(cls: type[list[object]], level: str) -> None:
    trace = (
        {"path_conditions": cls(["stored condition"])} if level == "conditions"
        else {"steps": cls([{"path_conditions": ["stored condition"]}])}
    )
    conditions = _extract_conditions_from_flow_trace(trace)
    assert [condition.text for condition in conditions] == ["stored condition"]


@pytest.mark.parametrize("cls", [HiddenIteration, ReplacedIteration, RaisedIteration])
def test_invalid_stored_cell_is_not_dropped(cls: type[list[object]]) -> None:
    trace = {"path_conditions": cls(["stored condition", {"text": None}])}
    with pytest.raises(ValueError):
        _extract_conditions_from_flow_trace(trace)


@pytest.mark.parametrize("cls", [HiddenGet, ReplacedGet, RaisedGet])
@pytest.mark.parametrize("level", ["trace", "step", "cell"])
def test_trace_mapping_reads_stored_fields(cls: type[dict[str, object]], level: str) -> None:
    cell: dict[str, object] = {"text": "stored condition", "negated": True}
    step: dict[str, object] = {"path_conditions": [cell], "definition": "stored source"}
    trace: dict[str, object] = {"steps": [step]}
    if level == "cell":
        step["path_conditions"] = [cls(cell)]
    elif level == "step":
        trace["steps"] = [cls(step)]
    else:
        trace = cls(trace)
    conditions = _extract_conditions_from_flow_trace(trace)
    assert len(conditions) == 1
    assert conditions[0].text == "stored condition"
    assert conditions[0].negated is True
    assert conditions[0].source == "stored source"
