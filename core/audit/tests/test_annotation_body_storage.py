"""Annotation body admission preserves stored text before existing extraction."""

import pytest

from core.audit.path_feasibility import extract_conditions_from_annotation


class HiddenTruth(str):
    def __bool__(self) -> bool:
        return False


class InventedTruth(str):
    def __bool__(self) -> bool:
        return True


class RaisedTruth(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual body truth called")


@pytest.mark.parametrize("cls", [HiddenTruth, InventedTruth, RaisedTruth])
@pytest.mark.parametrize("body", ["", "if data_count > 17"])
def test_annotation_body_uses_stored_text(cls: type[str], body: str) -> None:
    conditions = extract_conditions_from_annotation({}, annotation_body=cls(body))
    assert [condition.text for condition in conditions] == (["data_count > 17"] if body else [])
    assert all(condition.source == "hypothesis" for condition in conditions)
    assert all(condition.negated is False for condition in conditions)
