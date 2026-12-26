"""Annotation metadata uses stored condition text without running models."""

from typing import SupportsIndex

import pytest

from core.audit.path_feasibility import extract_conditions_from_annotation


class HiddenTruth(str):
    def __bool__(self) -> bool:
        return False


class InjectedSplit(str):
    def __bool__(self) -> bool:
        return True

    def split(self, sep: str | None = None, maxsplit: SupportsIndex = -1) -> list[str]:
        return ["replacement"]


class RaisedTruth(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual condition truth called")


class HiddenGet(dict[str, str]):
    def get(self, key, default=None):
        return default


class ReplacedGet(dict[str, str]):
    def get(self, key, default=None):
        return "replacement"


class RaisedGet(dict[str, str]):
    def get(self, key, default=None):
        raise AssertionError("virtual metadata get called")


@pytest.mark.parametrize("cls", [HiddenTruth, InjectedSplit, RaisedTruth])
@pytest.mark.parametrize("text", ["", "first; second"])
def test_annotation_text_uses_stored_content(cls: type[str], text: str) -> None:
    conditions = extract_conditions_from_annotation({"path_conditions": cls(text)})
    assert [condition.text for condition in conditions] == (["first", "second"] if text else [])
    assert all(condition.source == "annotation" for condition in conditions)
    assert all(condition.negated is False for condition in conditions)


@pytest.mark.parametrize("cls", [HiddenGet, ReplacedGet, RaisedGet])
def test_annotation_mapping_reads_stored_text(cls: type[dict[str, str]]) -> None:
    conditions = extract_conditions_from_annotation(cls({"path_conditions": "first; second"}))
    assert [condition.text for condition in conditions] == ["first", "second"]


@pytest.mark.parametrize("text", ["", "first; second"])
def test_plain_annotation_metadata_is_preserved(text: str) -> None:
    conditions = extract_conditions_from_annotation({"path_conditions": text})
    assert [condition.text for condition in conditions] == (["first", "second"] if text else [])
