"""Optional tags use stored string content rather than virtual truth testing."""

import pytest

from core.audit.condition_smt import _verdict_tuple_from_child


class HiddenTruth(str):
    def __bool__(self) -> bool:
        return False


class InventedTruth(str):
    def __bool__(self) -> bool:
        return True


class RaisedTruth(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual tag truth called")


@pytest.mark.parametrize("cls", [HiddenTruth, InventedTruth, RaisedTruth])
@pytest.mark.parametrize("text", ["", "stored-tag"])
def test_tag_presence_uses_stored_text(cls: type[str], text: str) -> None:
    tag = cls(text)
    result = _verdict_tuple_from_child([False, "stored explanation", None, tag])
    assert result is not None
    if text:
        assert result == (False, "stored explanation", None, tag)
        assert result[3] is tag
    else:
        assert result == (False, "stored explanation", None)
