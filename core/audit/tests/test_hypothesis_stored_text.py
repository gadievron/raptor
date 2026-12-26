"""Direct hypothesis extraction uses the same stored text for every scan."""

import pytest

from core.audit.path_feasibility import _extract_conditions_from_hypothesis


class HiddenLength(str):
    def __len__(self) -> int:
        return 0


class RaisedLength(str):
    def __len__(self) -> int:
        raise AssertionError("virtual hypothesis length called")


@pytest.mark.parametrize("text_type", [str, HiddenLength, RaisedLength])
@pytest.mark.parametrize("text,expected", [
    ("if (Count > 0) || Other", []),
    ("Count is positive or Other", []),
    ("if Count > 0", ["Count > 0"]),
    ("Ptr is non-null", ["Ptr != NULL"]),
])
def test_direct_hypothesis_extraction_uses_stored_characters(
    text_type: type[str], text: str, expected: list[str],
) -> None:
    conditions = _extract_conditions_from_hypothesis(text_type(text))
    assert [condition.text for condition in conditions] == expected
    assert all(condition.source == "hypothesis" for condition in conditions)
