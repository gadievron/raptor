"""The existing conjunction grammar parses stored text and constant records."""

from collections import UserDict

import pytest

from core.audit.guard_integer_constraints import integer_conjunction


class HiddenLength(str):
    def __len__(self) -> int:
        return 0


class RaisedLength(str):
    def __len__(self) -> int:
        raise AssertionError("virtual parser length called")


class HiddenConstants(dict[str, str]):
    def __contains__(self, key: object) -> bool:
        return False


class RedirectedConstants(dict[str, str]):
    def __getitem__(self, key: str) -> str:
        return "999"


class RaisedConstants(dict[str, str]):
    def __contains__(self, key: object) -> bool:
        raise AssertionError("virtual constant lookup called")


class RedirectedLiteral(str):
    def removeprefix(self, prefix: str, /) -> str:
        return "999"


class RaisedLiteral(str):
    def removeprefix(self, prefix: str, /) -> str:
        raise AssertionError("virtual literal conversion called")


@pytest.mark.parametrize("text_type", [str, HiddenLength, RaisedLength])
@pytest.mark.parametrize("text,expected", [
    ("Count < 10", [("Count", "<", 10)]),
    ("(0x10 > Count) and (Count >= 0)", [("Count", "<", 16), ("Count", ">=", 0)]),
])
def test_conjunction_scan_uses_stored_text(
    text_type: type[str], text: str, expected: list[tuple[str, str, int]],
) -> None:
    assert integer_conjunction(text_type(text)) == expected


@pytest.mark.parametrize("mapping_type", [dict, HiddenConstants, RedirectedConstants, RaisedConstants])
@pytest.mark.parametrize("text", ["Count < LIMIT", "LIMIT > Count"])
def test_dictionary_constants_use_stored_entries(mapping_type: type[dict[str, str]], text: str) -> None:
    assert integer_conjunction(text, mapping_type({"LIMIT": "10"})) == [("Count", "<", 10)]


@pytest.mark.parametrize("literal_type", [str, RedirectedLiteral, RaisedLiteral, RaisedLength])
@pytest.mark.parametrize("literal", ["10", "-10"])
def test_constant_literal_conversion_uses_stored_characters(literal_type: type[str], literal: str) -> None:
    assert integer_conjunction("Count < LIMIT", {"LIMIT": literal_type(literal)}) == [
        ("Count", "<", int(literal)),
    ]


@pytest.mark.parametrize("literal_type", [str, RaisedLength])
def test_malformed_stored_literal_remains_unsupported(literal_type: type[str]) -> None:
    assert integer_conjunction("Count < LIMIT", {"LIMIT": literal_type("10U")}) is None


def test_existing_non_dictionary_mapping_support_is_preserved() -> None:
    assert integer_conjunction("Count < LIMIT", UserDict({"LIMIT": "10"})) == [("Count", "<", 10)]


def test_unsupported_arithmetic_is_not_shortened() -> None:
    assert integer_conjunction("Count < 10 + 1") is None
