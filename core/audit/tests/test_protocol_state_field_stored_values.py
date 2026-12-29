"""Learned field keys retain stored names rather than display representations."""

from enum import Enum

import pytest

from core.audit.protocol_state import _learned_state_fields


class FieldName(str, Enum):
    STATE = "State"
    PADDED = " State.Flags "
    EMPTY = ""


class DisplayName(str):
    def __str__(self) -> str:
        return "Other"


@pytest.mark.parametrize(("field", "expected"), [
    (FieldName.STATE, "State"),
    (FieldName.PADDED, "State.Flags"),
    (FieldName.EMPTY, None),
    (DisplayName("State"), "State"),
    (DisplayName(" State::Flags "), "State::Flags"),
    (DisplayName(""), None),
    (" State ", "State"),
    ("", None),
])
def test_field_lookup_uses_stored_name(field: str, expected: str | None) -> None:
    entry = {"field": field, "provenance": "study_receipt"}
    actual = _learned_state_fields({"state_fields": [entry]})
    if expected is None:
        assert actual == {}
    else:
        assert list(actual) == [expected]
        assert actual[expected] is entry
        assert entry["field"] is field
