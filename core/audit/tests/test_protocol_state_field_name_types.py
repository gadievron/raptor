"""Learned state names originate in text while keeping channel-local normalization."""

import pytest

from core.audit.protocol_state import _learned_state_fields


@pytest.mark.parametrize("field", [True, 42, 1.5, ["State"], {"name": "State"}])
def test_nontext_field_values_do_not_create_names(field: object) -> None:
    assert _learned_state_fields({"state_fields": [{"field": field, "provenance": "study_receipt"}]}) == {}


@pytest.mark.parametrize(("field", "expected"), [
    ("True", "True"), ("False", "False"), ("42", "42"), (" State ", "State"),
    ("State.Flags", "State.Flags"), ("State::Flags", "State::Flags"),
    ("field(int value)", "field(int value)"),
])
def test_actual_text_keeps_existing_normalization_and_entry(field: str, expected: str) -> None:
    entry = {"field": field, "provenance": "study_receipt"}
    out = _learned_state_fields({"state_fields": [entry]})
    assert out == {expected: entry}
    assert out[expected] is entry


@pytest.mark.parametrize("field", [None, False, 0, "", " \t "])
def test_absent_or_empty_field_names_remain_omitted(field: object) -> None:
    assert _learned_state_fields({"state_fields": [{"field": field}]}) == {}


def test_invalid_field_does_not_hide_a_later_valid_entry() -> None:
    invalid = {"field": True, "provenance": "study_receipt"}
    valid = {"field": " State ", "provenance": "study_receipt"}
    out = _learned_state_fields({"state_fields": [invalid, valid]})
    assert out == {"State": valid}
    assert out["State"] is valid
