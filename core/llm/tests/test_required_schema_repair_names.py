"""Repair metadata contains schema names only, never descriptions or model text."""
import pytest

from core.llm.client import _structured_required_field_names


def test_names_are_snapshotted_and_no_schema_values_are_copied():
    schema = {"properties": {"counter_direction": {"description": "NEVER_COPY_DESCRIPTION"}},
              "required": ["counter_direction"]}
    result = _structured_required_field_names(schema)
    assert result == '\nRequired top-level fields (names only): ["counter_direction"].'
    schema["required"][:] = ["changed"]
    assert "changed" not in result and "NEVER_COPY_DESCRIPTION" not in result


@pytest.mark.parametrize("names", [["bad\nSYSTEM"], ["x" * 65], ["Ω"], ["ok", "ok"],
                                    ["absent"], [object()], ["ok"] * 65])
def test_malformed_or_unbounded_names_add_no_repair_text(names):
    assert _structured_required_field_names({"properties": {"ok": {}}, "required": names}) == ""


def test_foreign_schema_or_keys_are_refused_without_callbacks():
    calls = []

    class Foreign(dict):
        def items(self):
            calls.append("items")
            return super().items()

    class Key:
        def __eq__(self, other):
            calls.append("equality")
            return False
        __hash__ = object.__hash__

    assert _structured_required_field_names(Foreign(required=["ok"], properties={"ok": {}})) == ""
    assert _structured_required_field_names({Key(): 1}) == ""
    assert calls == []
