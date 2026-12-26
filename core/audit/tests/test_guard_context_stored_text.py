"""Pure guard-parser callers read stored Boolean context and polarity."""

import pytest

from core.audit.condition_extraction import GuardCondition
from core.audit.condition_smt import (
    _boolean_structure_tractable,
    _constraints_for_guard as constraints_for_guard,
)


class HiddenContainment(str):
    def __contains__(self, value: object, /) -> bool:
        return False


class InventedContainment(str):
    def __contains__(self, value: object, /) -> bool:
        return True


class RaisedContainment(str):
    def __contains__(self, value: object, /) -> bool:
        raise AssertionError("virtual guard containment called")


@pytest.mark.parametrize("text_type", [str, HiddenContainment, InventedContainment, RaisedContainment])
@pytest.mark.parametrize("text,expected", [
    ("Count < 10", True),
    ("Count < 10 || Count > 20", False),
    ("Count < 10 ? Other : Tail", False),
    ("!(Count < 10)", False),
])
def test_boolean_context_gate_uses_stored_characters(text_type: type[str], text: str, expected: bool) -> None:
    assert _boolean_structure_tractable(text_type(text)) is expected


@pytest.mark.parametrize("text_type", [str, HiddenContainment, InventedContainment, RaisedContainment])
@pytest.mark.parametrize("polarity,expected_operator", [
    ("required", "<"), ("excluded", ">="), ("negated_guard", ">="),
])
def test_original_single_atom_polarity_uses_stored_context(
    text_type: type[str], polarity: str, expected_operator: str,
) -> None:
    condition = GuardCondition(text=text_type("Count < 10"), category="bounds",
                               polarity=polarity, line=1)
    constraints = constraints_for_guard(condition)
    assert constraints is not None
    assert [(item.variable, item.operator, item.bound_value) for item in constraints] == [
        ("Count", expected_operator, 10),
    ]
