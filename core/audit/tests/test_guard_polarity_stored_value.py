"""Pure guard extraction uses stored polarity without virtual equality."""

import pytest

from core.audit.condition_extraction import GuardCondition
from core.audit.condition_smt import _constraints_for_guard as constraints_for_guard


class NeverEqual(str):
    def __eq__(self, other: object) -> bool:
        return False


class AlwaysEqual(str):
    def __eq__(self, other: object) -> bool:
        return True


class RaisedEquality(str):
    def __eq__(self, other: object) -> bool:
        raise AssertionError("virtual guard polarity equality called")


@pytest.mark.parametrize("text_type", [str, NeverEqual, AlwaysEqual, RaisedEquality])
@pytest.mark.parametrize("polarity,expected_operator", [
    ("required", "<"), ("excluded", ">="), ("negated_guard", ">="), ("unknown", "<"),
])
def test_stored_polarity_selects_original_operator_mapping(
    text_type: type[str], polarity: str, expected_operator: str,
) -> None:
    guard = GuardCondition(text="Count < 10", category="bounds",
                           polarity=text_type(polarity), line=1)
    constraints = constraints_for_guard(guard)
    assert constraints is not None
    assert [(row.variable, row.operator, row.bound_value) for row in constraints] == [
        ("Count", expected_operator, 10),
    ]


@pytest.mark.parametrize("text_type", [str, NeverEqual, AlwaysEqual, RaisedEquality])
@pytest.mark.parametrize("polarity", ["required", "excluded", "unknown"])
def test_disabled_polarity_handling_preserves_the_original_short_circuit(
    text_type: type[str], polarity: str,
) -> None:
    guard = GuardCondition(text="Count < 10", category="bounds",
                           polarity=text_type(polarity), line=1)
    constraints = constraints_for_guard(guard, respect_polarity=False)
    assert constraints is not None
    assert [(row.variable, row.operator, row.bound_value) for row in constraints] == [("Count", "<", 10)]


@pytest.mark.parametrize("text_type", [str, NeverEqual, AlwaysEqual, RaisedEquality])
@pytest.mark.parametrize("polarity", ["excluded", "negated_guard"])
def test_negative_multiatom_guard_remains_unmodeled(text_type: type[str], polarity: str) -> None:
    guard = GuardCondition(text="Count >= 0 && Count < 10", category="bounds",
                           polarity=text_type(polarity), line=1)
    assert constraints_for_guard(guard) is None
