"""Qualified integer symbols are not standalone Boolean connectives.

These are public host strings/maps in the unbounded mathematical-integer
bridge, not source-language identifiers, C conversions or reachability proofs.
"""

import pytest

from core.audit import condition_smt
from core.audit.condition_extraction import GuardCondition
from core.audit.guard_integer_constraints import integer_conjunction


def guard(text, polarity="required", constants=None):
    return GuardCondition(
        text=text, category="bounds", polarity=polarity, line=1,
        concrete_values={} if constants is None else constants,
    )


def atoms(constraints):
    return [(item.variable, item.operator, item.bound_value) for item in constraints]


@pytest.mark.parametrize(
    "name, polarity, expected_operator",
    [
        ("or.size", "required", "<"),
        ("ctx.or.size", "excluded", ">="),
        ("ctx.size.or", "negated_guard", ">="),
        ("not.size", "required", "<"),
        ("ctx.not.size", "excluded", ">="),
        ("ctx.size.not", "negated_guard", ">="),
        ("and.size", "required", "<"),
        ("ctx.and.size", "excluded", ">="),
        ("ctx.size.and", "negated_guard", ">="),
    ],
    ids=[
        "leading-or-required", "middle-or-excluded", "tail-or-negated",
        "leading-not-required", "middle-not-excluded", "tail-not-negated",
        "leading-and-required", "middle-and-excluded", "tail-and-negated",
    ],
)
def test_complete_qualified_atom_keeps_original_grammar_and_polarity(
    name, polarity, expected_operator,
):
    item = guard(f"{name} < 10", polarity)
    assert integer_conjunction(item.text) == [(name, "<", 10)]
    assert atoms(condition_smt._extract_bounds_constraints(item)) == [(name, "<", 10)]
    result = condition_smt._constraints_for_guard(item)
    assert result is not None
    assert atoms(result) == [(name, expected_operator, 10)]
    assert atoms(condition_smt._constraints_for_guard(item, respect_polarity=False)) == [
        (name, "<", 10),
    ]


def test_normal_name_constant_resolution_and_unsupported_expression_neighbor():
    item = guard("normal < limits.MAX", constants={"limits.MAX": "10"})
    assert integer_conjunction(item.text, item.concrete_values) == [("normal", "<", 10)]
    assert atoms(condition_smt._extract_bounds_constraints(item)) == [("normal", "<", 10)]
    assert atoms(condition_smt._constraints_for_guard(item)) == [("normal", "<", 10)]
    unsupported = guard("ctx.or.size + 1 < 10")
    assert integer_conjunction(unsupported.text) is None
    assert condition_smt._extract_bounds_constraints(unsupported) == []
    assert condition_smt._constraints_for_guard(unsupported) is None


@pytest.mark.parametrize(
    "text",
    ["or < 10", "not < 10", "and < 10", "size < 1 or size > 2", "!(size < 10)"],
    ids=["standalone-or", "standalone-not", "standalone-and", "disjunction", "logical-negation"],
)
def test_actual_connectives_and_unsupported_structure_still_refuse(text):
    item = guard(text)
    assert integer_conjunction(text) is None
    assert condition_smt._extract_bounds_constraints(item) == []
    assert condition_smt._constraints_for_guard(item) is None


@pytest.mark.parametrize("polarity", ["excluded", "negated_guard"], ids=["excluded", "negated"])
def test_multiatom_polarity_does_not_apply_invalid_demorgan_conjunction(polarity):
    text = "ctx.and.size >= 0 && ctx.and.size < 10"
    item = guard(text, polarity)
    assert integer_conjunction(text) == [("ctx.and.size", ">=", 0), ("ctx.and.size", "<", 10)]
    assert len(condition_smt._extract_bounds_constraints(item)) == 2
    assert condition_smt._constraints_for_guard(item) is None


@pytest.mark.usefixtures("owned_smt_subprocess")
@pytest.mark.parametrize(
    "name, first_text, polarity, second_text",
    [
        ("ctx.or.size", "ctx.or.size >= 10", "required", "ctx.or.size < 10"),
        ("ctx.and.size", "ctx.and.size < 10", "excluded", "ctx.and.size < 10"),
        ("ctx.size.not", "ctx.size.not >= 10", "negated_guard", "ctx.size.not >= 10"),
    ],
    ids=["required-qualified-contradiction", "excluded-qualified-contradiction", "negated-qualified-contradiction"],
)
def test_original_numeric_consumer_retains_qualified_symbol_contradiction(
    name, first_text, polarity, second_text,
):
    guards = [guard(first_text, polarity), guard(second_text)]
    # Call the original public numeric API before extraction assertions.
    result = condition_smt.check_path_feasibility(guards)
    assert result.feasible is False
    assert result.guard_count == 2
    assert result.oracle_scope == "integer-constraints"
    combined = [atom for item in guards for atom in atoms(condition_smt._constraints_for_guard(item))]
    assert {item[0] for item in combined} == {name}
    assert len(combined) == 2
