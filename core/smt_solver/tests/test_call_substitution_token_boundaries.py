"""Call substitution must preserve token boundaries in ordinary API queries."""

import pytest

from core.smt_solver import BVProfile
from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility
from packages.exploit_feasibility.smt_path import validate_path


@pytest.fixture(autouse=True)
def require_solver():
    pytest.importorskip("z3")


MALFORMED = ["abs(1)abs(2) == 0", "abs(1)0 == 0", "abs(1)Value == 0"]


@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("text", MALFORMED)
def test_public_consumer_rejects_merged_call_tokens_transactionally(text, reduce):
    result = validate_path([text], profile="int8", reduce_constraints=reduce)
    assert result["feasible"] is None, result
    assert result["unknown"] == [text]
    assert result["unknown_reasons"]
    assert result["anon_var_map"] == {}
    assert result["summary_axioms"] == []
    assert result["model"] == {}


@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("text", MALFORMED)
def test_disabled_summaries_cannot_admit_merged_call_tokens(text, reduce):
    result = check_path_feasibility(
        [PathCondition(text, 0)], profile=BVProfile(8, True),
        reduce_constraints=reduce, use_call_summaries=False,
    )
    assert result.feasible is None, result
    assert result.unknown == [text]
    assert result.unknown_reasons
    assert result.anon_var_map == {}
    assert result.summary_axioms == []
    assert result.model == {}


@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("expression,value,expected", [
    ("abs(1) + abs(2)", 3, True),
    ("abs(1) + abs(2)", 4, False),
    ("(abs(1) + 1) * (abs(2) + 1)", 6, True),
])
def test_valid_arithmetic_and_grouping_keep_separate_numeric_summaries(expression, value, expected, reduce):
    result = validate_path([f"{expression} == {value}"],
                           profile="int8", reduce_constraints=reduce)
    assert result["feasible"] is expected, result
    assert result["unknown"] == []
    assert list(result["anon_var_map"].values()) == ["abs(1)", "abs(2)"]
    assert result["summary_axioms"] == ["summary: abs(1)", "summary: abs(2)"]


@pytest.mark.parametrize("reduce", [False, True])
@pytest.mark.parametrize("call", ["probe()", "probe(inner())"])
def test_repeated_and_nested_opaque_calls_remain_independent(call, reduce):
    result = validate_path([f"{call} + 1 == 2", f"{call} + 2 == 4"],
                           profile="int8", reduce_constraints=reduce)
    assert result["feasible"] is True, result
    assert result["unknown"] == []
    assert list(result["anon_var_map"].values()) == [call, call]
    names = list(result["anon_var_map"])
    assert len(names) == len(set(names)) == 2
    assert [result["model"][name] for name in names] == [1, 2]
    assert result["summary_axioms"] == []


@pytest.mark.parametrize("reduce", [False, True])
def test_nested_summary_argument_keeps_its_documented_outer_result(reduce):
    result = validate_path(["abs(probe()) + 1 == 8"],
                           profile="int8", reduce_constraints=reduce)
    assert result["feasible"] is True, result
    assert result["unknown"] == []
    assert list(result["anon_var_map"].values()) == ["abs(probe())"]
    name, = result["anon_var_map"]
    assert result["model"][name] == 7
    assert result["summary_axioms"] == ["summary: abs(probe())"]
