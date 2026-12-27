"""Numeric initializer and raw unsigned-return model regression controls."""

import pytest

from core.audit import condition_smt, sweep
from core.smt_solver import BV_C_INT32, BV_C_UINT32
from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def source(rhs, destination="unsigned char"):
    return f"void f(unsigned long long n) {{\n  {destination} x = {rhs};\n}}\n"


@pytest.mark.parametrize("rhs,destination,found", [
    ("n & 255ULL", "unsigned char", False),
    ("n & 127ULL", "signed char", False),
    ("n & 0ULL", "unsigned char", False),
    ("n", "unsigned char", True),
    ("n & 511ULL", "unsigned char", True),
    ("n | 255ULL", "unsigned char", True),
    ("n & 255ULL", "signed char", True),
    ("(n & 255ULL) + 1", "unsigned char", True),
])
def test_initializer_value_range(rhs, destination, found):
    result = condition_smt.check_integer_narrowing(source(rhs, destination),
                                                  function_name="f", language="c")
    assert result.narrowing_found is found


def test_safe_initializer_does_not_hide_later_conversion():
    code = source("n & 255ULL").replace("}\n", "  unsigned char y = n;\n}\n")
    result = condition_smt.check_integer_narrowing(code, function_name="f", language="c")
    assert result.narrowing_found and result.assign_line == 3


def test_original_sweep_consumer_does_not_confirm_safe_mask():
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="f",
                                     verb="check-integer-narrowing",
                                     source=source("n & 255ULL"), hypothesis="numeric conversion")
    assert result.outcome != "confirmed"


@pytest.mark.parametrize("callee", ["strlen", "wcslen"])
@pytest.mark.parametrize("bits", ["0x80000000", "0xffffffff", "127"])
def test_unsigned_size_result_raw_bits_remain_representable(callee, bits):
    result = check_path_feasibility([PathCondition(f"{callee}(s) == {bits}", 0)],
                                    profile=BV_C_INT32, reduce_constraints=False)
    assert result.smt_available and result.feasible is True, result.reasoning
    assert not result.unknown


@pytest.mark.parametrize("callee", ["strlen", "wcslen"])
def test_unsigned_frame_and_contradiction_controls(callee):
    positive = check_path_feasibility([PathCondition(f"{callee}(s) == 0xffffffff", 0)],
                                      profile=BV_C_UINT32, reduce_constraints=False)
    assert positive.feasible is True
    contradiction = check_path_feasibility([PathCondition("x == 1", 0), PathCondition("x == 2", 1)],
                                           profile=BV_C_INT32, reduce_constraints=False)
    assert contradiction.feasible is False


@pytest.mark.parametrize("callee", ["strlen", "wcslen"])
@pytest.mark.parametrize("text,expected", [
    ("{call} < 0", False),
    ("{call} >= 0", True),
    ("{call} > 0x7fffffff", True),
    ("{call} >> 31 == 1", True),
    ("({call} + 0) < 0", False),
])
def test_size_return_type_survives_expression_operations(callee, text, expected):
    condition = text.format(call=f"{callee}(s)")
    result = check_path_feasibility([PathCondition(condition, 0)],
                                    profile=BV_C_INT32, reduce_constraints=False)
    assert result.feasible is expected, result.reasoning
    assert result.summary_axioms == [f"summary: {callee}(s)"]


def test_opaque_calls_do_not_borrow_size_return_type():
    result = check_path_feasibility([PathCondition("project_size(s) < 0", 0)],
                                    profile=BV_C_INT32, reduce_constraints=False)
    assert result.feasible is True and result.summary_axioms == []


def test_disabling_call_models_disables_size_type_fact():
    result = check_path_feasibility([PathCondition("strlen(s) < 0", 0)],
                                    profile=BV_C_INT32, reduce_constraints=False,
                                    use_call_summaries=False)
    assert result.feasible is True and result.summary_axioms == []


@pytest.mark.parametrize("call", [
    'strlen("")', 'strlen(/* ) , */ "")', 'strlen("" /* trailing */)',
    'wcslen(L"")', 'wcslen(/* empty */ L"")',
])
@pytest.mark.parametrize("value,expected", [(0, True), (1, False), (-1, False)])
def test_complete_empty_literal_has_zero_size(call, value, expected):
    result = check_path_feasibility([PathCondition(f"{call} == {value}", 0)],
                                    profile=BV_C_INT32, reduce_constraints=False)
    assert result.feasible is expected, result.reasoning
    assert result.summary_axioms == [f"summary: {call}"]


def test_empty_argument_fact_is_also_disabled_with_call_models():
    result = check_path_feasibility([PathCondition('strlen("") == 1', 0)],
                                    profile=BV_C_INT32, reduce_constraints=False,
                                    use_call_summaries=False)
    assert result.feasible is True and result.summary_axioms == []
