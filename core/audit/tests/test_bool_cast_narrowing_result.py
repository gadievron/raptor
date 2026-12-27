"""Direct C Boolean casts supply 0/1, not unrestricted operand bits.

Uses the existing owned JSON/native SMT formula fixture, not a confinement
qualification. No source-program execution or task-only collection envvars.
"""

import pytest

from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def source(expression, destination="int", parameter="unsigned long long", prefix="", tail=""):
    return prefix + f"void f({parameter} wide) {{\n  {destination} small = {expression};\n{tail}}}\n"


def check(code, name="f"):
    parser = _get_parser("c")
    assert parser is not None, "required original C grammar unavailable"
    assert not parser.parse(code.encode()).root_node.has_error, code
    return condition_smt.check_integer_narrowing(code, function_name=name, language="c")


@pytest.mark.parametrize("expression", ["(_Bool)wide", "(_Bool) wide", "( _Bool )wide"])
@pytest.mark.parametrize("destination", ["int", "short", "unsigned char"])
def test_direct_bool_result_fits_the_integer_destination(expression, destination):
    result = check(source(expression, destination))
    assert not result.narrowing_found, result.reasoning
    assert result.witness is None


@pytest.mark.parametrize("parameter", ["long long", "unsigned long long"])
def test_boolean_value_range_is_independent_of_operand_signedness(parameter):
    result = check(source("(_Bool)wide", parameter=parameter))
    assert not result.narrowing_found, result.reasoning


@pytest.mark.parametrize("expression", ["wide", "(unsigned long long)wide", "(_Bool)wide + wide"])
def test_unrestricted_or_transformed_values_keep_their_diagnostic(expression):
    result = check(source(expression))
    assert result.narrowing_found, result.reasoning


def test_a_safe_boolean_result_does_not_hide_later_raw_conversion():
    result = check(source("(_Bool)wide", tail="  int later = wide;\n"))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 3


@pytest.mark.parametrize("local", [False, True])
def test_macro_changed_bool_does_not_receive_builtin_boolean_credit(local):
    code = source("(_Bool)wide", prefix="" if local else "#define _Bool unsigned long long\n")
    if local:
        code = code.replace("  int small", "#define _Bool unsigned long long\n  int small")
    # Unscoped mode characterizes the existing lexical diagnostic path;
    # named probes separately decline preceding changed builtin context.
    assert check(code, name=None).narrowing_found


def test_unrelated_macro_does_not_change_boolean_value_semantics():
    result = check(source("(_Bool)wide", prefix="#define UNUSED_FLAG 7\n"))
    assert not result.narrowing_found, result.reasoning


def test_macro_after_the_initializer_cannot_rewrite_an_earlier_cast():
    result = check(source("(_Bool)wide", tail="#define _Bool unsigned long long\n"))
    assert not result.narrowing_found, result.reasoning


def test_original_sweep_does_not_confirm_unrestricted_operand_loss_for_bool_result():
    result = sweep._run_smt_verb_inner(
        file_path="numeric.c", function_name="f", verb="check-integer-narrowing",
        source=source("(_Bool)wide"), hypothesis="numeric conversion",
    )
    assert result.outcome == "inconclusive", result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
