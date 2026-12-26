"""Loop source witnesses must retain defined preceding store conversions."""
import pytest
from core.audit.loop_bounds import _bind_loop_access, check_loop_bounds

CLAIM = "Potential out-of-bounds write at `a[i]`."


def source(element, value, parameter=False, strict=False):
    signature = "unsigned n" if parameter else "void"
    guard = "if(n>4)return;" if parameter else ""
    counter = "unsigned" if parameter else "int"
    bound = "n" if parameter else "4"
    operator = "<" if strict else "<="
    return f"void F({signature}){{{element} a[4];{guard}for({counter} i=0;i{operator}{bound};i++)a[i]={value};}}"


@pytest.mark.parametrize("parameter", [False, True])
@pytest.mark.parametrize("element,value", [("signed char", "128"), ("signed char", "-129"), ("short", "32768"), ("char", "128")])
def test_C_unmodeled_signed_store_conversion_cannot_justify_progression(element, value, parameter):
    code = source(element, value, parameter)
    result = check_loop_bounds(code, CLAIM, language="c", integer_abi="lp64")
    assert result["violation"] is None, result
    assert result["loop_bounds_status"] == "unavailable"
    assert "conversion" in result["reason"]


@pytest.mark.parametrize("parameter", [False, True])
@pytest.mark.parametrize("element,value", [("int", "0"), ("signed char", "127"), ("signed char", "-128"), ("short", "32767"), ("char", "127"), ("unsigned char", "256"), ("unsigned char", "-1")])
def test_defined_store_neighbors_keep_the_original_bounds_witness(element, value, parameter):
    result = check_loop_bounds(source(element, value, parameter), CLAIM, language="c", integer_abi="lp64")
    assert result["violation"] is True, result
    assert result["witness_index"] == 4


@pytest.mark.parametrize("element,value", [("int", "0"), ("signed char", "127"), ("unsigned char", "256")])
def test_defined_store_and_strict_exit_retains_safe_local_obligation(element, value):
    result = check_loop_bounds(source(element, value, strict=True), CLAIM, language="c", integer_abi="lp64")
    assert result["loop_bounds_status"] == "checked" and result["violation"] is False, result


def test_ordinary_Cpp_store_control_is_unchanged():
    result = check_loop_bounds(source("int", "0"), CLAIM, language="cpp", integer_abi="lp64")
    assert result["violation"] is True and result["witness_index"] == 4


def test_out_of_range_Cpp_store_is_not_reclassified_by_C_signal_policy():
    result = check_loop_bounds(source("signed char", "128"), CLAIM, language="cpp", integer_abi="lp64")
    assert result["violation"] is True, result


def test_nonliteral_store_refusal_is_preserved():
    access = _bind_loop_access(source("int", "i"), CLAIM, language="c", integer_abi="lp64")
    assert access.status == "unavailable"
