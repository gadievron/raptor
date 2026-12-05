"""Known object storage must not depend on plain char arithmetic signedness."""

import pytest

from core.audit.arithmetic_operation import bind_arithmetic_operation
from core.audit import sweep


@pytest.fixture(autouse=True)
def dependencies():
    pytest.importorskip("z3")
    pytest.importorskip("tree_sitter_c")


def source(extra="char Extra", kind="unsigned", prefix="int Local=sizeof(Extra);"):
    return (f"{kind} Read({kind} Value,{kind} Step,{extra}){{{prefix}"
            "if(Value>0 && Step>0)return Value*Step;return 0;}")


@pytest.mark.parametrize("extra", ["char Extra", "const char Extra", "volatile char Extra",
                                   "signed char Extra", "unsigned char Extra"])
@pytest.mark.parametrize("language", ["c", "cpp"])
def test_sizeof_char_object_preserves_source_guard_credit(extra, language):
    if language == "cpp":
        pytest.importorskip("tree_sitter_cpp")
    result = bind_arithmetic_operation(source(extra), ["Value", "Step"], "*",
                                       language=language, integer_abi="ilp32")
    assert result.status == result.guard_status == "bound", result
    assert result.premises == ("Value > 0", "Step > 0")


@pytest.mark.parametrize("kind,maximum", [("unsigned", 4294967295), ("int", 2147483647)])
@pytest.mark.usefixtures("overflow_disproof_unit_worker")
def test_sizeof_char_prefix_does_not_hide_overflow_witnesses(kind, maximum):
    result = sweep._run_smt_verb_inner(
        file_path="record.c", function_name="Read", verb="check-overflow",
        source=source(kind=kind), hypothesis="integer overflow in `Value * Step`",
        integer_abi="ilp32")
    assert result.outcome == "confirmed", result.details
    assert result.details["witness_validated"] is True
    assert result.details["mathematical_result"] > maximum


def test_sizeof_char_prefix_keeps_array_bounds_witness():
    from core.audit.array_bounds import check_array_bounds

    result = check_array_bounds(
        "int Read(unsigned Index,unsigned char Extra){int Data[4]={0};"
        "int Local=sizeof(Extra);return Data[Index];}",
        "Data[Index]", language="c", integer_abi="ilp32")
    assert result["violation"] is True, result
    assert result["witness_index"] >= 4


def test_sizeof_char_prefix_preserves_safe_array_bounds():
    from core.audit.array_bounds import check_array_bounds

    result = check_array_bounds(
        "int Read(unsigned Index,unsigned char Extra){int Data[4]={0};"
        "int Local=sizeof(Extra);if(Index>=4)return 0;return Data[Index];}",
        "Data[Index]", language="c", integer_abi="ilp32")
    assert result["violation"] is False, result


def test_array_checker_keeps_its_plain_char_parameter_refusal():
    from core.audit.array_bounds import check_array_bounds

    # Known sizeof storage does not supply an arithmetic parameter type.
    result = check_array_bounds(
        "int Read(unsigned Index,char Extra){int Data[4]={0};"
        "int Local=sizeof(Extra);return Data[Index];}",
        "Data[Index]", language="c", integer_abi="ilp32")
    assert result["array_bounds_status"] == "unavailable", result
    assert result["violation"] is None
    assert result["reason"] == "plain builtin integer parameters required"


@pytest.mark.parametrize("extra", ["char *Extra", "_Bool Extra", "Widget Extra"])
def test_unknown_storage_does_not_get_signed_initializer_credit(extra):
    result = bind_arithmetic_operation(source(extra), ["Value", "Step"], "*",
                                       language="c", integer_abi="ilp32")
    assert result.guard_status == "unavailable", result


def test_plain_char_value_read_still_requires_signedness():
    result = bind_arithmetic_operation(
        source(prefix="int Local=Extra;"), ["Value", "Step"], "*",
        language="c", integer_abi="ilp32")
    assert result.guard_status == "unavailable", result
