"""Unevaluated cast storage does not require arithmetic char signedness."""

import pytest

from core.audit import sweep
from core.audit.arithmetic_operation import bind_arithmetic_operation
from core.audit.arithmetic_prefix import PrefixIntegerModel
from core.audit.condition_extraction import _get_parser
from core.audit.integer_abi import resolve_integer_abi


def size_domain(expression, language="c", abi="lp64", prelude=""):
    pytest.importorskip("tree_sitter_" + language)
    data = f"{prelude}int Read(void){{return sizeof({expression});}}".encode()
    root = _get_parser(language).parse(data).root_node
    assert not root.has_error
    pending, sizes = [root], []
    while pending:
        node = pending.pop()
        if node.type == "sizeof_expression":
            sizes.append(node)
        pending.extend(node.named_children)
    assert len(sizes) == 1
    model = PrefixIntegerModel(data, language, resolve_integer_abi(abi))
    return model.size_domain(sizes[0])


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression", ["(char)0", "(char)(1/0)", "(signed char)0",
                                        "(unsigned char)0", "(const char)0", "(volatile char)0"])
def test_cast_storage_is_known_without_evaluating_the_operand(language, expression):
    assert size_domain(expression, language) == (1, 1)


def test_cast_storage_uses_target_bytes():
    abi = dict(resolve_integer_abi("lp64").record(), name="wide-byte", char_bits=16)
    assert size_domain("(char)0", abi=abi) == (1, 1)
    assert size_domain("(long)0", abi=abi) == (4, 4)


@pytest.mark.parametrize("expression", ["(char*)0", "(_Bool)0"])
def test_unsupported_cast_storage_remains_unresolved(expression):
    assert size_domain(expression) == (0, None)


def test_declared_alias_storage_remains_unresolved():
    assert size_domain("(Alias)0", prelude="typedef char Alias;") == (0, None)


def test_cpp_boolean_cast_storage_remains_unresolved():
    assert size_domain("(bool)0", language="cpp") == (0, None)


@pytest.mark.parametrize("expression", ["(char*)0", "(char&)Value", "(char&&)Value"])
def test_cpp_pointer_and_reference_cast_storage_remains_unresolved(expression):
    assert size_domain(expression, language="cpp", prelude="char Value;") == (0, None)


@pytest.mark.parametrize("abi", [None, "unknown"])
def test_missing_or_unknown_abi_does_not_resolve_cast_storage(abi):
    assert size_domain("(char)0", abi=abi) == (0, None)


@pytest.mark.parametrize("kind", ["unsigned", "int"])
@pytest.mark.usefixtures("overflow_disproof_unit_worker")
def test_unevaluated_char_cast_prefix_preserves_overflow_witness(kind):
    pytest.importorskip("z3")
    pytest.importorskip("tree_sitter_c")
    source = (f"{kind} Read({kind} Value,{kind} Step){{int Local=sizeof((char)Value);"
              "if(Value>0 && Step>0)return Value*Step;return 0;}")
    result = sweep._run_smt_verb_inner(
        file_path="record.c", function_name="Read", verb="check-overflow",
        source=source, hypothesis="integer overflow in `Value * Step`", integer_abi="ilp32")
    assert result.outcome == "confirmed", result.details
    assert result.details["witness_validated"] is True
    assert result.details["mathematical_result"] > (4294967295 if kind == "unsigned" else 2147483647)


@pytest.mark.parametrize("kind", ["unsigned", "int"])
@pytest.mark.usefixtures("overflow_disproof_unit_worker")
def test_cast_size_prefix_preserves_safe_overflow_result(kind):
    pytest.importorskip("z3")
    pytest.importorskip("tree_sitter_c")
    source = (f"{kind} Read({kind} Value,{kind} Step){{int Local=sizeof((char)Value);"
              "if(Value>0 && Value<=10 && Step>0 && Step<=10)return Value*Step;return 0;}")
    result = sweep._run_smt_verb_inner(
        file_path="record.c", function_name="Read", verb="check-overflow",
        source=source, hypothesis="integer overflow in `Value * Step`", integer_abi="ilp32")
    assert result.outcome == "refuted", result.details
    assert result.details["witness_validated"] is False


def test_unevaluated_cast_operand_does_not_update_entry_value():
    pytest.importorskip("tree_sitter_c")
    source = ("unsigned Read(unsigned Value,unsigned Step){int Local=sizeof((char)(Value++));"
              "if(Value>0 && Step>0)return Value*Step;return 0;}")
    result = bind_arithmetic_operation(source, ["Value", "Step"], "*", language="c", integer_abi="ilp32")
    assert result.status == result.guard_status == "bound", result
    assert result.premises == ("Value > 0", "Step > 0")


def test_evaluated_char_cast_keeps_its_signedness_refusal():
    pytest.importorskip("tree_sitter_c")
    source = ("unsigned Read(unsigned Value,unsigned Step){int Local=(char)Value;"
              "if(Value>0 && Step>0)return Value*Step;return 0;}")
    result = bind_arithmetic_operation(source, ["Value", "Step"], "*", language="c", integer_abi="ilp32")
    assert result.guard_status == "unavailable", result
