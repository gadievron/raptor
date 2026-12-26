"""C++ complete builtin masks retain their bounded assigned values.

Original parsed APIs and owned SMT fixture only; no C++ target is executed.
The fixture substitutes confinement. Results remain diagnostic, not source proofs.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(rhs, destination="unsigned char", parameter="int", before="", tail="", prefix=""):
    return prefix + f"void Read({parameter} n) {{\n{before}  {destination} out = {rhs};\n{tail}}}\n"


def query(source, language="cpp"):
    parser = _get_parser(language)
    assert parser is not None, "original grammar required"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("rhs", [
    "n bitand 255", "n & 255", "n bitand 0", "n bitand 127",
    "n bitand 255U", "n bitand 255ULL", "n bitand 255llU",
], ids=['row00', 'row01', 'row02', 'row03', 'row04', 'row05', 'row06'])
def test_complete_mask_fits_unsigned_byte(rhs):
    # Low eight bits are in [0,255], including -1 ->255 and 256 ->0.
    assert (-1 & 255) == 255 and (256 & 255) == 0
    result = query(code(rhs))
    assert result.narrowing_found is False, result.reasoning
    assert result.witness is None


@pytest.mark.parametrize("rhs,destination,input_value,mask,extra,assigned", [
    ("n bitand 511", "unsigned char", 511, 511, 0, 511),
    ("n & 511", "unsigned char", 511, 511, 0, 511),
    ("n bitand 255", "signed char", 255, 255, 0, 255),
    ("n bitand -1", "unsigned char", 256, -1, 0, 256),
    ("n bitand 255 | 256", "unsigned char", 0, 255, 256, 256),
    ("n", "unsigned char", 256, None, 0, 256),
], ids=['row00', 'row01', 'row02', 'row03', 'row04', 'row05'])
def test_values_outside_destination_keep_diagnostic(rhs, destination, input_value, mask, extra, assigned):
    actual = input_value if mask is None else (input_value & mask) | extra
    assert actual == assigned
    assert -2147483648 <= input_value <= 2147483647
    maximum = 127 if destination == "signed char" else 255
    assert assigned > maximum
    assert query(code(rhs, destination)).narrowing_found


def test_unbound_user_defined_suffix_gets_no_builtin_mask_credit():
    # Grammar admission alone does not establish a builtin integer literal.
    assert query(code("n bitand 255_tag")).narrowing_found


def test_zero_mask_does_not_hide_later_raw_conversion():
    result = query(code("n bitand 0", tail="  unsigned char later = n;\n"))
    assert result.narrowing_found and result.assign_line == 3


def test_existing_literal_cap_is_not_expanded():
    # 32768 fits unsigned short, but exceeds this projection's deliberate cap.
    for operator in ("&", "bitand"):
        assert query(code(f"n {operator} 32768", "unsigned short")).narrowing_found


@pytest.mark.parametrize("parameter,destination,before", [
    ("volatile int", "unsigned char", ""),
    ("const int", "unsigned char", ""),
    ("int", "volatile unsigned char", ""),
    ("int", "unsigned char", "  n += 1;\n"),
], ids=['row00', 'row01', 'row02', 'row03'])
def test_qualifier_and_effect_policy_matches_existing_punctuation(parameter, destination, before):
    # This spelling refinement inherits existing policy, not a new refusal rule.
    keyword = query(code("n bitand 255", destination, parameter, before))
    punctuation = query(code("n & 255", destination, parameter, before))
    assert keyword.narrowing_found == punctuation.narrowing_found


def test_c_punctuation_mask_stays_supported():
    assert not query(code("n & 255"), "c").narrowing_found


def test_c_operator_word_identifier_is_not_a_mask():
    source = code("n + bitand", prefix="int bitand;\n")
    assert query(source, "c").narrowing_found


def test_c_function_arguments_do_not_supply_return_width():
    source = code("bitand(n, 255)", prefix="int bitand(int, int);\n")
    # Existing extraction does not infer a call's return type from its argument.
    assert not query(source, "c").narrowing_found


@pytest.mark.parametrize("name", ["bitand255", "nbitand"], ids=['row00', 'row01'])
def test_identifier_prefixes_are_not_operator_tokens(name):
    assert query(code(f"n + {name}", prefix=f"int {name};\n")).narrowing_found


@pytest.mark.parametrize("rhs", ["n bitand 255 + 256", "n bitand (255 + 256)"], ids=['row00', 'row01'])
def test_complete_rhs_required(rhs):
    # Both legal expressions can produce 511 (e.g. n=511).
    assert query(code(rhs)).narrowing_found


@pytest.mark.parametrize("rhs,expected", [
    ("n bitand 255", "inconclusive"),
    ("n bitand 511", "confirmed"),
    ("n bitand 0", "inconclusive"),
    ("n", "confirmed"),
], ids=['row00', 'row01', 'row02', 'row03'])
def test_actual_sweep_retains_diagnostic_grade(rhs, expected):
    source = code(rhs)
    query(source)
    result = sweep._run_smt_verb_inner(file_path="numeric.cpp", function_name="Read", verb="check-integer-narrowing", source=source, hypothesis="numeric conversion")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
