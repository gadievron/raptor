"""Unsigned common-frame remainder diagnostics, not source ABI/SAT proofs.

Uses the original real JSON/SMT owned fixture with confinement substitution.
Unsafe/unadmitted width leads are not promoted to expression/source witnesses.
"""
from fractions import Fraction
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="short", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,expression,destination,divisor", [
    ("short", "n % 256U", "unsigned char", 256),
    ("int", "n % 256U", "unsigned char", 256),
    ("short", "n % 256u", "unsigned char", 256),
    ("int", "n % 256u", "unsigned char", 256),
    ("short", "n % 128U", "signed char", 128),
    ("int", "n % 128U", "signed char", 128),
    ("short", "n % 1U", "unsigned char", 1),
    ("int", "n % 1U", "unsigned char", 1),
    ("signed short int", "n % 256U", "unsigned char", 256),
    ("const int", "n % 256U", "unsigned char", 256),
    ("int", "n % 32767U", "unsigned short", 32767),
    ("short", "n % 256U", "volatile unsigned char", 256),
])
def test_original_api_unsigned32_remainder_bound_fits(parameter, expression, destination, divisor, language):
    low, high = (-128, 127) if destination == "signed char" else (0, 65535) if destination == "unsigned short" else (0, 255)
    assert low <= 0 <= divisor - 1 <= high
    # Independent unsigned32 conversion and nonnegative remainder replay;
    # this illustrates the model bound, not an exhaustive source execution.
    inputs = [-32768, -2, -1, 0, 1, 255, 256, 32767] if "short" in parameter else [-2147483648, -2, -1, 0, 256, 2147483647]
    for value in inputs:
        converted = value & 0xffffffff
        remainder = converted - divisor * (converted // divisor)
        assert 0 <= remainder < divisor and low <= remainder <= high
    result = query(code(expression, parameter, destination), language)
    assert result.narrowing_found is False and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,divisor,destination,value,expected", [
    ("short", 257, "unsigned char", -2, 256),
    ("int", 257, "unsigned char", 256, 256),
    ("short", 256, "signed char", -1, 255),
    ("int", 129, "signed char", 128, 128),
])
def test_unsigned_frame_result_outside_destination_keeps_warning(parameter, divisor, destination, value, expected, language):
    source_low, source_high = (-32768, 32767) if parameter == "short" else (-2147483648, 2147483647)
    assert source_low <= value <= source_high
    converted = value & 0xffffffff
    remainder = converted - divisor * (converted // divisor)
    assert remainder == expected
    low, high = (0, 255) if destination == "unsigned char" else (-128, 127)
    assert not low <= remainder <= high
    # No claim that the original width diagnostic's returned witness is
    # this model witness; the new clause adds no SAT/witness authority.
    assert query(code(f"n % {divisor}U", parameter, destination), language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,expression", [
    ("short", "n % 256"), ("int", "n % 256"),
    ("long", "n % 256U"), ("long long", "n % 256U"),
])
def test_signed_common_frames_keep_negative_remainder_warning(parameter, expression, language):
    # Under the existing diagnostic LP64 frame, long64 represents uint32,
    # so long % unsigned-int stays signed64. C truncates division toward0.
    quotient = int(Fraction(-1, 256))
    remainder = -1 - quotient * 256
    assert quotient == 0 and remainder == -1 and remainder < 0
    assert query(code(expression, parameter), language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,divisor,found", [
    ("unsigned short", 256, False), ("unsigned short", 257, True),
    ("unsigned int", 256, False), ("unsigned int", 257, True),
])
def test_existing_unsigned_source_logic_unchanged(parameter, divisor, found, language):
    assert query(code(f"n % {divisor}U", parameter), language).narrowing_found is found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor,destination,found", [
    (256, "unsigned char", False), (257, "unsigned char", True),
    (128, "signed char", False), (129, "signed char", True),
])
def test_prior_byte8_finite_clause_unchanged(divisor, destination, found, language):
    result = query(code(f"n % {divisor}U", "signed char", destination), language)
    assert result.narrowing_found is found and result.solver_status is None
    if found:
        value = result.witness["n"]
        assert -128 <= value <= 127
        converted = value & 0xffffffff
        remainder = converted - divisor * (converted // divisor)
        low, high = (0, 255) if destination == "unsigned char" else (-128, 127)
        assert not low <= remainder <= high
        assert result.source_type == "unsigned int" and result.source_width == 32
        assert "finite LP64 expression model" in result.reasoning
    else:
        assert result.witness is None


@pytest.mark.parametrize("parameter,expression", [
    ("short", "n % 256UL"), ("short", "n % 256ULL"),
    ("int", "n % 256uL"), ("short", "n % 0U"),
    ("short", "n % -1U"), ("int", "n % 32768U"),
    ("short", "n % (256U)"), ("short", "(n % 256U)"),
    ("int", "n % 256U + 0"), ("volatile short", "n % 256U"),
    ("volatile int", "n % 256U"), ("short", "n"),
    ("int", "n % 0256U"), ("int", "n % 0x100U"),
])
def test_unadmitted_forms_keep_original_diagnostic(parameter, expression):
    # These are conservative legacy leads, not defined-execution claims.
    assert query(code(expression, parameter)).narrowing_found


@pytest.mark.parametrize("prefix,parameter,expression,bare,language", [
    ("typedef short Half;\n", "Half n", "n % 256U", "n", "c"),
    ("typedef int Whole;\n", "Whole n", "n % 256U", "n", "cpp"),
    ("", "short n __attribute__((unused))", "n % 256U", "n", "c"),
    ("", "int n __attribute__((unused))", "n % 256U", "n", "cpp"),
    ("", "short *n", "*n % 256U", "*n", "c"),
    ("", "int &n", "n % 256U", "n", "cpp"),
    ("", "char n", "n % 256U", "n", "c"),
])
def test_unknown_binding_or_shape_gets_no_new_suppression(prefix, parameter, expression, bare, language):
    source = prefix + f"void Read({parameter}) {{unsigned char out={expression};}}"
    neighbor = prefix + f"void Read({parameter}) {{unsigned char out={bare};}}"
    result, old_scope_neighbor = query(source, language), query(neighbor, language)
    assert result.narrowing_found is old_scope_neighbor.narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_earlier_statement_prevents_new_suppression(language):
    assert query(code("n % 256U", before="  int previous=0;\n"), language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_multiple_initializers_prevent_new_suppression(language):
    assert query("void Read(short n){unsigned char out=n%256U,other=n;}", language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("later", ["n", "n % 256U"])
def test_later_conversion_keeps_original_diagnostic(later, language):
    source = code("n % 256U").replace("}\n", f"  unsigned char later={later};\n}}\n")
    result = query(source, language)
    assert result.narrowing_found and result.assign_line == 3


@pytest.mark.parametrize("parameter,divisor,suffix,destination,expected", [
    ("short", 256, "U", "unsigned char", "inconclusive"),
    ("int", 256, "U", "unsigned char", "inconclusive"),
    ("short", 257, "U", "unsigned char", "confirmed"),
    ("int", 257, "U", "unsigned char", "confirmed"),
    ("short", 256, "", "unsigned char", "confirmed"),
    ("long", 256, "U", "unsigned char", "confirmed"),
    ("short", 128, "U", "signed char", "inconclusive"),
    ("short", 129, "U", "signed char", "confirmed"),
    ("unsigned short", 256, "U", "unsigned char", "inconclusive"),
    ("volatile int", 256, "U", "unsigned char", "confirmed"),
])
def test_actual_sweep_consumer_is_diagnostic(parameter, divisor, suffix, destination, expected):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(f"n % {divisor}{suffix}", parameter, destination),
        hypothesis="unsigned32 common-frame remainder assigned conversion")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
