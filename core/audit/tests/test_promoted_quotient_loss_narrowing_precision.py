"""Finite quotient-expression loss; not solver SAT or source ABI proof.

Uses the original real JSON/SMT owned fixture with OS confinement substitution.
Bare/equal-storage and unadmitted absence is an existing coverage limitation,
not a claim that the corresponding source conversion is safe.
"""
from fractions import Fraction
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="short", destination="unsigned short", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor", [1, 2, 256, 32767])
def test_original_api_promoted_quotient_loss(divisor, language):
    result = query(code(f"n / {divisor}"), language)
    assert result.narrowing_found and result.solver_status is None, result
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 16
    assert result.assign_line == 2 and result.witness == {"n": -32768}
    value = result.witness["n"]
    assert -32768 <= value <= 32767 and divisor > 0
    quotient = int(Fraction(value, divisor))
    assert -(1 << 31) <= value < (1 << 31)
    assert not 0 <= quotient <= 65535
    assert "finite LP64 expression model" in result.reasoning
    assert f"int quotient {quotient}" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,destination,divisor", [
    ("const short", "unsigned short", 32767),
    ("short", "const unsigned short", 256),
    ("short", "volatile unsigned short", 2),
    ("signed short int", "unsigned short int", 1),
])
def test_clear_builtin_qualifiers_keep_finite_value_model(parameter, destination, divisor, language):
    result = query(code(f"n / {divisor}", parameter, destination), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 16
    assert result.witness == {"n": -32768}
    assert int(Fraction(result.witness["n"], divisor)) < 0
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor", [1, 2, 256, 32767])
@pytest.mark.parametrize("parameter,destination", [("short", "short"), ("unsigned short", "unsigned short")])
def test_fitting_signed_and_nonnegative_unsigned_sources_remain_clear(divisor, parameter, destination, language):
    low = -32768 if parameter == "short" else 0
    high = 32767 if parameter == "short" else 65535
    endpoints = (int(Fraction(low, divisor)), int(Fraction(high, divisor)))
    target_low, target_high = (-32768, 32767) if destination == "short" else (0, 65535)
    assert target_low <= endpoints[0] <= endpoints[1] <= target_high
    result = query(code(f"n / {divisor}", parameter, destination), language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor", [1, 2, 256, 32767])
def test_existing_uint8_warning_is_not_relabelled_as_new_emission(divisor, language):
    result = query(code(f"n / {divisor}", destination="unsigned char"), language)
    assert result.narrowing_found
    assert result.source_width == 16 and result.dest_width == 8
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_promoted_expression_is_distinct_from_bare_storage_copy(language):
    bare = query(code("n"), language)
    expression = query(code("n / 1"), language)
    # Bare signedshort->ushort remains the broader legacy equal-width gap.
    assert not bare.narrowing_found and bare.witness is None and bare.solver_status is None
    assert expression.narrowing_found and expression.source_width == 32 and expression.dest_width == 16
    assert expression.solver_status is None and expression.witness == {"n": -32768}


@pytest.mark.parametrize("parameter,expression", [
    ("short", "n / 1U"), ("short", "n / 32767U"),
    ("short", "n / 2L"), ("short", "n / 256UL"),
    ("short", "n / 32767ULL"), ("short", "n / 0"),
    ("short", "n / -1"), ("short", "n / 32768"),
    ("short", "(n / 32767)"), ("short", "n / (32767)"),
    ("short", "n / 32767 + 0"), ("short", "n"),
    ("volatile short", "n / 32767"),
    ("short", "n / 032767"), ("short", "n / 0x7fff"),
])
def test_unsupported_same_storage_forms_gain_no_new_finite_authority(parameter, expression):
    result = query(code(expression, parameter))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source", [
    "void Read(short n __attribute__((mode(SI)))) {unsigned short out=n/32767;}",
    "void Read(short n) {unsigned short __attribute__((mode(QI))) out=n/32767;}",
    "void Read(short n) {unsigned short __attribute__((mode(SI))) out=n/32767;}",
    "void Read(short n) {unsigned short __attribute__((aligned(8))) out=n/32767;}",
    "static void Read(short n) {unsigned short out=n/32767;}",
])
def test_unclear_width_attributes_or_header_modifiers_get_no_finite_emission(source, language):
    # No compiler/actual width inference: unknown metadata is not admitted.
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_plain_static_header_still_keeps_existing_full_fit_behavior(language):
    result = query("static void Read(short n){short out=n/32767;}", language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("prefix,parameter,expression,language", [
    ("typedef short Half;\n", "Half n", "n / 32767", "c"),
    ("typedef short Half;\n", "Half n", "n / 32767", "cpp"),
    ("", "short *n", "*n / 32767", "c"),
    ("", "short &n", "n / 32767", "cpp"),
])
def test_alias_or_nonbyvalue_binding_gets_no_new_finite_model(prefix, parameter, expression, language):
    result = query(prefix + f"void Read({parameter}) {{unsigned short out={expression};}}", language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor", [1, 32767])
def test_nonnegative_earlier_guard_does_not_get_a_negative_endpoint_witness(divisor, language):
    source = code(f"n / {divisor}", before="  if (n < 0) return;\n")
    assert 0 <= int(Fraction(0, divisor)) <= int(Fraction(32767, divisor)) <= 65535
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_earlier_unrelated_statement_preserves_existing_admission_limit(language):
    result = query(code("n / 32767", before="  int previous=0;\n"), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_multiple_initializers_preserve_existing_admission_limit(language):
    result = query("void Read(short n){unsigned short out=n/32767,other=n;}", language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_later_equal_storage_quotient_preserves_existing_scope(language):
    result = query("void Read(short n){short first=n/32767;unsigned short later=n/32767;}", language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("parameter,expression,destination,expected,finite", [
    ("short", "n / 1", "unsigned short", "confirmed", True),
    ("short", "n / 2", "unsigned short", "confirmed", True),
    ("short", "n / 256", "unsigned short", "confirmed", True),
    ("short", "n / 32767", "unsigned short", "confirmed", True),
    ("short", "n / 32767", "short", "inconclusive", False),
    ("unsigned short", "n / 32767", "unsigned short", "inconclusive", False),
    ("short", "n / 32767", "unsigned char", "confirmed", False),
    ("volatile short", "n / 32767", "unsigned short", "inconclusive", False),
    ("short", "n", "unsigned short", "inconclusive", False),
])
def test_actual_sweep_consumer_is_diagnostic(parameter, expression, destination, expected, finite):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(expression, parameter, destination),
        hypothesis="promoted signed quotient assigned to unsigned short")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if finite:
        assert "solver_status" not in result.details
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 16 and result.details["witness"] == {"n": -32768}
        assert "finite LP64 expression model" in result.details["reasoning"]
        assert "not a solver SAT or source proof" in result.details["reasoning"]
