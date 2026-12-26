"""Finite promoted byte differences using the existing addition-model gates.

The explicit LP64 primitive model is diagnostic, not source execution/proof.
Unsupported/earlier/later absence is model noncoverage, not a safety verdict.
The original owned_smt_subprocess fixture keeps real JSON/SMT, substituting
OS confinement; this module does not add a backend or confinement authority.
"""
from fractions import Fraction

import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned char", destination="unsigned short", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def parsed(source, language):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source


def query(source, language="c"):
    parsed(source, language)
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,decrement,destination,found", [
    pytest.param("unsigned char", 1, "unsigned short", True, id="unsigned-zero-minus-one-loss"),
    pytest.param("unsigned char", 255, "unsigned short", True, id="unsigned-minus-255-loss"),
    pytest.param("unsigned char", 32767, "unsigned short", True, id="positive-cap-unsigned-loss"),
    pytest.param("unsigned char", 1, "short", False, id="unsigned-minus-one-signed-short-fits"),
    pytest.param("unsigned char", 32767, "short", False, id="positive-cap-signed-short-fits"),
    pytest.param("signed char", 1, "unsigned short", True, id="signed-negative-to-unsigned-short"),
    pytest.param("signed char", 32640, "short", False, id="signed-short-adjacent-fit"),
    pytest.param("signed char", 32641, "short", True, id="signed-short-first-loss"),
    pytest.param("signed char", 32767, "short", True, id="signed-positive-cap-loss"),
    pytest.param("const unsigned char", 1, "unsigned short", True, id="const-parameter-loss"),
])
def test_original_api_finite_subtraction_result(parameter, decrement, destination, found, language):
    result = query(code(f"n - {decrement}", parameter, destination), language)
    source_low, source_high = (0, 255) if "unsigned" in parameter else (-128, 127)
    low, high = (0, 65535) if "unsigned" in destination else (-32768, 32767)
    # Unbounded rational arithmetic provides an independent exact integer oracle.
    values = [Fraction(n) - decrement for n in range(source_low, source_high + 1)]
    assert all(value.denominator == 1 and -(2 ** 31) <= value < 2 ** 31 for value in values)
    assert any(not low <= value <= high for value in values) is found
    assert result.narrowing_found is found, result
    assert result.solver_status is None
    if found:
        assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 16
        assert result.assign_line == 2
        assert "finite LP64 expression model" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
        n = result.witness["n"]
        assert source_low <= n <= source_high
        difference = Fraction(n) - decrement
        assert difference.denominator == 1 and not low <= difference <= high
        assert f"int difference {int(difference)}" in result.reasoning
    else:
        assert result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,expression,destination", [
    pytest.param("signed char", "n - 32640", "short", id="signed-last-fit"),
    pytest.param("unsigned char", "n - 32767", "short", id="unsigned-cap-fit"),
    pytest.param("unsigned char", "n - 1", "short", id="unsigned-small-fit"),
    pytest.param("unsigned char", "n - 0", "unsigned short", id="zero-copy-neighbor"),
    pytest.param("unsigned char", "n", "unsigned short", id="bare-copy-neighbor"),
    pytest.param("signed char", "n - 0", "short", id="signed-zero-neighbor"),
])
def test_fitting_zero_and_copy_neighbors(parameter, expression, destination, language):
    result = query(code(expression, parameter, destination), language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("expression", [
    pytest.param("n - 1U", id="unsigned-suffix"),
    pytest.param("n - 1L", id="long-suffix"),
    pytest.param("n - -1", id="negative-literal"),
    pytest.param("n - +1", id="explicit-positive-sign"),
    pytest.param("n - 32768", id="above-positive-cap"),
    pytest.param("n - 0001", id="leading-zero-token"),
    pytest.param("n - 0x1", id="hex-token"),
    pytest.param("(n - 1)", id="whole-expression-wrapper"),
    pytest.param("n - (1)", id="literal-wrapper"),
    pytest.param("1 - n", id="reversed-subtraction-unmodeled"),
])
def test_unadmitted_forms_gain_no_new_finite_authority(expression):
    # Valid syntax can remain outside this finite model; absence is not safety.
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,destination", [
    pytest.param("unsigned short", "unsigned short", id="source-is-not-byte"),
    pytest.param("unsigned char", "unsigned int", id="destination-is-not-short"),
    pytest.param("unsigned char", "unsigned char", id="byte-destination-noncoverage"),
])
def test_other_width_frames_gain_no_subtraction_model(parameter, destination, language):
    result = query(code("n - 1", parameter, destination), language)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


def test_original_wide_storage_diagnostic_is_retained():
    result = query(code("n - 1", "int", "unsigned short"))
    assert result.narrowing_found and result.source_width == 32 and result.dest_width == 16
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source", [
    pytest.param(code("n - 1", before="  int previous=0;\n"), id="earlier-statement"),
    pytest.param(code("n - 1", before="  if(n==0)return;\n"), id="earlier-nonnegative-result-guard"),
    pytest.param("void Read(unsigned char n){unsigned short out=n-1,other=n;}\n", id="multiple-initializers"),
    pytest.param("void Read(unsigned char n){unsigned short first=n;unsigned short later=n-1;}\n", id="later-unmodeled-result"),
    pytest.param("#define short long\nvoid Read(unsigned char n){unsigned short out=n-1;}\n", id="unknown-macro-type-context"),
    pytest.param("typedef unsigned char Byte;void Read(Byte n){unsigned short out=n-1;}\n", id="alias-input"),
])
def test_first_initializer_and_type_context_gates_remain(source):
    result = query(source)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source", [
    pytest.param("void Read(unsigned char n __attribute__((mode(SI)))){unsigned short out=n-1;}\n", id="source-width-attribute"),
    pytest.param("void Read(unsigned char n){unsigned short __attribute__((mode(QI))) out=n-1;}\n", id="destination-width-attribute"),
])
def test_width_attributes_receive_no_guessed_frame(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source,language", [
    pytest.param("void Read(unsigned char *n){unsigned short out=*n-1;}\n", "c", id="pointer-input"),
    pytest.param("void Read(unsigned char &n){unsigned short out=n-1;}\n", "cpp", id="reference-input"),
])
def test_non_byvalue_inputs_gain_no_new_finite_authority(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_volatile_parameter_gains_no_new_finite_authority(language):
    result = query(code("n - 1", "volatile unsigned char"), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,decrement,destination,expected", [
    pytest.param("unsigned char", 1, "unsigned short", "confirmed", id="unsigned-first-loss"),
    pytest.param("unsigned char", 32767, "short", "inconclusive", id="signed-target-fit"),
    pytest.param("signed char", 32640, "short", "inconclusive", id="signed-last-fit"),
    pytest.param("signed char", 32641, "short", "confirmed", id="signed-first-loss"),
])
def test_real_public_sweep_consumer_is_type_width_diagnostic(parameter, decrement, destination, expected, language):
    source = code(f"n - {decrement}", parameter, destination)
    parsed(source, language)
    result = sweep.run_smt_verb_direct(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="promoted byte subtraction assigned to short")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert "finite LP64 expression model" in result.details["reasoning"]
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 16
