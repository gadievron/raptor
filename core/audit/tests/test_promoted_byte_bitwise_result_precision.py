"""Finite LP64 unsigned-byte OR/XOR result diagnostics, not source proofs.

Ordinary collection has no task environment/checksum requirement. Existing
owned_smt_subprocess retains real JSON/SMT and substitutes OS confinement;
these tests do not establish confinement or arbitrary-main portability.
Unsupported-context absence below is model noncoverage, not a safety verdict.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned char", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def set_value(number):
    """Independent nonnegative integer as the set of occupied binary places."""
    return {place for place in range(16) if (number // (2 ** place)) % 2}


def mathematical_value(number, constant, operator):
    left, right = set_value(number), set_value(constant)
    places = left.union(right) if operator == "|" else left.symmetric_difference(right)
    return sum(2 ** place for place in places)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("operator,constant,found", [
    pytest.param("|", 0, False, id="or-zero-copy-neighbor"),
    pytest.param("^", 0, False, id="xor-zero-copy-neighbor"),
    pytest.param("|", 1, False, id="or-one-fit"),
    pytest.param("^", 1, False, id="xor-one-fit"),
    pytest.param("|", 255, False, id="or-last-byte-fit"),
    pytest.param("^", 255, False, id="xor-last-byte-fit"),
    pytest.param("|", 256, True, id="or-first-high-bit-loss"),
    pytest.param("^", 256, True, id="xor-first-high-bit-loss"),
    pytest.param("|", 32767, True, id="or-positive-cap-loss"),
    pytest.param("^", 32767, True, id="xor-positive-cap-loss"),
])
def test_original_api_result_matches_independent_bit_place_math(operator, constant, found, language):
    result = query(code(f"n {operator} {constant}"), language)
    values = [mathematical_value(n, constant, operator) for n in range(256)]
    assert all(0 <= value < 2 ** 31 for value in values)
    assert any(value > 255 for value in values) is found
    assert result.narrowing_found is found, result
    assert result.solver_status is None
    if found:
        assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 8
        assert result.assign_line == 2
        assert "finite LP64 expression model" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
        n = result.witness["n"]
        assert type(n) is int and 0 <= n <= 255
        value = mathematical_value(n, constant, operator)
        assert 255 < value < 2 ** 31
        assert f"int bitwise result {value}" in result.reasoning
    else:
        assert result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,destination", [
    pytest.param("n", "unsigned char", id="bare-byte-copy"),
    pytest.param("n | 256", "short", id="or-signed-short-fit"),
    pytest.param("n ^ 256", "unsigned short", id="xor-unsigned-short-fit"),
    pytest.param("n | 32767", "short", id="or-positive-cap-signed-short-fit"),
    pytest.param("n ^ 32767", "unsigned short", id="xor-positive-cap-unsigned-short-fit"),
])
def test_bare_and_short_neighbors_fit(expression, destination, language):
    result = query(code(expression, destination=destination), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression", [
    pytest.param("n | 256U", id="unsigned-suffix"),
    pytest.param("n ^ 256L", id="long-suffix"),
    pytest.param("n | -1", id="signed-negative-literal"),
    pytest.param("n ^ +256", id="explicit-positive-sign"),
    pytest.param("n | 32768", id="above-positive-cap"),
    pytest.param("n ^ 0x100", id="hex-token"),
    pytest.param("n | 0256", id="leading-zero-token"),
    pytest.param("256 ^ n", id="reversed-not-added"),
    pytest.param("(n | 256)", id="whole-wrapper-not-added"),
    pytest.param("n ^ 256 ^ 1", id="compound-not-added"),
])
def test_unsupported_expression_forms_have_no_new_model(expression):
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source", [
    pytest.param(code("n | 256", parameter="signed char"), id="signed-source-not-added"),
    pytest.param(code("n ^ 256", destination="signed char"), id="signed-destination-not-added"),
    pytest.param(code("n | 256", parameter="volatile unsigned char"), id="volatile-source"),
    pytest.param(code("n ^ 256", parameter="unsigned short"), id="other-source-width-legacy-warning"),
])
def test_source_and_destination_kind_controls(source, language):
    result = query(source, language)
    # A wider source still produces its original storage-width warning.
    legacy = "unsigned short n" in source
    assert result.narrowing_found is legacy, result
    if legacy:
        assert result.source_type == "unsigned short" and result.source_width == 16
    else:
        assert result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source", [
    pytest.param(code("n | 256", before="  int previous=0;\n"), id="preceding-initializer"),
    pytest.param("void Read(unsigned char n) {\n  unsigned char out=0;\n  out=n ^ 256;\n}\n", id="later-assignment"),
    pytest.param("void Read(unsigned char n) {\n  unsigned char other=0, out=n | 256;\n}\n", id="multiple-declarators"),
    pytest.param("void Read(unsigned char n) {\n  if(n) { unsigned char out=n ^ 256; }\n}\n", id="nested-conditional-initializer"),
    pytest.param("typedef unsigned char Byte;\nvoid Read(Byte n) {\n  unsigned char out=n | 256;\n}\n", id="source-alias"),
    pytest.param("void Read(unsigned char n __attribute__((mode(HI)))) {\n  unsigned char out=n ^ 256;\n}\n", id="source-width-attribute"),
    pytest.param("void Read(unsigned char n) {\n  unsigned char __attribute__((mode(HI))) out=n | 256;\n}\n", id="destination-width-attribute"),
])
def test_existing_first_initializer_and_type_context_refusals(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,destination,expected", [
    pytest.param("n | 256", "unsigned char", "confirmed", id="or-first-loss"),
    pytest.param("n ^ 256", "unsigned char", "confirmed", id="xor-first-loss"),
    pytest.param("n | 1", "unsigned char", "inconclusive", id="or-fitting-neighbor"),
    pytest.param("n ^ 256", "unsigned short", "inconclusive", id="xor-short-fit"),
])
def test_real_public_sweep_preserves_diagnostic_scope(expression, destination, expected, language):
    source = code(expression, destination=destination)
    query(source, language)  # real parser/API admission, no substituted backend
    result = sweep.run_smt_verb_direct(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="promoted unsigned-byte bitwise result assigned to byte")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 8
        assert "finite LP64 expression model" in result.details["reasoning"]


@pytest.mark.parametrize("language,source", [
    pytest.param("c", code("n | 256", parameter="unsigned char *"), id="pointer-parameter"),
    pytest.param("cpp", "void Read(unsigned char &n) {\n  unsigned char out=n ^ 256;\n}\n", id="reference-parameter"),
    pytest.param("c", "void Read(unsigned char n[1]) {\n  unsigned char out=n | 256;\n}\n", id="array-parameter"),
    pytest.param("c", "void Read(unsigned char n(void)) {\n  unsigned char out=n ^ 256;\n}\n", id="function-parameter"),
])
def test_nonbyvalue_declarator_shapes_receive_no_finite_model(language, source):
    # Grammar/admission controls only; pointer/array/function OR/XOR snippets
    # are not claimed to be well-typed whole source-execution witnesses.
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None
