"""Unsigned byte negation assigned to unsigned short in the LP64 diagnostic.

Uses the original API and retained real JSON/SMT fixture, not C execution or
ABI discovery. Ordinary collection requires no diagnostic environment pins.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    values = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    for path, expected in zip((Path(condition_smt.__file__), Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def code(expression="-n", parameter="unsigned char", destination="unsigned short", name="n"):
    return f"void Read({parameter} {name}) {{\n  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    # The original diagnostic has no integer_abi argument: its finite rule
    # uses the existing LP64 model. No i16 API case is invented here.
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def assert_negation_loss(result, destination="unsigned short", name="n"):
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == destination and result.dest_width == 16
    assert result.assign_line == 2 and result.witness == {name: 1}
    value = result.witness[name]
    computed = 0 - value
    assert 0 <= value <= 255 and computed == -1
    assert not 0 <= computed <= 65535
    assert computed % 65536 == 65535 and computed % 65536 != computed
    # n0 is fitting; the first changed-value witness must not be zero.
    assert 0 - 0 == 0 and 0 <= 0 <= 65535
    assert 0 - 255 == -255 and not 0 <= -255 <= 65535
    assert "int negation -1" in result.reasoning
    assert "finite LP64 expression model" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language,destination,expression", [
    pytest.param("c", "unsigned short", "-n", id="C-ushort"),
    pytest.param("c", "unsigned short int", "-n", id="C-ushort-int"),
    pytest.param("cpp", "unsigned short", "-n", id="CPP-ushort"),
    pytest.param("cpp", "unsigned short int", "-n", id="CPP-ushort-int"),
    pytest.param("c", "unsigned short", "- n", id="C-spaced-minus"),
])
def test_original_api_first_value_changing_unsigned16_witness(language, destination, expression):
    assert_negation_loss(query(code(expression, destination=destination), language), destination)


def test_parameter_identity_controls_the_finite_witness():
    assert_negation_loss(query(code("-value", name="value")), name="value")


def test_const_source_keeps_existing_parameter_policy():
    assert_negation_loss(query(code(parameter="const unsigned char")))


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["C", "CPP"])
@pytest.mark.parametrize("expression,destination", [
    pytest.param("n", "unsigned short", id="copy-fitting"),
    pytest.param("+n", "unsigned short", id="plus-fitting"),
    pytest.param("0", "unsigned short", id="zero-fitting"),
    pytest.param("-n", "short", id="signed-short-fitting"),
])
def test_existing_fitting_neighbors(expression, destination, language):
    assert -32768 <= -255 <= 0 <= 32767
    result = query(code(expression, destination=destination), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("language,expression,destination,witness", [
    pytest.param("c", "-n", "unsigned char", 1, id="C-byte-negation"),
    pytest.param("cpp", "-n", "unsigned char", 1, id="CPP-byte-negation"),
    pytest.param("c", "~n", "unsigned short", 0, id="C-ushort-complement"),
    pytest.param("cpp", "~n", "unsigned short", 0, id="CPP-ushort-complement"),
    pytest.param("cpp", "compl n", "unsigned short", 0, id="CPP-word-complement"),
])
def test_existing_byte_negation_and_unsigned16_complement(language, expression, destination, witness):
    result = query(code(expression, destination=destination), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.witness == {"n": witness}
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_width == (8 if destination == "unsigned char" else 16)


@pytest.mark.parametrize("source,language", [
    pytest.param(code(parameter="signed char"), "c", id="signed-byte-ushort-loss"),
    pytest.param(code(parameter="char"), "c", id="plain-char-not-added"),
    pytest.param(code(parameter="unsigned short"), "c", id="wider-source-not-added"),
    pytest.param(code(parameter="_Bool"), "c", id="C-bool-not-added"),
    pytest.param(code(parameter="bool"), "cpp", id="CPP-bool-not-added"),
    pytest.param(code(parameter="volatile unsigned char"), "c", id="volatile-source"),
    pytest.param("typedef unsigned char Byte;void Read(Byte n){unsigned short out=-n;}", "c", id="source-alias"),
    pytest.param("typedef unsigned short Small;void Read(unsigned char n){Small out=-n;}", "c", id="target-alias"),
    pytest.param(code(destination="unsigned int"), "c", id="uint32-target-residual-not-safety"),
    pytest.param(code(destination="const unsigned short"), "c", id="const-target-refused-for-minus"),
    pytest.param(code(destination="volatile unsigned short"), "c", id="volatile-target-refused-for-minus"),
])
def test_unchanged_type_width_and_qualifier_boundaries(source, language):
    # The signed-byte pair now has finite authority; other unsupported
    # domains/targets retain residual noncoverage, never a safety assertion.
    result = query(source, language)
    if source == code(parameter="signed char"):
        assert -128 <= 1 <= 127 and 0 - 1 == -1
        assert (-1) % 65536 == 65535 and not 0 <= -1 <= 65535
        assert 0 - (-128) == 128 and 0 <= 128 <= 65535
        assert result.narrowing_found and result.solver_status is None
        assert result.source_type == "int" and result.source_width == 32
        assert result.dest_type == "unsigned short" and result.dest_width == 16
        assert result.assign_line == 2 and result.witness == {"n": 1}
        assert "int negation -1" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
    else:
        assert not result.narrowing_found and result.witness is None
        assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source", [
    pytest.param("void Read(unsigned char n){int prior=0;unsigned short out=-n;}", id="earlier-initializer"),
    pytest.param("void Read(unsigned char n){if(n)return;unsigned short out=-n;}", id="earlier-control"),
    pytest.param("void Read(unsigned char n){if(n){unsigned short out=-n;}}", id="nested-initializer"),
    pytest.param("void Read(unsigned char n){unsigned short out=-n,other=n;}", id="multiple-declarators"),
    pytest.param("void Read(unsigned char n __attribute__((mode(SI)))){unsigned short out=-n;}", id="source-width-attribute"),
    pytest.param("void Read(unsigned char n){unsigned short __attribute__((mode(HI))) out=-n;}", id="target-width-attribute"),
    pytest.param("static void Read(unsigned char n){unsigned short out=-n;}", id="header-modifier"),
    pytest.param(code("-(n)"), id="wrapped-operand-not-added"),
    pytest.param(code("-n+0"), id="compound-result-not-added"),
])
def test_unchanged_first_initializer_context_and_expression_gates(source):
    result = query(source)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("expression,destination,language,expected", [
    pytest.param("-n", "unsigned short", "c", "confirmed", id="C-ushort-loss"),
    pytest.param("-n", "unsigned short int", "cpp", "confirmed", id="CPP-ushort-int-loss"),
    pytest.param("n", "unsigned short", "c", "inconclusive", id="C-copy-fitting"),
    pytest.param("+n", "unsigned short", "cpp", "inconclusive", id="CPP-plus-fitting"),
    pytest.param("0", "unsigned short", "cpp", "inconclusive", id="CPP-zero-fitting"),
    pytest.param("-n", "short", "c", "inconclusive", id="C-signed-short-fitting"),
])
def test_public_sweep_preserves_finite_diagnostic_grade(expression, destination, language, expected):
    source = code(expression, destination=destination)
    query(source, language)
    result = sweep.run_smt_verb_direct(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="promoted byte negation assigned to unsigned short")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 16 and result.details["witness"] == {"n": 1}
        assert "not a solver SAT or source proof" in result.details["reasoning"]
