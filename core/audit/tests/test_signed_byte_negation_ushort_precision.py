"""Finite signed-byte negation into unsigned short in the original diagnostic.

Ordinary collection needs no diagnostic pins. Original retained real JSON/SMT
fixture substitutes OS confinement; no C execution or ABI discovery is claimed.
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


def code(expression="-n", parameter="signed char", destination="unsigned short", name="n"):
    return f"void Read({parameter} {name}) {{\n  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    # Original LP64 diagnostic API, not an added integer_abi parameter.
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def assert_signed_to_unsigned16_loss(result, destination="unsigned short", name="n"):
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == destination and result.dest_width == 16
    assert result.assign_line == 2 and result.witness == {name: 1}
    value = result.witness[name]
    computed = 0 - value
    assert -128 <= value <= 127 and computed == -1
    assert not 0 <= computed <= 65535 and computed % 65536 == 65535
    assert computed % 65536 != computed
    # Signed minimum is fitting here: never borrow the signed8-store witness.
    for fitting in (-128, -127, -1, 0):
        assert 0 <= 0 - fitting <= 65535
    assert 0 - (-128) == 128 and 0 - 0 == 0
    assert 0 - 127 == -127 and not 0 <= -127 <= 65535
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
def test_original_api_first_signed_source_loss(language, destination, expression):
    assert_signed_to_unsigned16_loss(query(code(expression, destination=destination), language), destination)


def test_parameter_identity_controls_the_witness():
    assert_signed_to_unsigned16_loss(query(code("-value", name="value")), name="value")


def test_existing_const_parameter_policy_is_preserved():
    assert_signed_to_unsigned16_loss(query(code(parameter="const signed char")))


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["C", "CPP"])
@pytest.mark.parametrize("destination", ["short", "int"], ids=["signed-short", "signed-int"])
def test_wider_signed_targets_fit_complete_negation(destination, language):
    assert (0 - 127, 0 - (-128)) == (-127, 128)
    assert -32768 <= -127 <= 128 <= 32767
    result = query(code(destination=destination), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("expression", ["0", "127", "128"], ids=["zero", "from-minus-negative127", "from-minus-minimum"])
def test_fitting_literal_neighbors(expression):
    assert 0 <= int(expression) <= 65535
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["C", "CPP"])
def test_same_width_signed_byte_minimum_loss_is_unchanged(language):
    result = query(code(destination="signed char"), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.dest_width == 8 and result.witness == {"n": -128}
    assert 0 - (-128) == 128 and not -128 <= 128 <= 127
    # No converted out-of-range signed8 store value is assumed.


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["C", "CPP"])
def test_existing_unsigned_byte_unsigned16_loss_is_unchanged(language):
    result = query(code(parameter="unsigned char"), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == "unsigned short" and result.dest_width == 16
    assert result.witness == {"n": 1} and 0 <= 1 <= 255
    assert 0 - 1 == -1 and (-1) % 65536 == 65535
    assert "int negation -1" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


def test_existing_unsigned_complement_word_is_unchanged():
    result = query(code("compl n", parameter="unsigned char"), "cpp")
    assert result.narrowing_found and result.solver_status is None
    assert result.dest_width == 16 and result.witness == {"n": 0}
    assert ~0 == -1 and (-1) % 65536 == 65535


@pytest.mark.parametrize("source,language", [
    pytest.param(code(parameter="char"), "c", id="plain-char-not-added"),
    pytest.param(code(parameter="bool"), "cpp", id="CPP-bool-not-added"),
    pytest.param(code(parameter="_Bool"), "c", id="C-bool-not-added"),
    pytest.param(code(parameter="short"), "c", id="signed16-source-residual"),
    pytest.param(code(parameter="unsigned short"), "c", id="unsigned16-source-residual"),
    pytest.param("typedef signed char Byte;void Read(Byte n){unsigned short out=-n;}", "c", id="source-alias"),
    pytest.param("typedef unsigned short Small;void Read(signed char n){Small out=-n;}", "c", id="target-alias"),
    pytest.param(code(parameter="volatile signed char"), "c", id="volatile-source"),
    pytest.param(code(destination="const unsigned short"), "c", id="const-target"),
    pytest.param(code(destination="volatile unsigned short"), "c", id="volatile-target"),
    pytest.param(code(destination="unsigned int"), "c", id="unsigned32-target-residual"),
])
def test_unchanged_type_width_and_qualifier_boundaries(source, language):
    # Wider domains/targets can also lose values; no-match means noncoverage,
    # never safety. No new type/width model is asserted by these rows.
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source", [
    pytest.param("void Read(signed char n){int prior=0;unsigned short out=-n;}", id="earlier-initializer"),
    pytest.param("void Read(signed char n){if(n){unsigned short out=-n;}}", id="nested-initializer"),
    pytest.param("void Read(signed char n){unsigned short out=-n,other=n;}", id="multiple-declarators"),
    pytest.param("void Read(signed char n __attribute__((mode(SI)))){unsigned short out=-n;}", id="source-width-attribute"),
    pytest.param("void Read(signed char n){unsigned short __attribute__((mode(HI))) out=-n;}", id="target-width-attribute"),
    pytest.param("static void Read(signed char n){unsigned short out=-n;}", id="header-modifier"),
    pytest.param(code("-(n)"), id="wrapped-operand"),
    pytest.param(code("-n+0"), id="compound-result"),
    pytest.param(code("~n"), id="signed-complement-still-not-added"),
])
def test_unchanged_context_and_expression_gates(source):
    result = query(source)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("parameter,destination,language,expected", [
    pytest.param("signed char", "unsigned short", "c", "confirmed", id="C-signed-ushort-loss"),
    pytest.param("signed char", "unsigned short int", "cpp", "confirmed", id="CPP-signed-ushort-int-loss"),
    pytest.param("unsigned char", "unsigned short", "c", "confirmed", id="existing-unsigned-source"),
    pytest.param("signed char", "short", "cpp", "inconclusive", id="signed-short-fitting"),
])
def test_public_sweep_preserves_finite_diagnostic_grade(parameter, destination, language, expected):
    source = code(parameter=parameter, destination=destination)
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
