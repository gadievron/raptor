"""Finite complement-result recall at an unsigned16 destination.

These are modeled numeric conversions, not source execution or ABI proofs.
The original owned_smt_subprocess fixture uses real JSON/SMT and substitutes
OS confinement. Ordinary collection/execution requires no diagnostic pins.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def optional_diagnostic_pins():
    values = tuple(os.environ.get(key) for key in
                   ("SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    for path, expected in zip((Path(condition_smt.__file__), Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def code(expression="~n", parameter="unsigned char", destination="unsigned short", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    optional_diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language,expression", [
    pytest.param("c", "~n", id="c-complement"),
    pytest.param("cpp", "~n", id="cpp-complement"),
    pytest.param("cpp", "compl n", id="cpp-word-complement"),
])
@pytest.mark.parametrize("destination", ["unsigned short", "unsigned short int"],
                         ids=["ushort", "ushort-int"])
def test_original_api_promoted_complement_loses_unsigned16(language, expression, destination):
    result = query(code(expression, destination=destination), language)
    # All source values0..255 have complement -1..-256. At n0 the
    # unbounded-integer complement is-1; encoding it modulo65536 gives65535.
    assert ~0 == -1 and (-1) % (2 ** 16) == 65535
    assert not 0 <= -1 <= 65535
    assert all(-(2 ** 31) <= ~value < 2 ** 31 for value in range(256))
    assert result.narrowing_found, result
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == destination and result.dest_width == 16
    assert result.assign_line == 2 and result.witness == {"n": 0}
    assert result.solver_status is None
    assert "int complement -1" in result.reasoning
    assert "finite LP64 expression model" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language,expression", [
    pytest.param("c", "~n", id="c-complement"),
    pytest.param("cpp", "~n", id="cpp-complement"),
    pytest.param("cpp", "compl n", id="cpp-word-complement"),
])
@pytest.mark.parametrize("destination", ["short", "int"], ids=["signed-short-fit", "signed-int-fit"])
def test_negative_envelope_fits_signed_destinations(language, expression, destination):
    assert all(-32768 <= ~value <= 32767 for value in range(256))
    result = query(code(expression, destination=destination), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language,expression", [
    pytest.param("c", "~n", id="c-complement"),
    pytest.param("cpp", "compl n", id="cpp-word-complement"),
])
def test_unsigned_wider_target_stays_outside_added_model(language, expression):
    # The negative result also differs on uint32 conversion, but this
    # model covers only unsignedshort16; absence is model noncoverage.
    result = query(code(expression, destination="unsigned int"), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("source,language", [
    pytest.param(code(parameter="signed char"), "c", id="signed-byte-domain-not-added"),
    pytest.param(code(parameter="volatile unsigned char"), "c", id="volatile-source"),
    pytest.param(code(parameter="unsigned short"), "c", id="ushort-source-not-added"),
    pytest.param(code(before="  int previous=0;\n"), "c", id="earlier-initializer"),
    pytest.param(code(before="  if(n)return;\n"), "c", id="earlier-control"),
    pytest.param("void Read(unsigned char n){unsigned short out=~n,other=n;}", "c", id="multiple-declarators"),
    pytest.param("void Read(unsigned char n){if(n){unsigned short out=~n;}}", "c", id="nested-initializer"),
    pytest.param("typedef unsigned char Byte;void Read(Byte n){unsigned short out=~n;}", "c", id="source-alias"),
    pytest.param("typedef unsigned short Small;void Read(unsigned char n){Small out=~n;}", "c", id="target-alias"),
    pytest.param("void Read(unsigned char n __attribute__((mode(SI)))){unsigned short out=~n;}", "c", id="source-width-attribute"),
    pytest.param("void Read(unsigned char n){unsigned short __attribute__((mode(HI))) out=~n;}", "c", id="target-width-attribute"),
    pytest.param("void Read(unsigned char *n){unsigned short out=~n;}", "c", id="pointer-shape-only"),
    pytest.param("void Read(unsigned char &n){unsigned short out=compl n;}", "cpp", id="reference-shape-only"),
    pytest.param("void Read(unsigned char n[1]){unsigned short out=~n;}", "c", id="array-shape-only"),
])
def test_existing_domain_and_admission_limits(source, language):
    # Pointer/reference/array rows are declarator admission controls only,
    # not assertions that those complete expressions are well-typed C/C++.
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("parameter,destination", [
    pytest.param("const unsigned char", "unsigned short", id="const-source"),
    pytest.param("unsigned char", "const unsigned short", id="const-target"),
    pytest.param("unsigned char", "volatile unsigned short", id="volatile-target"),
])
def test_existing_complement_qualifier_policy(parameter, destination):
    result = query(code(parameter=parameter, destination=destination))
    # Existing complement policy accepts these qualifiers; no blanket
    # destination-qualifier veto is introduced by this recall extension.
    assert result.narrowing_found and result.solver_status is None
    assert result.source_width == 32 and result.dest_width == 16
    assert result.witness == {"n": 0}


@pytest.mark.parametrize("expression,language", [
    pytest.param("(~n)", "c", id="whole-group-not-added"),
    pytest.param("~(n)", "c", id="operand-group-not-added"),
    pytest.param("~~n", "c", id="double-complement-not-added"),
    pytest.param("~n + 0", "c", id="compound-not-added"),
    pytest.param("compl(n)", "cpp", id="cpp-group-not-added"),
    pytest.param("n", "c", id="copy-fitting"),
    pytest.param("-n", "c", id="minus-ushort-loss"),
])
def test_complete_expression_and_byte_negation_target_limits(expression, language):
    result = query(code(expression), language)
    if expression == "-n":
        # n1 promotes to int -1, then unsigned16 receives65535; n0 fits.
        assert 0 - 1 == -1 and (-1) % 65536 == 65535
        assert not 0 <= -1 <= 65535 and 0 <= 0 - 0 <= 65535
        assert result.narrowing_found and result.solver_status is None
        assert result.source_type == "int" and result.source_width == 32
        assert result.dest_type == "unsigned short" and result.dest_width == 16
        assert result.assign_line == 2 and result.witness == {"n": 1}
        assert "int negation -1" in result.reasoning
        assert "finite LP64 expression model" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
    else:
        assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("source,language", [
    pytest.param("unsigned char compl;void Read(unsigned char n){unsigned short out=n+compl;}", "c", id="c-word-is-name"),
    pytest.param("unsigned char compln;void Read(unsigned char n){unsigned short out=n+compln;}", "cpp", id="cpp-whole-word-boundary"),
])
def test_c_word_and_cpp_identifier_do_not_gain_complement_semantics(source, language):
    result = query(source, language)
    # Both byte operands sum to at most510, fitting unsignedshort16.
    # Neither identifier supplies an alternative complement operator.
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression,destination,language,expected", [
    pytest.param("~n", "unsigned short", "c", "confirmed", id="c-ushort-loss"),
    pytest.param("~n", "unsigned short int", "cpp", "confirmed", id="cpp-ushort-int-loss"),
    pytest.param("compl n", "unsigned short", "cpp", "confirmed", id="cpp-word-ushort-loss"),
    pytest.param("~n", "short", "c", "inconclusive", id="signed-short-fit"),
    pytest.param("compl n", "int", "cpp", "inconclusive", id="signed-int-fit"),
    pytest.param("-n", "unsigned short", "c", "confirmed", id="minus-target-loss"),
])
def test_public_sweep_preserves_finite_diagnostic_grade(expression, destination, language, expected):
    source = code(expression, destination=destination)
    query(source, language)
    result = sweep.run_smt_verb_direct(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis=("promoted byte negation result assigned to unsigned short" if expression == "-n"
                    else "promoted byte complement result assigned to unsigned short"))
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 16
        assert "not a solver SAT or source proof" in result.details["reasoning"]
        if expression == "-n":
            assert 0 - 1 == -1 and (-1) % 65536 == 65535
            assert result.details["dest_type"] == "unsigned short"
            assert result.details["witness"] == {"n": 1}
            assert "int negation -1" in result.details["reasoning"]
