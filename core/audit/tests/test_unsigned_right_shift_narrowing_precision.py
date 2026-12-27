"""Finite diagnostic unsigned right-shift result bounds; no source proof.

The existing owned_smt_subprocess fixture substitutes confinement while retaining
real checker/JSON child behavior. Invalid shift counts are conservative lexical
controls, not assertions that C evaluates them with defined semantics.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} small = {expression};\n}}\n"


def check(source, language="c", named=True):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(
        source, function_name="Read" if named else None, language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,parameter,destination,found", [
    pytest.param("n >> 24", "unsigned", "unsigned char", False, id="u32-safe"),
    pytest.param("n >> 23", "unsigned", "unsigned char", True, id="u32-too-wide"),
    pytest.param("n >> 56", "unsigned long long", "unsigned char", False, id="u64-safe"),
    pytest.param("n >> 55", "unsigned long long", "unsigned char", True, id="u64-too-wide"),
    pytest.param("n >> 8", "unsigned short", "unsigned char", False, id="ushort-promoted-safe"),
    pytest.param("n >> 7", "unsigned short", "unsigned char", True, id="ushort-too-wide"),
    pytest.param("n >> 16", "unsigned short", "unsigned char", False, id="ushort-promoted-count16"),
    pytest.param("n >> 31", "unsigned short", "unsigned char", False, id="ushort-promoted-count31"),
    pytest.param("n >> 25", "unsigned", "signed char", False, id="signed-destination-safe"),
    pytest.param("n >> 24", "unsigned", "signed char", True, id="signed-destination-too-wide"),
    pytest.param("n >> 24", "const unsigned", "unsigned char", False, id="const-parameter"),
])
def test_original_api_result_bounds(expression, parameter, destination, found, language):
    assert check(code(expression, parameter, destination), language).narrowing_found is found


@pytest.mark.parametrize("expression,parameter", [
    ("n >> 0", "unsigned"), ("n >> 24", "int"),
    ("n >> 24", "volatile unsigned"),
    ("n >> -1", "unsigned"), ("n >> 32", "unsigned"),
    ("n >> 64", "unsigned long long"),
    ("n >> 32", "unsigned short"),
    ("n >> 24U", "unsigned"), ("n >> 24 + 0", "unsigned"),
    ("(n >> 24) + 1", "unsigned"), ("n << 24", "unsigned"),
    ("n", "unsigned"),
])
def test_unsupported_or_wide_forms_retain_diagnostic(expression, parameter):
    # Signed, volatile, invalid counts and unsupported result expressions
    # retain old diagnostic leads, not expression-validity or replay proofs.
    assert check(code(expression, parameter)).narrowing_found


def test_dynamic_count_retains_diagnostic():
    source = "void Read(unsigned n, unsigned count){unsigned char small=n >> count;}"
    assert check(source).narrowing_found


def test_unnamed_original_api_uses_result_rule():
    assert not check(code("n >> 24"), named=False).narrowing_found


def test_later_bare_conversion_is_preserved():
    source = code("n >> 24").replace("}\n", "  unsigned char later=n;\n}\n")
    result = check(source)
    assert result.narrowing_found and result.assign_line == 3


def test_second_initializer_retains_original_diagnostic():
    assert check(code("n >> 24", before="  int prior=0;\n")).narrowing_found


@pytest.mark.parametrize("parameter,expression,language", [
    ("unsigned *", "*n >> 24", "c"),
    ("unsigned &", "n >> 24", "cpp"),
])
def test_non_byvalue_declarations_do_not_gain_source_proof(parameter, expression, language):
    result = check(code(expression, parameter), language)
    # Unsupported bindings supply no builtin scalar range authority. Absence
    # of a lead is not verification; this control promises no unsafe verdict.
    assert result.narrowing_found is False
    assert result.solver_status is None
    assert not evidence_grade.is_verification_evidence("smt:check-integer-narrowing")


@pytest.mark.parametrize("expression,parameter,expected", [
    ("n >> 24", "unsigned", "inconclusive"),
    ("n >> 23", "unsigned", "confirmed"),
    ("n >> 56", "unsigned long long", "inconclusive"),
    ("n >> 55", "unsigned long long", "confirmed"),
])
def test_original_sweep_diagnostic_consumer(expression, parameter, expected):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(expression, parameter),
        hypothesis="unsigned shifted initializer conversion")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
