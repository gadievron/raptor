"""Finite promoted byte sums; diagnostic LP64 model, not source proofs.

The original owned SMT fixture keeps the real JSON/SMT child and substitutes
OS confinement. Unsupported/earlier/later absence is existing model noncoverage,
not a claim that the source expression or execution is safe.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="signed char", destination="short", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,increment,reverse,destination", [
    ("signed char", 32767, False, "short"),
    ("signed char", 32767, True, "short"),
    ("unsigned char", 32767, False, "short"),
    ("unsigned char", 32767, True, "short"),
    ("signed char", 32641, False, "short"),
    ("signed char", 32641, True, "short"),
    ("unsigned char", 32513, False, "short"),
    ("unsigned char", 32513, True, "short"),
    ("signed char", 1, False, "unsigned short"),
    ("signed char", 1, True, "unsigned short"),
    ("signed char", 127, False, "unsigned short"),
    ("const unsigned char", 32767, False, "short"),
])
def test_original_api_finite_addition_loss(parameter, increment, reverse, destination, language):
    expression = f"{increment} + n" if reverse else f"n + {increment}"
    result = query(code(expression, parameter, destination), language)
    assert result.narrowing_found and result.solver_status is None, result
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 16
    assert result.assign_line == 2
    assert "finite LP64 expression model" in result.reasoning, result
    assert "not a solver SAT or source proof" in result.reasoning, result
    n = result.witness["n"]
    low, high = (0, 255) if "unsigned" in parameter else (-128, 127)
    assert low <= n <= high
    # Replay through subtraction, independently of implementation addition.
    total = n - (-increment)
    assert -(1 << 31) <= total < (1 << 31)
    target_low, target_high = (0, 65535) if "unsigned" in destination else (-32768, 32767)
    assert not target_low <= total <= target_high
    assert f"int sum {total}" in result.reasoning, result


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,expression,destination", [
    ("signed char", "n + 32640", "short"),
    ("signed char", "32640 + n", "short"),
    ("unsigned char", "n + 32512", "short"),
    ("unsigned char", "32512 + n", "short"),
    ("signed char", "n + 1", "short"),
    ("unsigned char", "n + 1", "short"),
    ("signed char", "1 + n", "short"),
    ("unsigned char", "1 + n", "short"),
    ("signed char", "n + 0", "short"),
    ("unsigned char", "0 + n", "short"),
    ("signed char", "n", "short"),
    ("unsigned char", "n", "short"),
    ("signed char", "n + 128", "unsigned short"),
    ("unsigned char", "32767 + n", "unsigned short"),
])
def test_fitting_zero_one_and_copy_neighbors(parameter, expression, destination, language):
    result = query(code(expression, parameter, destination), language)
    assert result.narrowing_found is False and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("parameter,expression", [
    ("volatile signed char", "n + 32767"),
    ("signed char", "n + 32767U"),
    ("signed char", "n + 32767L"),
    ("unsigned char", "n + 32767ULL"),
    ("signed char", "n + 32768"),
    ("signed char", "n + -32767"),
    ("signed char", "(n + 32767)"),
    ("signed char", "n + (32767)"),
    ("signed char", "n + +32767"),
    ("signed char", "n + 32767 + 0"),
    ("signed char", "n + 0001"),
    ("signed char", "n + 0x7fff"),
])
def test_unsupported_forms_gain_no_new_finite_authority(parameter, expression):
    result = query(code(expression, parameter))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source", [
    "void Read(signed char n __attribute__((unused))) {short out=n+32767;}",
    "void Read(signed char n) {short __attribute__((unused)) out=n+32767;}",
])
def test_attributes_gain_no_new_finite_authority(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_alias_parameter_gains_no_builtin_model(language):
    result = query("typedef signed char Byte;\nvoid Read(Byte n){short out=n+32767;}", language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("expression", ["n +", "n + +", "32767 +"])
def test_malformed_source_gains_no_finite_authority(expression):
    # Deliberately malformed raw API input, never a defined C witness.
    result = condition_smt.check_integer_narrowing(code(expression), function_name="Read", language="c")
    assert not result.narrowing_found and result.witness is None and result.solver_status is None
    assert "finite LP64 expression model" not in result.reasoning


def test_earlier_statement_prevents_new_witness():
    result = query(code("n + 32767", before="  int previous=0;\n"))
    assert not result.narrowing_found and result.witness is None


def test_later_addition_keeps_existing_first_initializer_scope():
    source = code("n + 32640").replace("}\n", "  short later=n+32767;\n}\n")
    result = query(source)
    assert not result.narrowing_found and result.witness is None


def test_multiple_initializers_gain_no_new_finite_authority():
    result = query("void Read(signed char n){short out=n+32767,other=n;}")
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("source,language", [
    ("void Read(signed char *n){short out=*n+32767;}", "c"),
    ("void Read(signed char &n){short out=n+32767;}", "cpp"),
])
def test_non_byvalue_parameter_gains_no_builtin_model(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("parameter,increment,destination,expected", [
    ("signed char", 32767, "short", "confirmed"),
    ("unsigned char", 32767, "short", "confirmed"),
    ("signed char", 32640, "short", "inconclusive"),
    ("signed char", 32641, "short", "confirmed"),
    ("unsigned char", 32512, "short", "inconclusive"),
    ("unsigned char", 32513, "short", "confirmed"),
    ("signed char", 1, "unsigned short", "confirmed"),
    ("signed char", 128, "unsigned short", "inconclusive"),
])
def test_actual_sweep_consumer_is_diagnostic(parameter, increment, destination, expected):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(f"n + {increment}", parameter, destination),
        hypothesis="promoted byte addition assigned to short")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details, result
        assert "finite LP64 expression model" in result.details["reasoning"], result
