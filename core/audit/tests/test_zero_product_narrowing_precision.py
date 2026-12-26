"""Exact builtin zero-product initializer diagnostics, not source proofs.

Uses the original real SMT/JSON fixture; its confinement substitution is not
native ABI or source-program execution qualification. Unsupported forms below
retain diagnostic policy without claiming their C evaluation is defined.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out = {expression};\n}}\n"


def query(source, language="c", named=True):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source,
        function_name="Read" if named else None, language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,parameter,destination", [
    ("n * 0", "unsigned", "unsigned char"),
    ("0 * n", "unsigned", "unsigned char"),
    ("n * 0", "int", "unsigned char"),
    ("0 * n", "int", "signed char"),
    ("n * 0", "unsigned long long", "signed char"),
    ("0 * n", "long long", "unsigned char"),
    ("n * 0", "unsigned short", "unsigned char"),
    ("0 * n", "const unsigned", "unsigned char"),
    ("n * 0", "unsigned", "const unsigned char"),
    ("0 * n", "unsigned", "volatile unsigned char"),
])
def test_original_api_exact_zero_result(expression, parameter, destination, language):
    assert query(code(expression, parameter, destination), language).narrowing_found is False


@pytest.mark.parametrize("expression,parameter", [
    ("n", "unsigned"), ("n * 1", "unsigned"), ("1 * n", "unsigned"),
    ("n * 2", "unsigned"), ("(n * 0) + n", "unsigned"),
    ("0 * (n + 1)", "unsigned"), ("n * 0U", "unsigned"),
    ("n * 00", "unsigned"), ("n * (0)", "unsigned"),
    ("(n * 0)", "unsigned"), ("n * 0", "volatile unsigned"),
])
def test_other_forms_retain_conservative_diagnostic(expression, parameter):
    assert query(code(expression, parameter)).narrowing_found


def test_later_bare_conversion_is_still_found():
    source=code("n * 0").replace("}\n", "  unsigned char later=n;\n}\n")
    result=query(source)
    assert result.narrowing_found and result.assign_line==3


def test_earlier_statement_prevents_new_suppression():
    assert query(code("n * 0", before="  int previous=0;\n")).narrowing_found


def test_multiple_initializers_prevent_new_suppression():
    source="void Read(unsigned n){unsigned char out=n*0,other=n;}"
    assert query(source).narrowing_found


@pytest.mark.parametrize("source", [
    "#define unsigned signed\n"+code("n * 0"),
    "#define int long\n"+code("n * 0", "int"),
])
def test_macro_context_reports_unavailable_scope(source):
    # Existing public named-scope refusal supplies no diagnostic or proof.
    result = query(source)
    assert result.reasoning == "requested function scope unavailable", result
    assert result.narrowing_found is False, result
    assert result.solver_status is None, result
    assert result.witness is None, result


def test_unnamed_original_api():
    assert not query(code("0 * n"), named=False).narrowing_found


@pytest.mark.parametrize("parameter,expression,language", [
    ("unsigned *", "*n * 0", "c"),
    ("unsigned &", "n * 0", "cpp"),
    ("unsigned n_array[1]", "0", "c"),
])
def test_non_byvalue_no_builtin_type_observation(parameter, expression, language):
    # Pointer/reference parameters have unknown scalar type in this detector.
    source=("void Read(unsigned n[1]){unsigned char out=n[0]*0;}"
            if "n_array" in parameter else code(expression, parameter))
    result=query(source,language)
    assert result.narrowing_found is False and result.solver_status is None
    assert not evidence_grade.is_verification_evidence("smt:check-integer-narrowing")


@pytest.mark.parametrize("expression,parameter,expected", [
    ("n * 0", "unsigned", "inconclusive"),
    ("0 * n", "int", "inconclusive"),
    ("n * 1", "unsigned", "confirmed"),
    ("n * 0", "volatile unsigned", "confirmed"),
])
def test_actual_sweep_consumer_diagnostic_scope(expression, parameter, expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(expression,parameter),
        hypothesis="zero-product assigned conversion")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
