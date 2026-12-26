"""Future finite LP64 complement diagnostics; no source/SAT proof.

Original owned JSON/SMT fixture substitutes OS confinement. Unsupported absence
is legacy model noncoverage, not a safety assertion.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser
pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression="~n", parameter="unsigned char", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,destination", [
    ("unsigned char", "unsigned char"),
    ("unsigned char", "signed char"),
    ("const unsigned char", "unsigned char"),
    ("unsigned char", "volatile unsigned char"),
])
def test_original_api_finite_complement_loss(parameter, destination, language):
    result = query(code(parameter=parameter, destination=destination), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 8
    value = result.witness["n"]
    assert 0 <= value <= 255
    # Replay with independent bitwise operation, not implementation -n-1.
    complement = ~value
    low, high = (-128, 127) if destination == "signed char" else (0, 255)
    assert -(1 << 31) <= complement < (1 << 31)
    assert not low <= complement <= high
    assert f"int complement {complement}" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,parameter,destination", [
    ("~n", "unsigned char", "short"),
    ("~n", "unsigned char", "int"),
    ("~n", "signed char", "signed char"),
    ("n", "unsigned char", "unsigned char"),
])
def test_fitting_or_copy_neighbors(expression, parameter, destination, language):
    if expression == "~n":
        values = range(256) if parameter == "unsigned char" else range(-128, 128)
        low, high = (-128, 127) if destination == "signed char" else (-32768, 32767)
        assert all(low <= ~value <= high for value in values)
    result = query(code(expression, parameter, destination), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression,parameter", [
    ("(~n)", "unsigned char"), ("~(n)", "unsigned char"),
    ("~~n", "unsigned char"), ("~n + 0", "unsigned char"),
    ("~n", "volatile unsigned char"),
])
def test_unadmitted_forms_no_new_authority(expression, parameter):
    result = query(code(expression, parameter))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("source,neighbor", [
    ("typedef unsigned char Byte;void Read(Byte n){unsigned char out=~n;}",
     "typedef unsigned char Byte;void Read(Byte n){unsigned char out=n;}"),
    ("void Read(unsigned char n __attribute__((mode(SI)))){unsigned char out=~n;}",
     "void Read(unsigned char n __attribute__((mode(SI)))){unsigned char out=n;}"),
    ("void Read(unsigned char n){unsigned char __attribute__((mode(QI))) out=~n;}",
     "void Read(unsigned char n){unsigned char __attribute__((mode(QI))) out=n;}"),
    ("static void Read(unsigned char n){unsigned char out=~n;}",
     "static void Read(unsigned char n){unsigned char out=n;}"),
])
def test_unknown_alias_modifier_header_no_finite_authority(source, neighbor, language):
    result, old = query(source, language), query(neighbor, language)
    assert result.narrowing_found is old.narrowing_found
    assert result.witness is None and "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source,language", [
    ("void Read(unsigned char *n){unsigned char out=~*n;}", "c"),
    ("void Read(unsigned char &n){unsigned char out=~n;}", "cpp"),
    ("void Read(unsigned char n){int prior=0;unsigned char out=~n;}", "c"),
    ("void Read(unsigned char n){unsigned char out=~n,other=n;}", "c"),
    ("void Read(unsigned char n){unsigned char first=n;unsigned char later=~n;}", "c"),
    ("#define INVERT(x) (~(x))\nvoid Read(unsigned char n){unsigned char out=INVERT(n);}", "c"),
])
def test_binding_first_initializer_macro_limits(source, language):
    result = query(source, language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("destination,expected", [
    ("unsigned char", "confirmed"), ("signed char", "confirmed"),
    ("short", "inconclusive"),
])
def test_actual_sweep_diagnostic_only(destination, expected):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(destination=destination),
        hypothesis="promoted byte complement result assigned to byte")
    assert result.outcome == expected
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert "finite LP64 expression model" in result.details["reasoning"]
