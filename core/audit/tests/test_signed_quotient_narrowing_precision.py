"""Assigned signed-short quotients; diagnostic precision, not source proofs.

The original owned fixture retains real JSON/SMT and substitutes OS confinement.
Unsupported-context comparisons below preserve old diagnostic/noncoverage policy;
old width witnesses are not claimed to replay a quotient or source execution.
"""
from fractions import Fraction
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="short", destination="signed char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("parameter,divisor,destination,endpoints", [
    ("short", 32767, "signed char", (-1, 1)),
    ("short", 256, "signed char", (-128, 127)),
    ("short", 257, "signed char", (-127, 127)),
    ("short", 512, "signed char", (-64, 63)),
    ("signed short", 32767, "signed char", (-1, 1)),
    ("short int", 256, "signed char", (-128, 127)),
    ("const short", 32767, "signed char", (-1, 1)),
    ("short", 32767, "const signed char", (-1, 1)),
    ("short", 256, "volatile signed char", (-128, 127)),
])
def test_original_api_whole_signed_quotient_fits(parameter, divisor, destination, endpoints, language):
    # Rational conversion truncates toward zero, independently of the
    # implementation's positive-magnitude integer endpoint calculation.
    rational_endpoints = (int(Fraction(-32768, divisor)), int(Fraction(32767, divisor)))
    assert rational_endpoints == endpoints
    assert -128 <= endpoints[0] <= endpoints[1] <= 127
    assert -(1 << 31) <= -32768 and 32767 < (1 << 31) and divisor > 0
    result = query(code(f"n / {divisor}", parameter, destination), language)
    assert result.narrowing_found is False and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor,destination,endpoints", [
    (255, "signed char", (-128, 128)),
    (1, "signed char", (-32768, 32767)),
    (128, "signed char", (-256, 255)),
    (32767, "unsigned char", (-1, 1)),
    (256, "unsigned char", (-128, 127)),
    (257, "unsigned char", (-127, 127)),
])
def test_unsafe_complete_envelopes_keep_original_diagnostic(divisor, destination, endpoints, language):
    assert (int(Fraction(-32768, divisor)), int(Fraction(32767, divisor))) == endpoints
    low, high = (0, 255) if destination == "unsigned char" else (-128, 127)
    assert not low <= endpoints[0] <= endpoints[1] <= high
    # This retains the original diagnostic; its width witness is not
    # promoted to an independently replayed quotient/source witness.
    assert query(code(f"n / {divisor}", destination=destination), language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("divisor,destination,found", [
    (256, "unsigned char", False), (255, "unsigned char", True),
    (512, "signed char", False), (511, "signed char", True),
    (32767, "unsigned char", False),
])
def test_existing_unsigned_quotient_neighbors_unchanged(divisor, destination, found, language):
    assert query(code(f"n / {divisor}", "unsigned short", destination), language).narrowing_found is found


@pytest.mark.parametrize("parameter,expression,destination", [
    ("short", "n / 256U", "signed char"),
    ("short", "n / 256L", "signed char"),
    ("short", "n / 256ULL", "signed char"),
    ("short", "n / 0", "signed char"),
    ("short", "n / -1", "signed char"),
    ("short", "n / 32768", "signed char"),
    ("short", "n / (256)", "signed char"),
    ("short", "(n / 256)", "signed char"),
    ("short", "n / 256 + 0", "signed char"),
    ("short", "n / 0256", "signed char"),
    ("short", "n / 0x100", "signed char"),
    ("short", "n", "signed char"),
    ("volatile short", "n / 256", "signed char"),
    ("short", "n / 256", "char"),
])
def test_unadmitted_forms_keep_original_diagnostic(parameter, expression, destination):
    # Some expressions are undefined or fit mathematically; these are
    # unchanged leads outside the exact new rule, never safety assertions.
    assert query(code(expression, parameter, destination)).narrowing_found


@pytest.mark.parametrize("prefix,parameter,expression,bare,language", [
    ("typedef short Half;\n", "Half n", "n / 256", "n", "c"),
    ("typedef short Half;\n", "Half n", "n / 256", "n", "cpp"),
    ("", "short n __attribute__((unused))", "n / 256", "n", "c"),
    ("", "short n __attribute__((unused))", "n / 256", "n", "cpp"),
    ("", "short *n", "*n / 256", "*n", "c"),
    ("", "short &n", "n / 256", "n", "cpp"),
    ("", "char n", "n / 256", "n", "c"),
])
def test_unknown_shape_or_binding_gets_no_new_suppression(prefix, parameter, expression, bare, language):
    source = prefix + f"void Read({parameter}) {{signed char out={expression};}}"
    neighbor = prefix + f"void Read({parameter}) {{signed char out={bare};}}"
    result, old_scope_neighbor = query(source, language), query(neighbor, language)
    # Only an admission-policy comparison, not an arithmetic oracle. Unknown
    # alias/pointer/plainchar absence is not a defined/safe source proof.
    assert result.narrowing_found is old_scope_neighbor.narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_earlier_statement_prevents_new_suppression(language):
    assert query(code("n / 256", before="  int previous=0;\n"), language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_multiple_initializers_prevent_new_suppression(language):
    assert query("void Read(short n){signed char out=n/256,other=n;}", language).narrowing_found


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("later", ["n", "n / 32767"])
def test_later_conversion_keeps_original_diagnostic(later, language):
    source = code("n / 32767").replace("}\n", f"  signed char later={later};\n}}\n")
    result = query(source, language)
    assert result.narrowing_found and result.assign_line == 3


@pytest.mark.parametrize("parameter,divisor,destination,expected", [
    ("short", 32767, "signed char", "inconclusive"),
    ("short", 256, "signed char", "inconclusive"),
    ("short", 255, "signed char", "confirmed"),
    ("short", 32767, "unsigned char", "confirmed"),
    ("short", 1, "signed char", "confirmed"),
    ("unsigned short", 256, "unsigned char", "inconclusive"),
    ("unsigned short", 255, "unsigned char", "confirmed"),
    ("volatile short", 256, "signed char", "confirmed"),
])
def test_actual_sweep_consumer_is_diagnostic(parameter, divisor, destination, expected):
    result = sweep._run_smt_verb_inner(file_path="numeric.c", function_name="Read",
        verb="check-integer-narrowing", source=code(f"n / {divisor}", parameter, destination),
        hypothesis="signed short quotient assigned conversion")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only", result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
