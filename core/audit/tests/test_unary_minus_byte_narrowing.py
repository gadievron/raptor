"""Finite diagnostic recall for promoted unary minus of an unsigned byte.

No C/C++ program runs. Unsupported absence is legacy noncoverage, not a
source-safety assertion. These tests require ordinary original grammars;
only the wider-storage legacy query uses the retained owned SMT fixture.
"""

import pytest

from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser


def code(expression="-n", parameter="unsigned char", destination="unsigned char", before="", name="n"):
    return f"void Read({parameter} {name}) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, "original required grammar unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def assert_negation_loss(result, name="n"):
    assert result.narrowing_found is True and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == "unsigned char" and result.dest_width == 8
    assert result.assign_line == 2
    value = result.witness[name]
    assert type(value) is int and 0 <= value <= 255
    # Independent subtraction and modular conversion, not the implementation's
    # enumeration or a textual label used as the numerical oracle.
    result_value = 0 - value
    converted = result_value % (2 ** 8)
    assert -(2 ** 31) <= result_value < 2 ** 31
    assert not 0 <= result_value <= 255
    assert converted != result_value
    assert value == 1 and result_value == -1 and converted == 255
    # Zero is fitting and must never be selected as the first loss witness.
    assert 0 - 0 == 0 and 0 <= 0 - 0 <= 255
    assert "int negation -1" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("expression", ["-n", "- n"], ids=["plain", "spaced"])
def test_original_api_first_valid_negation_loss(expression, language):
    assert_negation_loss(query(code(expression), language))


def test_exact_parameter_name_is_used_instead_of_a_fixed_n_label():
    assert_negation_loss(query(code("-value", name="value")), "value")


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("expression", ["n", "+n"], ids=["copy", "unary-plus"])
def test_copy_and_unary_plus_keep_fitting_byte_values(expression, language):
    assert 0 <= 0 and 255 <= 255
    result = query(code(expression), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
def test_existing_complement_loss_and_reason_are_preserved(language):
    result = query(code("~n"), language)
    assert result.narrowing_found and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 8
    value = result.witness["n"]
    assert value == 0
    complemented = ~value
    assert complemented == -1 and complemented % 256 == 255
    assert not 0 <= complemented <= 255
    assert "int complement -1" in result.reasoning
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("destination, bounds", [("short", (-32768, 32767)), ("int", (-2147483648, 2147483647))], ids=["short", "int"])
def test_signed_wider_targets_fit_complete_negation_envelope(destination, bounds, language):
    minimum, maximum = 0 - 255, 0 - 0
    assert bounds[0] <= minimum <= maximum <= bounds[1]
    result = query(code(destination=destination), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("expression", ["-(n)", "-n + 0"], ids=["wrapped-operand", "compound-result"])
def test_unadmitted_shapes_gain_no_new_finite_authority(expression):
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("parameter,destination", [("volatile unsigned char", "unsigned char"), ("unsigned char", "volatile unsigned char")], ids=["volatile-input", "qualified-destination"])
def test_existing_qualifier_boundaries_gain_no_finite_authority(parameter, destination):
    result = query(code(parameter=parameter, destination=destination))
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source,neighbor", [
    ("typedef unsigned char Byte;void Read(Byte n){unsigned char out=-n;}", "typedef unsigned char Byte;void Read(Byte n){unsigned char out=n;}"),
    ("void Read(unsigned char n __attribute__((mode(SI)))){unsigned char out=-n;}", "void Read(unsigned char n __attribute__((mode(SI)))){unsigned char out=n;}"),
    ("static void Read(unsigned char n){unsigned char out=-n;}", "static void Read(unsigned char n){unsigned char out=n;}"),
], ids=["alias", "width-modifier", "header-modifier"])
def test_unknown_binding_or_header_matches_bare_neighbor_without_new_authority(source, neighbor):
    result, old = query(source), query(neighbor)
    assert result.narrowing_found is old.narrowing_found
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source", [
    "void Read(unsigned char n){int prior=0;unsigned char out=-n;}",
    "void Read(unsigned char n){unsigned char out=-n,other=n;}",
    "void Read(unsigned char n){unsigned char first=n;unsigned char later=-n;}",
], ids=["earlier-statement", "multiple-initializers", "later-initializer"])
def test_existing_first_single_initializer_boundary_is_preserved(source):
    result = query(source)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


def test_unresolved_prefix_neighbor_is_not_the_parameter_identity():
    result = query("void Read(unsigned char n){unsigned char out=-nn;}")
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.usefixtures("owned_smt_subprocess")
def test_wider_source_keeps_original_storage_diagnostic_without_new_negation_credit():
    result = query(code(parameter="unsigned short"))
    neighbor = query(code("n", parameter="unsigned short"))
    assert result.narrowing_found is neighbor.narrowing_found
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language, suffix", [("c", ".c"), ("cpp", ".cpp")], ids=["c", "cpp"])
@pytest.mark.parametrize("expression, expected", [("-n", "confirmed"), ("n", "inconclusive"), ("~n", "confirmed")], ids=["negation", "copy", "complement"])
def test_actual_sweep_retains_diagnostic_only_grade(language, suffix, expression, expected):
    source = code(expression)
    query(source, language)
    result = sweep._run_smt_verb_inner(file_path="numeric" + suffix, function_name="Read", verb="check-integer-narrowing", source=source, hypothesis="promoted byte unary result assigned to byte")
    assert result.outcome == expected
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        value = result.details["witness"]["n"]
        computed = 0 - value if expression == "-n" else ~value
        assert not 0 <= computed <= 255
        assert computed % 256 != computed
        assert "solver_status" not in result.details
