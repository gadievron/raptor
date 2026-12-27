"""Signed-byte negation bounds in C and C++.

Check the promoted mathematical result without assuming a value after
conversion back to a signed-byte destination.
"""

import pytest

from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser


def code(expression="-n", parameter="signed char", destination="signed char", name="n"):
    return f"void Read({parameter} {name}) {{\n  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, "original required grammar unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def assert_negation_loss(result, name="n"):
    assert result.narrowing_found is True and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32
    assert result.dest_type == "signed char" and result.dest_width == 8
    assert result.assign_line == 2
    value = result.witness[name]
    assert type(value) is int and value == -128
    computed = 0 - value
    assert computed == 128 and -2147483648 <= computed <= 2147483647
    assert not -128 <= computed <= 127
    # Adjacent source -127 gives127, so it fits. No converted signed value
    # is asserted for the out-of-range128 result.
    assert 0 - (-127) == 127 and -128 <= 0 - (-127) <= 127
    assert 0 - 0 == 0


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("expression", ["-n", "- n"], ids=["plain", "spaced"])
def test_original_api_promoted_minimum_loss(expression, language):
    assert_negation_loss(query(code(expression), language))


def test_exact_parameter_identity():
    assert_negation_loss(query(code("-value", name="value")), "value")


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("expression, envelope", [("n", (-128, 127)), ("+n", (-128, 127)), ("~n", (-128, 127))], ids=["copy", "unary-plus", "complement"])
def test_existing_fitting_byte_results(expression, envelope, language):
    assert -128 <= envelope[0] <= envelope[1] <= 127
    if expression == "~n":
        assert ~(-128) == 127 and ~127 == -128
    result = query(code(expression), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("language", ["c", "cpp"], ids=["c", "cpp"])
@pytest.mark.parametrize("destination, bounds", [("short", (-32768, 32767)), ("int", (-2147483648, 2147483647))], ids=["short", "int"])
def test_wider_signed_target_fits_complete_negation(destination, bounds, language):
    low, high = 0 - 127, 0 - (-128)
    assert (low, high) == (-127, 128)
    assert bounds[0] <= low <= high <= bounds[1]
    result = query(code(destination=destination), language)
    assert not result.narrowing_found and result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("parameter,destination", [("volatile signed char", "signed char"), ("signed char", "volatile signed char")], ids=["volatile-input", "qualified-destination"])
def test_qualifier_boundaries_gain_no_finite_authority(parameter, destination):
    result = query(code(parameter=parameter, destination=destination))
    neighbor = query(code("n", parameter=parameter, destination=destination))
    assert result.narrowing_found is neighbor.narrowing_found
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source,neighbor", [
    ("typedef signed char Byte;void Read(Byte n){signed char out=-n;}", "typedef signed char Byte;void Read(Byte n){signed char out=n;}"),
    ("void Read(signed char n __attribute__((mode(SI)))){signed char out=-n;}", "void Read(signed char n __attribute__((mode(SI)))){signed char out=n;}"),
    ("static void Read(signed char n){signed char out=-n;}", "static void Read(signed char n){signed char out=n;}"),
], ids=["alias", "width-modifier", "header-modifier"])
def test_unknown_binding_matches_bare_neighbor(source, neighbor):
    result, old = query(source), query(neighbor)
    assert result.narrowing_found is old.narrowing_found
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("source", [
    "void Read(signed char n){int prior=0;signed char out=-n;}",
    "void Read(signed char n){signed char out=-n,other=n;}",
    "void Read(signed char n){signed char first=n;signed char later=-n;}",
], ids=["earlier-statement", "multiple-initializers", "later-initializer"])
def test_first_single_initializer_boundary_retains_current_behavior(source):
    result = query(source)
    assert not result.narrowing_found and result.witness is None
    assert "finite LP64 expression model" not in result.reasoning


@pytest.mark.parametrize("language,suffix", [("c", ".c"), ("cpp", ".cpp")], ids=["c", "cpp"])
@pytest.mark.parametrize("expression,expected", [("-n", "confirmed"), ("n", "inconclusive"), ("~n", "inconclusive")], ids=["negation", "copy", "complement"])
def test_actual_sweep_keeps_diagnostic_only_grade(language, suffix, expression, expected):
    source = code(expression)
    query(source, language)
    result = sweep._run_smt_verb_inner(file_path="numeric" + suffix, function_name="Read", verb="check-integer-narrowing", source=source, hypothesis="promoted signed-byte unary result assigned to signed byte")
    assert result.outcome == expected
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        value = result.details["witness"]["n"]
        assert type(value) is int and value == -128
        computed = 0 - value
        assert computed == 128 and not -128 <= computed <= 127
        assert "solver_status" not in result.details
