"""Finite byte-result spelling coverage, not C execution or source proof.

Ordinary collection and execution need no diagnostic environment pins. The
retained owned_smt_subprocess fixture uses real JSON/SMT and substitutes OS
confinement. Unsupported absence is noncoverage, never a safety verdict.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def optional_diagnostic_pins():
    keys = ("SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256")
    values = tuple(os.environ.get(key) for key in keys)
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    paths = (Path(condition_smt.__file__), Path(__file__))
    for path, expected in zip(paths, values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def code(expression, parameter="unsigned char", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="cpp"):
    optional_diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


@pytest.mark.parametrize("word,punctuation,constant,loss", [
    pytest.param("bitor", "|", 0, False, id="or-zero"),
    pytest.param("xor", "^", 0, False, id="xor-zero"),
    pytest.param("bitor", "|", 1, False, id="or-one"),
    pytest.param("xor", "^", 1, False, id="xor-one"),
    pytest.param("bitor", "|", 255, False, id="or-byte-max"),
    pytest.param("xor", "^", 255, False, id="xor-byte-max"),
    pytest.param("bitor", "|", 256, True, id="or-first-loss"),
    pytest.param("xor", "^", 256, True, id="xor-first-loss"),
    pytest.param("bitor", "|", 32767, True, id="or-cap-loss"),
    pytest.param("xor", "^", 32767, True, id="xor-cap-loss"),
])
def test_original_api_binary_aliases(word, punctuation, constant, loss):
    # For 0..255, literals <=255 stay in a byte; 256 and32767 set high bits
    # even at n=0. This witness is independent of the finite implementation.
    assert (constant > 255) is loss
    symbolic = query(code(f"n {punctuation} {constant}"))
    result = query(code(f"n {word} {constant}"))
    assert result.narrowing_found is loss
    assert result.narrowing_found is symbolic.narrowing_found
    assert result.solver_status is None
    if loss:
        assert result.source_type == "int" and result.source_width == 32
        assert result.dest_width == 8 and result.witness == {"n": 0}
        assert 255 < constant < 2 ** 31
        assert "finite LP64 expression model" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
    else:
        assert result.witness is None


@pytest.mark.parametrize("destination", ["unsigned char", "signed char"])
def test_complement_alias_promoted_negative_result(destination):
    result = query(code("compl n", destination=destination))
    neighbor = query(code("~n", destination=destination))
    # n=0 has infinite-integer complement -1, fitting signed8; signed8 first
    # loses at n=128 -> -129. Unsigned8 first loses at n=0 -> -1.
    n, expected = (0, -1) if destination == "unsigned char" else (128, -129)
    low, high = (0, 255) if destination == "unsigned char" else (-128, 127)
    assert ~n == expected and not low <= expected <= high
    assert result.narrowing_found and neighbor.narrowing_found
    assert result.witness == {"n": n} and result.solver_status is None
    assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 8
    assert "not a solver SAT or source proof" in result.reasoning


@pytest.mark.parametrize("expression,parameter,destination", [
    pytest.param("n bitor 256", "signed char", "unsigned char", id="signed-or-not-added"),
    pytest.param("n xor 256", "unsigned char", "signed char", id="signed-xor-target-not-added"),
    pytest.param("compl n", "signed char", "signed char", id="signed-complement-not-added"),
    pytest.param("compl n", "unsigned char", "short", id="complement-short-fit"),
    pytest.param("n bitor 256", "unsigned char", "short", id="or-short-fit"),
    pytest.param("n xor 256", "unsigned char", "unsigned short", id="xor-ushort-fit"),
])
def test_existing_domain_and_target_boundaries(expression, parameter, destination):
    result = query(code(expression, parameter, destination))
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("source", [
    pytest.param(code("n bitor 256", parameter="volatile unsigned char"), id="volatile-source"),
    pytest.param(code("n xor 256", before="  int previous=0;\n"), id="earlier-initializer"),
    pytest.param("void Read(unsigned char n){unsigned char other=0, out=n bitor 256;}", id="multiple-declarators"),
    pytest.param("void Read(unsigned char n){if(n){unsigned char out=compl n;}}", id="nested-initializer"),
    pytest.param("void Read(unsigned char *n){unsigned char out=n bitor 256;}", id="pointer-shape-only"),
    pytest.param("void Read(unsigned char &n){unsigned char out=n xor 256;}", id="reference-shape-only"),
    pytest.param("void Read(unsigned char n[1]){unsigned char out=compl n;}", id="array-shape-only"),
    pytest.param("void Read(unsigned char n){unsigned char __attribute__((mode(HI))) out=n bitor 256;}", id="destination-width-attribute"),
])
def test_existing_admission_refusals(source):
    # Declarator rows test syntax/admission only, not well-typed source values.
    result = query(source)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("word,punctuation", [("bitor", "|"), ("xor", "^"), ("compl", "~")])
def test_existing_const_qualifier_policy_matches_punctuation(word, punctuation):
    expression = f"{word} n" if word == "compl" else f"n {word} 256"
    ordinary = f"{punctuation}n" if word == "compl" else f"n {punctuation} 256"
    a = query(code(expression, parameter="const unsigned char"))
    b = query(code(ordinary, parameter="const unsigned char"))
    assert a.narrowing_found is b.narrowing_found


@pytest.mark.parametrize("name", ["bitor256", "xor256", "compln"])
def test_whole_word_identifier_collisions(name):
    result = query(f"unsigned char {name};\nvoid Read(unsigned char n){{unsigned char out=n+{name};}}")
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("name", ["bitor", "xor", "compl"])
def test_c_word_names_are_identifiers(name):
    result = query(f"unsigned char {name};\nvoid Read(unsigned char n){{unsigned char out=n+{name};}}", "c")
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression,expected", [
    pytest.param("n bitor 256", "confirmed", id="or-loss"),
    pytest.param("n xor 256", "confirmed", id="xor-loss"),
    pytest.param("compl n", "confirmed", id="complement-loss"),
    pytest.param("n bitor 255", "inconclusive", id="or-fitting"),
    pytest.param("n xor 1", "inconclusive", id="xor-fitting"),
])
def test_original_sweep_diagnostic_grade(expression, expected):
    source = code(expression)
    query(source)
    result = sweep.run_smt_verb_direct(file_path="numeric.cpp", function_name="Read",
        verb="check-integer-narrowing", source=source,
        hypothesis="finite promoted byte expression assigned to byte")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert result.details["source_type"] == "int" and result.details["source_width"] == 32
        assert result.details["dest_width"] == 8
        assert "not a solver SAT or source proof" in result.details["reasoning"]


@pytest.mark.parametrize("expression", [
    pytest.param("n bitor 256U", id="suffix-not-added"),
    pytest.param("n xor 32768", id="above-cap-not-added"),
    pytest.param("n bitor -1", id="signed-literal-not-added"),
    pytest.param("(n xor 256)", id="whole-group-not-added"),
    pytest.param("n bitor 256 bitor 1", id="compound-not-added"),
])
def test_literal_and_complete_expression_limits(expression):
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None


def test_prior_effect_policy_matches_existing_operator():
    # The existing first-initializer gate excludes a prior update statement.
    a = query(code("n bitor 256", before="  n += 1;\n"))
    b = query(code("n | 256", before="  n += 1;\n"))
    assert not a.narrowing_found and not b.narrowing_found
