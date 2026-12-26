"""Builtin C++ bool conversions assign zero or one, not wide operand bits.

Uses the original parsed API and owned JSON/SMT fixture. Source fixtures are
inert text; no C++ program or compiler is executed. The fixture substitutes
OS confinement, and these diagnostic checks do not qualify a sandbox.
"""
import hashlib
import os
from pathlib import Path

import pytest

from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess", "optional_diagnostic_pins")


@pytest.fixture
def optional_diagnostic_pins():
    names = ("SMT_CPP_BOOL_ROOT", "SMT_CPP_BOOL_CONDITION_SHA", "SMT_CPP_BOOL_GUARDS_SHA", "SMT_CPP_BOOL_TEST_SHA")
    present = [name in os.environ for name in names]
    if not any(present):
        return
    assert all(present), "partial diagnostic pins must refuse"
    root = Path(os.environ[names[0]]).resolve(strict=True)
    source = root / "core/audit/condition_smt.py"
    assert Path(condition_smt.__file__).resolve(strict=True) == source.resolve(strict=True)
    for path, name in ((source, names[1]), (root / "core/audit/narrowing_guards.py", names[2]), (Path(__file__), names[3])):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == os.environ[name]


def code(expression, destination="unsigned char", parameter="unsigned long long", before="", tail="", prefix=""):
    return prefix + f"void Read({parameter} wide) {{\n{before}  {destination} out = {expression};\n{tail}}}\n"


def query(source):
    parser = _get_parser("cpp")
    assert parser is not None, "required original CPP grammar unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language="cpp")


@pytest.mark.parametrize("expression", ["bool(wide)", "(bool)wide", "static_cast<bool>(wide)"])
@pytest.mark.parametrize("destination", ["short", "int", "unsigned char"])
def test_builtin_bool_conversion_fits_destination(expression, destination):
    # Both possible assigned values 0 and 1 are representable in each target.
    result = query(code(expression, destination))
    assert result.narrowing_found is False, result.reasoning
    assert result.witness is None
    assert result.solver_status is None


@pytest.mark.parametrize("expression", ["wide", "(unsigned long long)wide", "static_cast<unsigned long long>(wide)", "bool(wide) + wide"])
def test_wide_value_neighbors_keep_their_diagnostic(expression):
    # wide=65536 cannot fit any proposed unsigned-char target; converting only
    # one subexpression to bool does not bound the separate wide contribution.
    result = query(code(expression))
    assert result.narrowing_found, result.reasoning


@pytest.mark.parametrize("expression", ["bool(wide)", "(bool)wide", "static_cast<bool>(wide)"])
def test_boolean_site_does_not_hide_later_raw_site(expression):
    result = query(code(expression, tail="  unsigned char later = wide;\n"))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 3


@pytest.mark.parametrize("source", [
    code("bool(wide)", before="  int previous = 0;\n"),
    code("(bool)wide", parameter="volatile unsigned long long"),
    code("static_cast<bool>(wide)", destination="unsigned char __attribute__((mode(HI)))"),
])
def test_finite_rule_does_not_expand_existing_admission(source):
    # Even though a genuine builtin bool result fits, this proposed finite
    # refinement deliberately grants no new credit outside its existing
    # first-single-initializer, unqualified-width context. A warning here is
    # the preserved diagnostic fallback, not proof this expression loses bits.
    assert query(source).narrowing_found


@pytest.mark.parametrize("expression,prefix", [
    ("static_cast<Wide>(wide)", "using Wide = unsigned long long;\n"),
    ("Box{wide}", "struct Box { unsigned long long value; operator unsigned long long() const { return value; } };\n"),
])
def test_non_boolean_alias_and_class_results_keep_possible_wide_values(expression, prefix):
    # Neither target is builtin bool. Box's declared conversion preserves its
    # field and Wide aliases the original wide type; do not infer 0/1 here.
    assert query(code(expression, prefix=prefix)).narrowing_found


@pytest.mark.parametrize("expression,expected", [
    ("bool(wide)", "inconclusive"),
    ("(bool)wide", "inconclusive"),
    ("static_cast<bool>(wide)", "inconclusive"),
    ("wide", "confirmed"),
])
def test_actual_sweep_retains_diagnostic_scope(expression, expected):
    source = code(expression)
    query(source)
    result = sweep._run_smt_verb_inner(file_path="numeric.cpp", function_name="Read", verb="check-integer-narrowing", source=source, hypothesis="numeric conversion")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
