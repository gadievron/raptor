"""C++ operator spellings in the existing explicit integer-entry model.

Ordinary collection/execution requires no diagnostic pins. Original retained
owned_smt_subprocess uses real JSON/SMT and substitutes OS confinement; these
checks do not establish C execution, ABI discovery or whole-program proof.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import evidence_grade, integer_comparison, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def optional_diagnostic_pins():
    values = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_MASK_SHA256", "SMT_DIAGNOSTIC_TYPES_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    audit = Path(integer_comparison.__file__).parent
    for path, expected in zip((audit / "integer_mask_comparison.py",
                               audit / "arithmetic_expression_types.py", Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def source(expression, parameter="int", prefix=""):
    return prefix + f"int Read({parameter} n){{if({expression})return 1;return 0;}}"


def goal(expression, truth):
    return f"Comparison is always {'true' if truth else 'false'} in `{expression}`."


def query(text, expression, truth, language="cpp", abi="lp64"):
    optional_diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None
    assert not parser.parse(text.encode()).root_node.has_error, text
    return integer_comparison.check_integer_comparison(text, goal(expression, truth),
                                                       language=language, integer_abi=abi)


def assert_mask_property(result, truth):
    assert result["comparison_status"] == "checked", result
    assert result["matches_claim"] is True and result["constant_truth"] is truth
    assert result["entry_witness_validated"] is True
    assert result["checked_property"] == "constant-mask-comparison"
    assert result["proof_scope"] == "function-entry-source-model"


@pytest.mark.parametrize("expression,truth", [
    pytest.param("(n & 5) == 2", False, id="punctuation-equality"),
    pytest.param("(n bitand 5) == 2", False, id="inner-word-equality"),
    pytest.param("(n & 5) != 2", True, id="punctuation-inequality"),
    pytest.param("(n bitand 5) != 2", True, id="inner-word-inequality"),
    pytest.param("(n & 5) not_eq 2", True, id="outer-word-inequality"),
    pytest.param("(n bitand 5) not_eq 2", True, id="both-word-inequality"),
])
def test_original_api_noncontiguous_mask_bit_hole(expression, truth):
    # Mask0101 cannot produce0010: bit1 is absent from the mask. Its exact
    # possible values are0,1,4,5; an interval0..5 would incorrectly include2.
    assert 5 == 0b0101 and 2 == 0b0010 and (2 & ~5) != 0
    assert_mask_property(query(source(expression), expression, truth), truth)


@pytest.mark.parametrize("actual,claimed,truth", [
    pytest.param("(n bitand 5) == 2", "(n & 5) == 2", False, id="word-source-punctuation-claim"),
    pytest.param("(n & 5) == 2", "(n bitand 5) == 2", False, id="punctuation-source-word-claim"),
    pytest.param("(n bitand 5) not_eq 2", "(n & 5) != 2", True, id="both-source-punctuation-claim"),
    pytest.param("(n & 5) != 2", "(n bitand 5) not_eq 2", True, id="punctuation-source-both-claim"),
])
def test_single_site_source_and_claim_spellings_share_objective(actual, claimed, truth):
    assert_mask_property(query(source(actual), claimed, truth), truth)


@pytest.mark.parametrize("first,second,truth", [
    pytest.param("(n & 5) == 2", "(n bitand 5) == 2", False, id="mixed-inner-spellings"),
    pytest.param("(n & 5) != 2", "(n & 5) not_eq 2", True, id="mixed-outer-spellings"),
    pytest.param("(n & 5) != 2", "(n bitand 5) not_eq 2", True, id="mixed-both-spellings"),
    pytest.param("(n & 5) == 2", "(n & 5) == 2", False, id="existing-punctuation-ambiguity"),
])
def test_mixed_spelling_sites_remain_ambiguous(first, second, truth):
    text = f"int Read(int n){{if({first})return 1;if({second})return 2;return 0;}}"
    result = query(text, first, truth)
    assert result["comparison_status"] == "unavailable" and result["matches_claim"] is None
    # For mixed forms this is newly conservative site identity, separately
    # classified from missing-alias recall. It is not an old wrong proof.


@pytest.mark.parametrize("expression,truth", [
    pytest.param("(n bitand 5) == 1", True, id="reachable-equality-not-always-true"),
    pytest.param("(n bitand 5) == 1", False, id="reachable-equality-not-always-false"),
    pytest.param("(n bitand 5) not_eq 1", True, id="reachable-inequality-not-always-true"),
])
def test_reachable_mask_value_does_not_become_constant(expression, truth):
    assert (0 & 5) != 1 and (1 & 5) == 1
    result = query(source(expression), expression, truth)
    assert result["matches_claim"] is not True


@pytest.mark.parametrize("parameter,width,signed", [
    pytest.param("int", 32, True, id="int32"),
    pytest.param("unsigned int", 32, False, id="uint32"),
    pytest.param("signed char", 32, True, id="signed-byte-promotes"),
    pytest.param("unsigned char", 32, True, id="unsigned-byte-promotes"),
    pytest.param("long", 64, True, id="signed-long64"),
    pytest.param("unsigned long", 64, False, id="unsigned-long64"),
])
def test_shared_pure_type_path_through_public_numeric_comparison(parameter, width, signed):
    # Exercise the existing shared pure type helper only through its actual
    # source-bound public consumer. No fabricated model or type backend.
    for expression in ("(n & 5) == 2", "(n bitand 5) == 2"):
        result = query(source(expression, parameter), expression, False)
        assert_mask_property(result, False)
        assert result["source_operation"]["comparison_width"] == width
        assert result["source_operation"]["comparison_signed"] is signed


@pytest.mark.parametrize("parameter", ["signed char", "unsigned char"], ids=["signed-byte", "unsigned-byte"])
def test_masking_uses_promoted_integer_bits_before_negative_comparison(parameter):
    expression = "(n bitand 255) == -1"
    assert (-1 & 255) == 255 and 255 != -1
    result = query(source(expression, parameter), expression, False)
    assert_mask_property(result, False)
    assert result["source_operation"]["comparison_width"] == 32
    assert result["source_operation"]["comparison_signed"] is True


@pytest.mark.parametrize("parameter", ["const int", "volatile int"], ids=["const-source", "volatile-source"])
def test_existing_qualifier_admission_policy_matches_punctuation(parameter):
    punct, alias = "(n & 5) == 2", "(n bitand 5) == 2"
    a, b = query(source(punct, parameter), punct, False), query(source(alias, parameter), alias, False)
    assert (a["comparison_status"], a["matches_claim"]) == (b["comparison_status"], b["matches_claim"])


@pytest.mark.parametrize("expression", [
    pytest.param("(n bitand MASK) == 2", id="symbolic-mask"),
    pytest.param("(n bitand -1) == 2", id="negative-mask"),
    pytest.param("(n bitand 5U) == 2", id="suffixed-mask"),
    pytest.param("(n bitand 2147483648) == 2", id="outside-small-int-literals"),
    pytest.param("(n bitand 5) < 2", id="relational-mask-not-added"),
    pytest.param("n bitand 5 == 2", id="ungrouped-precedence-not-rewritten"),
])
def test_existing_mask_shape_and_literal_refusals(expression):
    result = query(source(expression, prefix="int MASK;"), expression, False)
    assert result["comparison_status"] == "unavailable" and result["matches_claim"] is None


@pytest.mark.parametrize("text", [
    pytest.param(source("(n bitand 5) == 2", "Number", "typedef int Number;"), id="alias-type"),
    pytest.param(source("(n bitand 5) == 2", "Token", "struct Token{};int operator&(Token,int);"), id="overloaded-unknown-type"),
    pytest.param("int Read(unsigned n){if(n<0){if((n bitand 5)==2)return 1;}return 0;}", id="infeasible-entry"),
])
def test_type_and_entry_context_refusals(text):
    expression = "(n bitand 5) == 2"
    result = query(text, expression, False)
    assert result["comparison_status"] == "unavailable" and result["matches_claim"] is None


@pytest.mark.parametrize("abi", [None, "unknown"], ids=["missing-ABI", "unknown-ABI"])
def test_explicit_integer_layout_remains_required(abi):
    expression = "(n bitand 5) == 2"
    assert query(source(expression), expression, False, abi=abi)["matches_claim"] is None


@pytest.mark.parametrize("name", ["bitand", "not_eq", "bitand5"], ids=["C-bitand-name", "C-not-equal-name", "CPP-word-prefix"])
def test_word_identifiers_never_supply_literal_mask_or_comparison(name):
    language = "cpp" if name == "bitand5" else "c"
    expression = f"(n & {name}) == 2"
    result = query(source(expression, prefix=f"int {name};"), expression, False, language)
    assert result["comparison_status"] == "unavailable" and result["matches_claim"] is None


@pytest.mark.parametrize("expression,truth,expected", [
    pytest.param("(n & 5) == 2", False, "confirmed", id="punctuation-control"),
    pytest.param("(n bitand 5) == 2", False, "confirmed", id="inner-word-recall"),
    pytest.param("(n & 5) not_eq 2", True, "confirmed", id="outer-word-recall"),
    pytest.param("(n bitand 5) not_eq 2", True, "confirmed", id="both-word-recall"),
    pytest.param("(n bitand 5) == 1", True, "inconclusive", id="reachable-nonconstant-control"),
])
def test_public_sweep_preserves_existing_source_entry_model(expression, truth, expected):
    text = source(expression)
    query(text, expression, truth)
    result = sweep.run_smt_verb_direct(file_path="numeric.cpp", function_name="Read",
        verb="check-integer-comparison", source=text, hypothesis=goal(expression, truth), integer_abi="lp64")
    assert result.outcome == expected, result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert result.details["matches_claim"] is True
        assert result.details["proof_scope"] == "function-entry-source-model"
        assert result.details["checked_property"] == "constant-mask-comparison"
    else:
        assert result.details.get("matches_claim") is not True
