"""Selected mask conditions retain prior facts without assuming their truth.

Uses the original typed integer-entry model and real retained JSON/SMT fixture;
no C execution, ABI discovery or whole-program proof is asserted.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import integer_comparison, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    values = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_MASK_SHA256", "SMT_DIAGNOSTIC_TYPES_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    audit = Path(integer_comparison.__file__).parent
    for path, expected in zip((audit / "integer_mask_comparison.py",
                               audit / "arithmetic_expression_types.py", Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def source(expression, restrictions=(), parameter="int", prefix=""):
    guards = "".join(f"if(n!={value})return 0;" for value in restrictions)
    return prefix + f"int Read({parameter} n){{{guards}if({expression})return 1;return 0;}}"


def query(text, expression, truth, language):
    diagnostic_pins()
    parser = _get_parser(language)
    assert parser is not None
    assert not parser.parse(text.encode()).root_node.has_error, text
    goal = f"Comparison is always {'true' if truth else 'false'} in `{expression}`."
    return integer_comparison.check_integer_comparison(
        text, goal, language=language, integer_abi="lp64")


SPELLINGS = [
    pytest.param("c", "(n & 5) != 1", id="C-punctuation"),
    pytest.param("cpp", "(n & 5) != 1", id="CPP-punctuation"),
    pytest.param("cpp", "(n bitand 5) not_eq 1", id="CPP-words"),
]


@pytest.mark.parametrize("language,expression", SPELLINGS)
@pytest.mark.parametrize("value,truth", [
    pytest.param(0, True, id="prior-zero"),
    pytest.param(1, False, id="prior-one"),
])
def test_prior_equality_controls_selected_mask_truth(language, expression, value, truth):
    # 0&5=0 differs from1; 1&5=1 equals1. Neither needs enumeration.
    assert ((value & 5) != 1) is truth
    result = query(source(expression, (value,)), expression, truth, language)
    assert result["comparison_status"] == "checked", result
    assert result["matches_claim"] is True and result["constant_truth"] is truth
    assert result["entry_witness_validated"] is True
    assert result["checked_property"] == "constant-mask-comparison"
    assert result["proof_scope"] == "function-entry-source-model"
    premises = {tuple(text.split()) for text in result["source_operation"]["premises"]}
    assert ("n", "==", str(value)) in premises


@pytest.mark.parametrize("language,expression", SPELLINGS)
@pytest.mark.parametrize("truth", [False, True], ids=["false-claim", "true-claim"])
def test_selected_condition_does_not_supply_its_own_truth(language, expression, truth):
    # n0 andn1 are both admitted and give opposite answers without prior facts.
    assert ((0 & 5) != 1) and not ((1 & 5) != 1)
    result = query(source(expression), expression, truth, language)
    assert result["matches_claim"] is not True, result
    assert result["comparison_status"] in {"checked", "unavailable"}
    assert result["entry_witness_validated"] is False


@pytest.mark.parametrize("language,expression", SPELLINGS)
def test_contradictory_prior_equalities_do_not_prove_a_mask_claim(language, expression):
    # One integer cannot simultaneously equal0 and1; selected truth adds no entry.
    assert 0 != 1
    result = query(source(expression, (0, 1)), expression, True, language)
    assert result["comparison_status"] == "unavailable", result
    assert result["matches_claim"] is None and result["entry_witness_validated"] is False


@pytest.mark.parametrize("parameter,prefix", [
    pytest.param("Number", "typedef int Number;", id="alias-not-builtin"),
    pytest.param("Token", "struct Token{};int operator&(Token,int);", id="overloaded-not-builtin"),
    pytest.param("int", "", id="unsupported-symbolic-mask"),
])
def test_selected_contract_does_not_admit_unknown_mask_types(parameter, prefix):
    expression = "(n bitand MASK) not_eq 1" if parameter == "int" else "(n bitand 5) not_eq 1"
    prefix += "int MASK;" if parameter == "int" else ""
    result = query(source(expression, parameter=parameter, prefix=prefix), expression, True, "cpp")
    assert result["comparison_status"] == "unavailable", result
    assert result["matches_claim"] is None


@pytest.mark.parametrize("name", ["bitand", "not_eq"], ids=["C-bitand-symbol", "C-not-equal-symbol"])
def test_c_word_names_remain_symbols_rather_than_operator_aliases(name):
    expression = f"(n & {name}) != 1"
    result = query(source(expression, prefix=f"int {name};"), expression, True, "c")
    assert result["comparison_status"] == "unavailable", result
    assert result["matches_claim"] is None


@pytest.mark.parametrize("expression,value,truth", [
    pytest.param("(n & 5) != 1", 0, True, id="punctuation-prior-zero"),
    pytest.param("(n & 5) != 1", 1, False, id="punctuation-prior-one"),
    pytest.param("(n bitand 5) not_eq 1", 0, True, id="words-prior-zero"),
    pytest.param("(n bitand 5) not_eq 1", 1, False, id="words-prior-one"),
])
def test_public_sweep_preserves_both_prior_restricted_truths(expression, value, truth):
    text = source(expression, (value,))
    query(text, expression, truth, "cpp")
    result = sweep.run_smt_verb_direct(file_path="numeric.cpp", function_name="Read",
        verb="check-integer-comparison", source=text,
        hypothesis=f"Comparison is always {'true' if truth else 'false'} in `{expression}`.",
        integer_abi="lp64")
    assert result.outcome == "confirmed", result
    assert result.matches and not result.errors
