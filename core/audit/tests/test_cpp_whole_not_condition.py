"""Check whole-condition C++ ``not`` aliases through condition goals."""
import pytest
from core.audit.integer_comparison import check_integer_comparison
from core.audit.condition_extraction import _get_parser


@pytest.fixture(autouse=True)
def dependencies():
    pytest.importorskip("z3")
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_c")


def code(expression="not(Value < 0)", parameter="unsigned"):
    return f"int Read({parameter} Value){{if({expression})return 1;return 0;}}"


def check(source=None, expression="not(Value < 0)", truth="true", language="cpp", abi="lp64"):
    pytest.importorskip("tree_sitter_" + language)
    source = code(expression) if source is None else source
    parser = _get_parser(language)
    assert parser is not None
    assert not parser.parse(source.encode()).root_node.has_error, source
    return check_integer_comparison(source, f"Condition is always {truth} in `{expression}`.", language=language, integer_abi=abi)


@pytest.mark.parametrize("abi", ["lp64", "llp64", "i16"], ids=["lp64", "llp64", "i16"])
@pytest.mark.parametrize("operator", ["!", "not"], ids=["punctuation", "keyword"])
def test_unsigned_comparison_whole_negation_is_true(operator, abi):
    expression = operator + "(Value < 0)"
    result = check(expression=expression, abi=abi)
    # unsigned Value cannot be negative; logical complement is true.
    assert result["matches_claim"] is True and result["constant_truth"] is True
    assert result["entry_witness_validated"] is True
    assert result["checked_property"] == "constant-negated-comparison"
    assert result["source_operation"]["operator"] == "!"  # canonical semantic descriptor
    assert result["source_operation"]["comparison"] == ["Value", "<", "0"]
    assert result["source_operation"]["premises"] == []


@pytest.mark.parametrize("operator", ["!", "not"], ids=["punctuation", "keyword"])
@pytest.mark.parametrize("truth", ["true", "false"], ids=["true-goal", "false-goal"])
def test_signed_input_whole_negation_is_nonconstant(operator, truth):
    expression = operator + "(Value < 0)"
    # Value=-1 makes it false; Value=0 makes it true. Neither constant goal holds.
    assert (not (-1 < 0)) is False
    assert (not (0 < 0)) is True
    result = check(code(expression, "int"), expression, truth)
    assert result["matches_claim"] is False


@pytest.mark.parametrize("operator", ["!", "not"], ids=["punctuation", "keyword"])
def test_identical_operand_comparison_negation_is_false(operator):
    expression = operator + "(Value == Value)"
    result = check(expression=expression, truth="false")
    assert result["matches_claim"] is True and result["constant_truth"] is False


@pytest.mark.parametrize("operator", ["!", "not"], ids=["punctuation", "keyword"])
def test_opposite_unsigned_truth_goal_is_refuted(operator):
    expression = operator + "(Value < 0)"
    assert check(expression=expression, truth="false")["matches_claim"] is False


def test_c_function_named_not_is_not_cpp_operator_credit():
    source = "int not(int);int Read(unsigned Value){if(not(Value < 0))return 1;return 0;}"
    assert check(source, language="c")["matches_claim"] is None


@pytest.mark.parametrize("expression", ["not Value < 0", "not Value == 0"], ids=["relational", "equality"])
def test_operand_not_precedence_is_not_whole_negation(expression):
    assert check(expression=expression)["matches_claim"] is None


@pytest.mark.parametrize("parameter", ["volatile unsigned", "Custom"], ids=["volatile", "alias"])
def test_unknown_or_qualified_operand_retains_refusal(parameter):
    source = code(parameter=parameter)
    if parameter == "Custom":
        source = "typedef unsigned Custom;" + source
    assert check(source)["matches_claim"] is None


@pytest.mark.parametrize("prefix", ["Value=0;", "unknown();"], ids=["mutation", "call"])
def test_earlier_effect_does_not_gain_entry_authority(prefix):
    source = code().replace("if(", prefix + "if(", 1)
    if prefix == "unknown();":
        source = "int unknown();" + source
    assert check(source)["matches_claim"] is None


@pytest.mark.parametrize("expression", ["!(Value < 0)", "not(Value < 0)"], ids=["punctuation-claim", "keyword-claim"])
def test_new_mixed_alias_site_remains_ambiguous(expression):
    source = "int Read(unsigned Value){if(!(Value<0))return 1;if(not(Value<0))return 2;return 0;}"
    assert check(source, expression)["matches_claim"] is None


def test_unknown_abi_declines_keyword_route():
    assert check(abi="unknown")["matches_claim"] is None


def test_return_expression_is_not_selected_if_condition():
    assert check("int Read(unsigned Value){return not(Value < 0);}")["matches_claim"] is None


def test_claim_inner_comparison_cannot_replace_different_source():
    assert check(code("not(Value <= 0)"))["matches_claim"] is None
