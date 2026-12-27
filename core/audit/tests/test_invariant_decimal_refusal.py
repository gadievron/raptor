"""Decimal conversion exhaustion remains an ordinary expression refusal."""

import sys

import pytest

from core.audit.invariant_expression import ParseError, parse_expr


# The original parser's supported decimal digit budget; no cap is changed.
_PARSER_DIGIT_CAP = 1024


@pytest.fixture
def decimal_conversion_limit():
    previous = sys.get_int_max_str_digits()
    limit = sys.int_info.str_digits_check_threshold
    if not 0 < limit < _PARSER_DIGIT_CAP:
        pytest.fail("minimum decimal conversion limit cannot fit the parser digit budget")
    try:
        sys.set_int_max_str_digits(limit)
        assert sys.get_int_max_str_digits() == limit
        yield limit
    finally:
        sys.set_int_max_str_digits(previous)
        assert sys.get_int_max_str_digits() == previous


@pytest.mark.parametrize(
    "shape",
    ["positive", "unary-negative", "addition"],
    ids=["positive-decimal-refusal", "unary-negative-decimal-refusal", "addition-decimal-refusal"],
)
def test_decimal_conversion_exhaustion_is_a_parse_error(decimal_conversion_limit, shape):
    literal = "9" * (decimal_conversion_limit + 1)
    if shape == "unary-negative":
        expression = "-" + literal
    elif shape == "addition":
        expression = "1 + " + literal
    else:
        expression = literal
    with pytest.raises(ParseError):
        parse_expr(expression)


@pytest.mark.parametrize(
    "expression, expected",
    [
        ("7", ("int", 7)),
        ("-7", ("sub", ("int", 0), ("int", 7))),
        ("7 + 5", ("add", ("int", 7), ("int", 5))),
    ],
    ids=["small-positive", "small-negative", "small-addition"],
)
def test_small_expressions_keep_their_original_tree(decimal_conversion_limit, expression, expected):
    assert parse_expr(expression) == expected


@pytest.mark.parametrize(
    "expression, reason",
    [("9" * (_PARSER_DIGIT_CAP + 1), "digit budget"), ("007", "leading-zero")],
    ids=["unchanged-digit-cap-refusal", "unchanged-leading-zero-refusal"],
)
def test_existing_literal_refusals_remain_parse_errors(decimal_conversion_limit, expression, reason):
    with pytest.raises(ParseError, match=reason):
        parse_expr(expression)
