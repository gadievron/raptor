"""Original parsed-integer API: later comparisons cannot protect earlier uses."""
import pytest
from core.audit.condition_smt import check_parsed_int_contract


def source(rows):
    return "void f(const char *text) {\n" + "\n".join(rows) + "\n}\n"


@pytest.mark.parametrize("use", ["consume(n);", "int value = values[n];"])
@pytest.mark.parametrize("comparison", ["if (n > 100) return;", "if (0 > n) return;"])
def test_later_comparison_cannot_clear_earlier_consumer(use, comparison):
    result = check_parsed_int_contract(source(["int n = atoi(text);", use, comparison]))
    assert result.narrowing_found
    assert result.assign_line == 3


@pytest.mark.parametrize("comparison", ["if (n > 100) return;", "if (0 > n) return;"])
def test_comparison_before_parse_cannot_clear_new_value(comparison):
    result = check_parsed_int_contract(source(["int n = 5;", comparison, "n = atoi(text);", "consume(n);"]))
    assert result.narrowing_found
    assert result.assign_line == 5


@pytest.mark.parametrize("use", ["consume(n);", "int value = values[n];"])
def test_prior_comparison_retains_existing_diagnostic_policy(use):
    result = check_parsed_int_contract(source(["int n = atoi(text);", "if (n > 100) return;", use]))
    assert not result.narrowing_found


def test_first_use_not_cleared_by_check_before_second_use():
    result = check_parsed_int_contract(source(["int n = atoi(text);", "consume(n);", "if (n > 100) return;", "consume(n);"]))
    assert result.narrowing_found
    assert result.assign_line == 3


def test_unconsumed_parse_still_has_no_consumer_diagnostic():
    assert not check_parsed_int_contract(source(["int n = atoi(text);", "int copy = n;"])).narrowing_found


def test_equality_still_does_not_count_as_range_comparison():
    assert check_parsed_int_contract(source(["int n = atoi(text);", "if (n == 0) return;", "consume(n);"])).narrowing_found


@pytest.mark.parametrize("use,consumer", [("consume(n);", "consume"), ("if_check(n);", "if_check"), ("if (check(n)) return;", "check")])
def test_condition_head_is_not_a_callee_but_actual_calls_remain(use, consumer):
    result = check_parsed_int_contract(source(["int n = atoi(text);", "if (n == 0) return;", use]))
    assert result.narrowing_found
    assert result.dest_type == consumer
    assert result.assign_line == 4
