"""Ordering tests must use complete comparison tokens, not shift fragments.

Detection-only original API controls; no C program execution or dominance proof.
Ordinary collection requires no task-specific environment variables.
"""

import pytest

from core.audit.condition_smt import check_parsed_int_contract


def source(rows):
    return "void f(const char *text, const char *next) {\n" + "\n".join(rows) + "\n}"


@pytest.mark.parametrize("expression", [
    "long shifted = n << 1;", "long shifted = n >> 1;",
    "long shifted = 8 << n;", "long shifted = 8 >> n;",
    "n <<= 1;", "n >>= 1;",
])
@pytest.mark.parametrize("fresh", [False, True])
def test_shift_does_not_discharge_parsed_value_contract(expression, fresh):
    rows = ["long n = atoi(text);"]
    if fresh:
        rows += ["if (n < 0 || n > 100) return;", "n = atoi(next);"]
    rows += [expression, "consume(n);"]
    result = check_parsed_int_contract(source(rows), consumer_widths={"consume": 32})
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == len(rows) + 1
    assert result.dest_type == "consume"
    assert result.dest_width == 32


@pytest.mark.parametrize("comparison", [
    "n < 100", "n <= 100", "n > 100", "n >= 100",
    "100 < n", "100 <= n", "100 > n", "100 >= n",
])
@pytest.mark.parametrize("fresh", [False, True])
def test_complete_ordering_comparisons_retain_existing_line_model(comparison, fresh):
    rows = ["long n = atoi(text);"]
    if fresh:
        rows += ["if (n < 100) return;", "n = atoi(next);"]
    rows += [f"if ({comparison}) return;", "consume(n);"]
    assert not check_parsed_int_contract(source(rows)).narrowing_found


@pytest.mark.parametrize("comparison", ["n == 0", "n != 0"])
def test_equality_still_does_not_establish_a_range(comparison):
    result = check_parsed_int_contract(source([
        "long n = atoi(text);", f"if ({comparison}) return;", "consume(n);",
    ]))
    assert result.narrowing_found
    assert result.assign_line == 4


def test_arrow_member_token_does_not_become_a_greater_than_comparison():
    result = check_parsed_int_contract(source([
        "long n = atoi(text);", "long other = item->n;", "consume(n);",
    ]))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 4


def test_shift_without_a_consumer_remains_silent():
    assert not check_parsed_int_contract(source([
        "long n = atoi(text);", "long shifted = n << 1;",
    ])).narrowing_found
