"""A comparison of an old parsed value cannot check a fresh parse.

Detection-role line-model controls; no source execution or proof of dominance.
Ordinary collection needs no diagnostic environment variables.
"""

import pytest

from core.audit.condition_smt import check_parsed_int_contract


def code(*rows):
    return "void f(const char *text, const char *next) {\n" + "\n".join(rows) + "\n}"


@pytest.mark.parametrize("parse,wrappers", [
    ("atoi", None), ("strtoll", None), ("read_number", frozenset({"read_number"})),
])
@pytest.mark.parametrize("use", ["consume(n);", "table[n] = 0;"])
def test_fresh_parse_does_not_inherit_the_old_value_check(parse, wrappers, use):
    result = check_parsed_int_contract(code(
        f"long long n = {parse}(text" + (", 0, 10);" if parse == "strtoll" else ");"),
        "if (n < 0 || n > 100) return;",
        f"n = {parse}(next" + (", 0, 10);" if parse == "strtoll" else ");"), use,
    ), parse_wrappers=wrappers, consumer_widths={"consume": 32})
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 5
    assert "parsed from text at line 4" in result.reasoning
    assert result.dest_type == ("consume" if use.startswith("consume") else "index")


def test_middle_unchecked_parse_is_not_hidden_by_a_later_checked_parse():
    result = check_parsed_int_contract(code(
        "long long n = atoi(text);", "if (n < 100) return;",
        "n = atoi(next);", "consume(n);", "n = atoi(text);",
        "if (n < 100) return;", "consume(n);",
    ))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 5
    assert "parsed from text at line 4" in result.reasoning


@pytest.mark.parametrize("rows", [
    ("long long n = atoi(text);", "if (n < 100) return;", "consume(n);"),
    ("long long n = atoi(text);", "if (n < 100) return;", "n = atoi(next);", "if (n < 100) return;", "consume(n);"),
    ("long long n = atoi(text);", "if (n < 100) return;", "n = atoi(next);"),
    ("long long n = atoi(text);", "if (n < 100) return;", "// n = atoi(next);", "consume(n);"),
    ("long long n = atoi(text);", "if (n < 100) return;", "n = atoi(next);", "return int(n);"),
])
def test_checked_unconsumed_comment_and_return_conversion_controls(rows):
    result = check_parsed_int_contract(code(*rows))
    assert not result.narrowing_found, result.reasoning


def test_first_existing_warning_keeps_priority_over_a_fresh_parse():
    result = check_parsed_int_contract(code(
        "long long first = atoi(text);", "consume(first);",
        "long long n = atoi(text);", "if (n < 100) return;",
        "n = atoi(next);", "consume(n);",
    ))
    assert result.narrowing_found
    assert result.assign_line == 3
    assert "'first'" in result.reasoning


def test_other_variable_comparison_does_not_check_fresh_value():
    result = check_parsed_int_contract(code(
        "long long n = atoi(text);", "if (n < 100) return;",
        "n = atoi(next);", "if (other < 100) return;", "consume(n);",
    ))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 6
