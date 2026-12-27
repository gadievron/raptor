"""Earlier alias provenance must coexist with the original parse window.

These are detection-role API controls, not proofs of complete value flow.
They need no diagnostic-only environment variables or source execution.
"""

import pytest

from core.audit.condition_smt import (
    _propagate_parsed_aliases,
    check_parsed_int_contract,
)


def source(rows):
    return "void f(const char *text) {\n" + "\n".join(rows) + "\n}\n"


@pytest.mark.parametrize("expression", ["p", "p + 1", "(p)"])
def test_earlier_alias_consumer_is_not_hidden_by_a_later_direct_parse(expression):
    code = source([
        "int p = atoi(text);",
        "int n = 0;",
        f"n = {expression};",
        "consume(n);",
        "n = atoi(text);",
    ])
    result = check_parsed_int_contract(code)
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 5
    assert "'n'" in result.reasoning


def test_earlier_forward_alias_chain_reaches_its_consumer_before_later_parse():
    code = source([
        "int p = atoi(text);",
        "int middle = 0, n = 0;",
        "middle = p;",
        "n = middle;",
        "consume(n);",
        "n = atoi(text);",
    ])
    result = check_parsed_int_contract(code)
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 6
    assert "'n'" in result.reasoning


def test_positional_multiple_assignment_retains_the_earlier_parsed_operand():
    code = (
        "func f(text string) {\n"
        "p, _ := strconv.Atoi(text)\n"
        "n, discarded := 0, 0\n"
        "n, discarded = p, 0\n"
        "consume(n)\n"
        "n, _ = strconv.Atoi(text)\n"
        "_ = discarded\n"
        "}\n"
    )
    result = check_parsed_int_contract(code)
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 5
    assert "'n'" in result.reasoning


def test_lowered_origin_cannot_hide_the_original_direct_parse_after_comparison():
    code = source([
        "int p = atoi(text);",
        "int n = 0;",
        "n = p;",
        "if (n < 100) return;",
        "n = atoi(text);",
        "consume(n);",
    ])
    result = check_parsed_int_contract(code)
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 7
    assert "'n'" in result.reasoning


def test_lowered_origin_cannot_hide_the_original_alias_after_comparison():
    # The legacy fixpoint first discovers n at line 9; a later pass can
    # discover its earlier line-6 provenance through middle. Both matter.
    code = source([
        "int p = atoi(text);",
        "int first = 0, second = 0, middle = 0, n = 0;",
        "first = second;",
        "middle = first;",
        "n = middle;",
        "if (n < 100) return;",
        "second = p;",
        "n = p;",
        "consume(n);",
    ])
    result = check_parsed_int_contract(code)
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 10
    assert "'n'" in result.reasoning


def test_a_future_parse_cannot_lower_its_own_earlier_self_assignment():
    code = source([
        "int n = 7;",
        "n = n + 1;",
        "consume(n);",
        "n = atoi(text);",
    ])
    assert not check_parsed_int_contract(code).narrowing_found


@pytest.mark.parametrize("rows,consumer_line", [
    pytest.param([
        "int n = atoi(text);", "consume(n);",
    ], 3, id="direct-parse"),
    pytest.param([
        "int p = atoi(text);", "int n = 0;", "n = p;", "consume(n);",
    ], 5, id="ordinary-forward-alias"),
    pytest.param([
        "int n = 0, copy = 0;",
        "for (int i = 0; i < 2; ++i) {",
        "copy = n;", "n = atoi(text);", "consume(copy);", "}",
    ], 6, id="existing-loop-carried-overapproximation"),
    pytest.param([
        "int n = 0, copy = 0;", "again:", "copy = n;",
        "n = atoi(text);", "consume(copy);", "goto again;",
    ], 6, id="existing-goto-carried-overapproximation"),
])
def test_existing_direct_forward_and_backward_edge_detection_is_preserved(rows, consumer_line):
    result = check_parsed_int_contract(source(rows))
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == consumer_line


def test_identifier_prefix_is_not_an_alias_source():
    code = source([
        "int p = atoi(text);", "int pp = 7, n = 0;",
        "n = pp;", "consume(n);", "n = atoi(text);",
    ])
    assert not check_parsed_int_contract(code).narrowing_found


def test_default_alias_helper_retains_legacy_same_line_and_backward_behavior():
    parsed = {"n": 2}
    _propagate_parsed_aliases(["copy = n;", "other = copy;", "n = atoi(text);"], parsed)
    assert parsed == {"n": 2, "copy": 0, "other": 1}


def test_default_alias_helper_does_not_change_an_existing_origin():
    parsed = {"p": 0, "n": 3}
    _propagate_parsed_aliases(["p = atoi(text);", "n = p;", "consume(n);", "n = atoi(text);"], parsed)
    assert parsed == {"p": 0, "n": 3}
