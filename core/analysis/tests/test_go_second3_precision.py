"""Source-authored Go result arity, return tokens and logical call lines."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries


def _rules(body, parameters="raw string, other string, ctx context.Context", result=""):
    summary = _extract_go_summaries(
        f"func run({parameters}) {result} {{ {body} }}", "public.go"
    ).get("run")
    if summary is None:
        return set()
    assert all(r.evidence_tier.name == "HEURISTIC" for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("result_type", [
    "[]string", "[][]string", "[]byte", "[]Item", "[]ᾀ", "[]" * 8 + "string",
])
def test_simple_slice_result_keeps_known_single_return_arity(result_type):
    assert ("raw", 0, "return", 0) in _rules(
        "return raw", parameters="raw " + result_type, result=result_type
    )


def test_named_slice_result_keeps_bare_return_origin():
    assert ("raw", 0, "return", 0) in _rules(
        "out = raw; return", parameters="raw []string", result="(out []string)"
    )


def test_grouped_named_slice_results_keep_result_positions():
    rules = _rules("left, right = raw, other; return",
                   parameters="raw []string, other []string", result="(left, right []string)")
    assert ("raw", 0, "return", 0) in rules
    assert ("other", 1, "return", 1) in rules


def test_mixed_unnamed_slice_and_identifier_types_keep_arity():
    rules = _rules("return raw, other", parameters="raw []string, other string",
                   result="([]string, string)")
    assert ("raw", 0, "return", 0) in rules
    assert ("other", 1, "return", 1) in rules


@pytest.mark.parametrize("result", [
    "[]", "[ ]string", "[2]string", "[]pkg.Item", "map[string]string", "*string",
    "[]" * 9 + "string", "([]string, other []string)",
])
def test_unsupported_or_malformed_result_type_does_not_invent_arity(result):
    assert ("raw", 0, "return", 0) not in _rules(
        "return raw", parameters="raw []string", result=result
    )


@pytest.mark.parametrize("body, result", [
    ("return raw", "([]string, []string)"),
    ("return raw, other", "[]string"),
    ("return unknown(raw)", "[]string"),
    ("return []string{raw}", "[]string"),
])
def test_slice_result_does_not_override_arity_or_effect_refusals(body, result):
    assert ("raw", 0, "return", 0) not in _rules(
        body, parameters="raw []string, other []string", result=result
    )


def test_simple_identifier_result_neighbor_is_preserved():
    assert ("raw", 0, "return", 0) in _rules("return raw", result="string")


@pytest.mark.parametrize("body", [
    "return(raw)", "return((raw))", "return(((raw)))", "alias := raw; return(alias)",
])
def test_return_keyword_does_not_require_whitespace_before_grouping(body):
    assert ("raw", 0, "return", 0) in _rules(body, result="string")


def test_explicit_grouped_return_can_assign_a_named_result():
    assert ("raw", 0, "return", 0) in _rules("return(raw)", result="(out string)")


@pytest.mark.parametrize("body", [
    "returnValue(raw)", "return(unknown(raw))", "return(raw, other)",
    "return(raw + other)", "return(holder.value)", "return\nraw", "return;",
    "return" + "(" * 20 + "raw" + ")" * 20,
])
def test_return_token_fix_does_not_invent_expression_or_arity_support(body):
    assert ("raw", 0, "return", 0) not in _rules(body, result="string")


@pytest.mark.parametrize("body", ["return (raw)", "return\t(raw)", "return/* note */(raw)"])
def test_already_supported_return_boundaries_are_preserved(body):
    assert ("raw", 0, "return", 0) in _rules(body, result="string")


@pytest.mark.parametrize("call", [
    "exec.Command(\n alias,\n)",
    "exec.Command(\r\n alias,\r\n)",
    "exec.Command( // note\n alias,\n)",
    "exec.Command(\n\n alias,\n\n)",
    "defer exec.Command(\n alias,\n)",
    "go exec.Command(\n alias,\n)",
])
def test_valid_multiline_call_is_one_logical_statement(call):
    assert ("raw", 0, "exec.Command", 0) in _rules("alias := raw; " + call)


def test_multiline_call_keeps_literal_and_context_argument_positions():
    rules = _rules('alias := raw; exec.CommandContext(\n ctx,\n "safe",\n alias,\n)')
    assert ("raw", 0, "exec.CommandContext", 2) in rules


def test_multiline_final_variadic_slice_keeps_original_argument_slot():
    assert ("raw", 0, "exec.Command", 1) in _rules(
        'alias := raw; exec.Command(\n "safe",\n alias...,\n)', parameters="raw []string"
    )


def test_newline_after_group_open_does_not_split_copy_assignment():
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "alias := (\n raw); exec.Command(alias)"
    )


def test_multiline_group_at_copy_list_depth_limit_keeps_origin():
    # The copy parser's synthetic expression-list group uses one depth slot.
    body = "alias := " + "(" * 15 + "\n raw" + ")" * 15 + "; exec.Command(alias)"
    assert ("raw", 0, "exec.Command", 0) in _rules(body)


def test_multiline_group_beyond_copy_list_depth_limit_stays_refused():
    body = "alias := " + "(" * 16 + "\n raw" + ")" * 16 + "; exec.Command(alias)"
    assert ("raw", 0, "exec.Command", 0) not in _rules(body)


@pytest.mark.parametrize("call", [
    "exec.Command(\n alias\n)",
    "exec.Command(\n alias;\n)",
    "exec.Command(\n unknown(alias),\n)",
    "unknown(\n alias,\n); exec.Command(alias)",
    "exec.Command(\n" + " " * 401 + "alias,\n)",
])
def test_multiline_semicolon_effect_and_budget_barriers_remain(call):
    assert ("raw", 0, "exec.Command", 0) not in _rules("alias := raw; " + call)


def test_unsupported_later_group_does_not_erase_earlier_observed_hint():
    assert ("raw", 0, "exec.Command", 0) in _rules(
        "alias := raw; exec.Command(alias); unknown(\n"
    )


def test_multiline_normalization_does_not_remove_statement_budget():
    body = "alias := raw; " + ";".join("_ = alias" for _ in range(127))
    body += "; exec.Command(\n alias,\n)"
    assert ("raw", 0, "exec.Command", 0) not in _rules(body)
