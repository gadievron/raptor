"""Source-authored Go result arity, return tokens and logical call lines."""

import pytest

from core.analysis.taint_multi_lang import extract_go_summaries


def _rules(body, parameters="raw string, other string, ctx context.Context", result=""):
    summary = extract_go_summaries(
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


























