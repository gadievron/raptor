"""Bounded Go return hints preserve alternatives without crossing effects."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="raw string, flag bool", results="(out string)"):
    source = f"func run({parameters}) {results} {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "branches.go").get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    'out = raw; if flag { out = "safe" }; return',
    'if flag { out = raw }; return',
    'if flag { out = raw } else { out = "safe" }; return',
    'if !flag { out = "safe" } else { out = raw }; return',
    'out = raw; if flag { return "safe" }; return',
    'if flag { out = raw; return }; out = "safe"; return',
    'out = raw; if false { out = "safe" }; return',
    'if true { out = raw } else { out = "safe" }; return',
    'copy := raw; if flag { out = copy }; return',
    'out = "if flag { ignored }" + raw; if flag { out = "safe" }; return',
    'out = raw // if fake { ignored }\nif flag { out = "safe" }; return',
])
def test_feasible_named_result_origin_survives_one_inert_branch(body):
    assert _rules(body) == {("raw", 0, "return", 0)}


@pytest.mark.parametrize("body", [
    'if flag { return raw }; return "safe"',
    'if flag { return "safe" }; return raw',
    'if flag { return raw }; raw = "safe"; return raw',
    'if !flag { return raw } else { return "safe" }',
    'if false { return "safe" }; return raw',
])
def test_explicit_early_return_keeps_reachable_parameter(body):
    assert _rules(body, results="string") == {("raw", 0, "return", 0)}


@pytest.mark.parametrize("body", [
    'if flag { out = "safe" }; return',
    'out = raw; if true { out = "safe" }; return',
    'if false { out = raw }; return',
    'if true { out = "safe" } else { out = raw }; return',
    'if flag { out = raw } else { out = raw }; out = "safe"; return',
    'out = raw; if flag { out = "safe" } else { out = "safe" }; return',
])
def test_zero_literal_and_definite_overwrite_do_not_keep_stale_origin(body):
    assert _rules(body) == set()


def test_returned_branch_uses_original_parameter_and_result_positions():
    assert _rules(
        'left, right = raw, other; if flag { left, right = right, left }; return',
        parameters="raw string, other string, flag bool", results="(left, right string)",
    ) == {
        ("raw", 0, "return", 0), ("other", 1, "return", 0),
        ("raw", 0, "return", 1), ("other", 1, "return", 1),
    }


@pytest.mark.parametrize("prefix", ["", "go ", "defer "])
def test_existing_known_sink_captures_current_branch_alternatives(prefix):
    expected = {("raw", 0, "exec.Command", 0)}
    if prefix == "defer ":
        expected.add(("raw", 0, "return", 0))
    assert _rules(
        f'out = raw; if flag {{ out = "safe" }}; {prefix}exec.Command(out); return'
    ) == expected


@pytest.mark.parametrize("body", [
    'out = raw; if flag { out := "safe"; _ = out }; return',
    'if flag { copy := raw; out = copy }; return',
    'if flag { var copy string = raw; out = copy }; return',
    'if flag { out = rewrite(raw) }; return',
    'out = raw; if flag { rewrite(&out) }; return',
    'out = raw; rewrite(&out); if flag { out = "safe" }; return',
    'if flag { if flag { out = raw } }; return',
    'if flag { func() { out = raw }() }; return',
    'if check() { out = raw }; return',
    'flag = false; if flag { out = raw }; return',
    'copy := flag; if copy { out = raw }; return',
    'if flag { out = raw }; if flag { out = "safe" }; return',
    'for flag { out = raw }; return',
])
def test_unknown_calls_shadow_scopes_and_unproved_conditions_stay_unsupported(body):
    assert _rules(body) == set()


def test_unsupported_boolean_expression_is_not_treated_as_two_proved_alternatives():
    assert _rules('if flag && other { out = raw }; return',
                  parameters="raw string, flag bool, other bool") == set()


@pytest.mark.parametrize("source", [
    'var true = false\nfunc run(raw string) (out string) '
    '{ out = raw; if true { out = "safe" }; return }',
    'var (false = true)\nfunc run(raw string) (out string) '
    '{ out = raw; if false { out = "safe" }; return }',
    'type Choice bool\nfunc (true Choice) run(raw string) (out string) '
    '{ out = raw; if true { out = "safe" }; return }',
    'func run(raw string, flag bool) (out string) '
    '{ true := flag; out = raw; if true { out = "safe" }; return }',
])
def test_visible_boolean_shadow_candidates_refuse_new_branch_inference(source):
    # Missing hints are unsupported, never a proof that this return is clean.
    summary = _extract_go_summaries(source, "shadow.go").get("run")
    assert summary is None or summary.taint_rules == []
