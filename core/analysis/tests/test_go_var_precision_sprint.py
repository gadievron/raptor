"""Initialized Go var declarations retain bounded heuristic copy origins."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="user string"):
    source = f"func run({parameters}) {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "var.go")["run"]
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    "var command = user; exec.Command(command)",
    "var command string = user; exec.Command(command)",
    "var first = user; var command string = first; exec.Command(command)",
    'var command string = "fixed"; command = user; exec.Command(command)',
    'var first, command = "fixed", user; _ = first; exec.Command(command)',
    'var first, command string = "fixed", user; _ = first; exec.Command(command)',
    'var left, right = user, "fixed"; left, right = right, left; exec.Command(right)',
    'var _, command string = "fixed", user; exec.Command(command)',
], ids=["inferred", "string", "chain", "reassign", "parallel", "typed-parallel", "swap", "blank"])
def test_initialized_var_retains_parameter_origin(body):
    assert _rules(body) == {("user", 0, "exec.Command", 0)}


@pytest.mark.parametrize("body", [
    'var command = "fixed"; exec.Command(command)',
    'var command string = "fixed"; exec.Command(command)',
    'var command = user; command = "fixed"; exec.Command(command)',
    'var command string = user; command = "fixed"; exec.Command(command)',
    'var first, command string = user, "fixed"; _ = first; exec.Command(command)',
    'var left, right = user, "fixed"; left, right = right, left; exec.Command(left)',
    'var command = "user; command = user"; exec.Command(command)',
], ids=["constant", "typed-constant", "overwrite", "typed-overwrite", "parallel-clean", "swap-clean", "literal"])
def test_var_clean_positions_do_not_gain_copy_hints(body):
    assert _rules(body) == set()


def test_var_preserves_original_second_parameter_index():
    assert _rules("var unused, command string = first, second; _ = unused; exec.Command(command)",
                  "first, second string") == {("second", 1, "exec.Command", 0)}


@pytest.mark.parametrize("body", [
    'var command string; command = user; exec.Command(command)',
    'var command Alias = user; exec.Command(command)',
    'var command *string = &user; exec.Command(*command)',
    'var command = rewrite(user); exec.Command(command)',
    'var command = user; rewrite(&command); exec.Command(command)',
    'var command = user; exec.Command(reset(&command), command)',
    'var command = user; if true { command := "fixed"; exec.Command(command) }',
], ids=["uninitialized", "named-type", "pointer", "call-result", "call-effect", "nested-call", "scope"])
def test_unsupported_var_effects_or_types_stop_added_inference(body):
    assert _rules(body) == set()


def test_var_local_method_receiver_is_not_a_sink_package():
    assert _rules("var command = user; var exec = runner; exec.Command(command)",
                  "user string, runner interface{ Command(string) }") == set()


def test_grouped_initialized_var_retains_exact_heuristic_parameter_origin():
    body = 'var (command = user); exec.Command(command)'
    source = f"func run(user string) {{\n{body}\n}}"
    summaries = _extract_go_summaries(source, "var.go")
    assert set(summaries) == {"run"}
    summary = summaries["run"]
    assert (summary.function, summary.file, summary.source, summary.confidence) == (
        "run", "var.go", "mechanical", "medium",
    )
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert len(summary.taint_rules) == 1
    rule = summary.taint_rules[0]
    assert (rule.source_param, rule.source_index, rule.sink_call,
            rule.sink_arg_index, rule.hop_count) == ("user", 0, "exec.Command", 0, 0)
    assert rule.evidence_tier is EvidenceTier.HEURISTIC
