"""Literal-anchored Go string joins retain local copy origins only."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="user string"):
    source = f"func run({parameters}) {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "concat.go")["run"]
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("expression", [
    '"prefix" + user', 'user + "suffix"', '`prefix` + user', 'user + ""',
    '"left" + user + "right"', '"a+b;ignored" + user',
])
def test_literal_anchored_concat_carries_original_origin(expression):
    assert _rules(f"command := {expression}; exec.Command(command)") == {
        ("user", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("declaration", ["var command =", "var command string =", "command :="])
def test_string_copy_declarations_share_concat_origins(declaration):
    assert _rules(f'{declaration} "prefix" + user; exec.Command(command)') == {
        ("user", 0, "exec.Command", 0),
    }


def test_concat_unions_both_original_parameter_indices():
    assert _rules('command := first + ":" + second; exec.Command(command)',
                  "first, second string") == {
        ("first", 0, "exec.Command", 0), ("second", 1, "exec.Command", 0),
    }


def test_parallel_rhs_uses_old_origins_for_each_concat():
    assert _rules('left, right := first, second; left, right = "p" + right, "q" + left; exec.Command(right)',
                  "first, second string") == {("first", 0, "exec.Command", 0)}


def test_concat_followed_by_plain_copy_retains_origin():
    assert _rules('joined := "p" + user; command := joined; exec.Command(command)') == {
        ("user", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_scheduled_concat_capture_precedes_later_overwrite(prefix):
    assert _rules(f'command := "p" + user; {prefix} exec.Command(command); command = "fixed"; _ = command') == {
        ("user", 0, "exec.Command", 0),
    }


def test_concat_keeps_sink_argument_position_with_literal_neighbor():
    assert _rules('command := "p" + user; fmt.Sprintf("%s", command)') == {
        ("user", 0, "fmt.Sprintf", 1),
    }


@pytest.mark.parametrize("body", [
    'command := "a" + "b"; exec.Command(command)',
    'command := "p" + user; command = "fixed"; exec.Command(command)',
    'command := user; command = "a" + "b"; exec.Command(command)',
    'tainted, command := "p" + user, "a" + "b"; _ = tainted; exec.Command(command)',
    'command := "a" + `b`; exec.Command(command)',
    'command := "user + user"; exec.Command(command)',
])
def test_clean_concat_or_overwrite_does_not_gain_taint(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("body", [
    'command := prefix() + user; exec.Command(command)',
    'command := "p" + rewrite(user); exec.Command(command)',
    'command := "p" + user; rewrite(&command); exec.Command(command)',
    'command := "p" + user; exec.Command(reset(&command), command)',
    'command := "p" + user; fmt.Sprintf("fixed"); exec.Command(command)',
    'command := "p" + user; if true { command := "fixed"; exec.Command(command) }',
    'command := "p" + user; _ = false && fmt.Sprintf(command) != ""',
    'command := ("p" + user); exec.Command(command)',
])
def test_unmodelled_effects_scopes_and_expression_shapes_still_stop(body):
    assert _rules(body) == set()


def test_name_only_concat_without_string_literal_anchor_stays_unsupported():
    assert _rules('command := user + suffix; exec.Command(command)',
                  "user, suffix string") == set()


def test_rune_and_numeric_addition_do_not_masquerade_as_string_anchor():
    assert _rules("""command := 'x' + user; fmt.Sprintf("%d", command)""",
                  "user int") == set()


def test_receiver_shadow_does_not_gain_known_sink_identity():
    assert _rules('command := "p" + user; exec := runner; exec.Command(command)',
                  "user string, runner interface{ Command(string) }") == set()
