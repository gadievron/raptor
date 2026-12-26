"""Go copy-assignment flow hints preserve simultaneous RHS values."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="user string", result_type=""):
    source = f"func run({parameters}) {result_type} {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "copy.go")["run"]
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    "command := user; exec.Command(command)",
    "first := user; command := first; exec.Command(command)",
    'first, command := "fixed", user; _ = first; exec.Command(command)',
    'command := "fixed"; command = user; exec.Command(command)',
    'left, right := user, "fixed"; left, right = right, left; exec.Command(right)',
    '_, command := "fixed", user; exec.Command(command)',
    'command := user // keep original value\nexec.Command(command)',
], ids=["copy", "chain", "parallel-second", "reassign", "swap", "blank", "comment"])
def test_original_parameter_reaches_sink_through_go_copies(body):
    assert ("user", 0, "exec.Command", 0) in _rules(body)


@pytest.mark.parametrize("body", [
    'first, command := user, "fixed"; _ = first; exec.Command(command)',
    'command := user; command = "fixed"; exec.Command(command)',
    'left, right := user, "fixed"; left, right = right, left; exec.Command(left)',
    'command := "user"; exec.Command(command)',
    'command := `user; command = user`; exec.Command(command)',
    '// command := user\ncommand := "fixed"; exec.Command(command)',
    'command := user; worker.Command(command)',
    'user = "fixed"; command := user; exec.Command(command)',
], ids=["parallel-clean", "overwrite", "swap-clean", "string", "raw-string", "comment", "receiver", "parameter-overwrite"])
def test_clean_copy_positions_and_unrelated_receiver_do_not_gain_hints(body):
    assert _rules(body) == set()


def test_copy_reaches_returned_sink_without_guessing_call_result():
    rules = _rules("command := user; return exec.Command(command)", result_type="*exec.Cmd")
    assert ("user", 0, "exec.Command", 0) in rules


def test_unsupported_receiver_call_stops_extra_copy_inference():
    # Even without an explicit &, a Go method can mutate a pointer receiver.
    assert _rules("command := user; state.Rewrite(); exec.Command(command)") == set()


def test_nested_argument_mutation_cannot_reuse_copy_taint():
    assert _rules("command := user; exec.Command(reset(&command), command)") == set()


def test_previous_argument_call_cannot_leave_later_sink_with_stale_copy():
    assert _rules("command := user; first, second := reset(&command), exec.Command(command); _ = first; _ = second") == set()


def test_parameter_shadowing_a_sink_package_is_not_resolved_as_that_package():
    assert _rules("command := user; exec.Command(command)", "user string, exec Commander") == set()


def test_short_circuit_expression_does_not_mint_an_unexecuted_sink_hint():
    assert _rules('command := user; _ = false && fmt.Sprintf(command) != ""') == set()


def test_parallel_assignment_preserves_second_parameter_index():
    rules = _rules("discard, command := first, second; _ = discard; exec.Command(command)",
                   "first, second string")
    assert rules == {("second", 1, "exec.Command", 0)}


def test_nested_shadow_does_not_inherit_the_outer_copy():
    assert _rules('command := user; _ = command; if ready { command := "fixed"; exec.Command(command) }',
                  "user string, ready bool") == set()


def test_unknown_call_result_does_not_reuse_stale_copy_hint():
    # Unknown result propagation is outside the added inference, not proof
    # of sanitisation. Existing direct evidence must still be retained.
    rules = _rules("command := user; command = rewrite(command); exec.Command(command); db.Query(user)")
    assert ("user", 0, "exec.Command", 0) not in rules
    assert ("user", 0, "db.Query", 0) in rules


def test_alias_hint_does_not_duplicate_existing_direct_hint():
    source = "func run(user string) { command := user; exec.Command(user); exec.Command(command) }"
    rules = _extract_go_summaries(source, "copy.go")["run"].taint_rules
    assert [(r.source_param, r.sink_call, r.sink_arg_index) for r in rules] == [
        ("user", "exec.Command", 0),
    ]
