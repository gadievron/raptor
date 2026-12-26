"""Direct go/defer sink arguments capture copy origins at the statement."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="user string"):
    source = f"func run({parameters}) {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "deferred.go")["run"]
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("prefix", ["go", "defer"])
@pytest.mark.parametrize("body", [
    "command := user; {prefix} exec.Command(command)",
    "var command string = user; {prefix} exec.Command(command)",
    'var first, command = "fixed", user; _ = first; {prefix} exec.Command(command)',
    'command := user; {prefix} exec.Command(command); command = "fixed"; _ = command',
    'left, right := user, "fixed"; left, right = right, left; {prefix} exec.Command(right)',
], ids=["copy", "typed-var", "parallel", "captured-before-overwrite", "swap"])
def test_go_and_defer_capture_copy_origin_at_statement(prefix, body):
    assert _rules(body.format(prefix=prefix)) == {("user", 0, "exec.Command", 0)}


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_literal_argument_keeps_later_argument_index(prefix):
    assert _rules(f'command := user; {prefix} fmt.Sprintf("%s", command)') == {
        ("user", 0, "fmt.Sprintf", 1),
    }


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_original_parameter_index_survives_scheduled_call(prefix):
    assert _rules(f'command := second; {prefix} exec.Command(command)',
                  "first, second string") == {("second", 1, "exec.Command", 0)}


@pytest.mark.parametrize("prefix", ["go", "defer"])
@pytest.mark.parametrize("body", [
    'command := "fixed"; {prefix} exec.Command(command); command = user; _ = command',
    'command := user; command = "fixed"; {prefix} exec.Command(command)',
    'command := user; rewrite(&command); {prefix} exec.Command(command)',
    'command := user; {prefix} exec.Command(reset(&command), command)',
    'command := user; {prefix} unknown(command); exec.Command(command)',
    'command := user; {prefix} func() {{ exec.Command(command) }}()',
    'command := user; _ = false && fmt.Sprintf(command) != ""',
    'command := user; fmt.Sprintf("fixed"); {prefix} exec.Command(command)',
], ids=["captured-clean", "overwritten", "mutation", "nested-mutation", "unknown-call", "closure", "short-circuit", "earlier-executed-call"])
def test_scheduled_calls_do_not_reuse_unknown_or_later_origins(prefix, body):
    assert _rules(body.format(prefix=prefix)) == set()


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_local_method_receiver_cannot_resolve_to_sink_package(prefix):
    assert _rules(f"command := user; exec := runner; {prefix} exec.Command(command)",
                  "user string, runner interface{ Command(string) }") == set()


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_callback_function_value_does_not_inherit_named_sink_identity(prefix):
    assert _rules(f"command := user; launch := exec.Command; {prefix} launch(command)") == set()


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_scheduled_call_does_not_assume_bindings_survive_into_later_sink(prefix):
    assert _rules(f'command := "fixed"; {prefix} fmt.Sprintf(command); command = user; exec.Command(command)') == set()


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_original_direct_parameter_hint_is_not_duplicated(prefix):
    assert _rules(f"command := user; {prefix} exec.Command(user); _ = command") == {
        ("user", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_direct_parameter_rule_multiplicity_is_preserved(prefix):
    source = f"func run(user string) {{ command := user; {prefix} exec.Command(user); _ = command }}"
    summary = _extract_go_summaries(source, "deferred.go")["run"]
    assert len(summary.taint_rules) == 1
    rule = summary.taint_rules[0]
    assert (rule.source_param, rule.source_index, rule.sink_call, rule.sink_arg_index) == (
        "user", 0, "exec.Command", 0,
    )
