"""A receiver value named exec does not establish standard-package identity."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


_TYPES = (
    'type Runner struct{}\n'
    'type Other struct{}\n'
    'func (o Other) Command(value string, rest ...string) {}\n'
    'type Box[T any] struct{}\n'
    'func (r Runner) Command(value string, rest ...string) {}\n'
    'func (r Runner) CommandContext(first, second string) {}\n'
    'func (b Box[T]) Command(value string, rest ...string) {}\n'
)


def _summaries(declarations, import_line='import "os/exec"', binding='var _ = exec.Command'):
    source = f"package fixture\n{import_line}\n{binding}\n" + _TYPES + declarations
    return _extract_go_summaries(source, "receiver_origin.go")


def _summary(body, receiver="exec Runner", parameters="raw string", result=""):
    return _summaries(f"func ({receiver}) Run({parameters}) {result} {{ {body} }}").get("Run")


def _rules(summary):
    assert summary is not None
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("receiver, body, owner", [
    ("exec Runner", "exec.Command(raw)", "Runner"),
    ("exec *Runner", "exec.Command(raw)", "Runner"),
    ("exec Box[T]", "exec.Command(raw)", "Box"),
    ("exec Runner", "exec . Command(raw)", "Runner"),
    ("exec Runner", "exec /* value, not package */ .Command(raw)", "Runner"),
    ("exec Runner", "exec.Command(raw); exec.Command(raw)", "Runner"),
])
def test_bound_receiver_keeps_origin_as_declared_member_hint(receiver, body, owner):
    summary = _summary(body, receiver)
    assert _rules(summary) == {("raw", 0, owner + ".Command", 0)}
    assert not summary.is_empty()  # Unknown target is not treated as clean.


def test_receiver_member_hint_preserves_parameter_and_argument_positions():
    assert _rules(_summary(
        'exec.Command("fixed", raw)', parameters="ignored string, raw string",
    )) == {("raw", 1, "Runner.Command", 1)}


def test_receiver_context_member_preserves_both_original_paths():
    assert _rules(_summary(
        'exec.CommandContext(ctx, raw)', parameters="ctx string, raw string",
    )) == {("ctx", 0, "Runner.CommandContext", 0), ("raw", 1, "Runner.CommandContext", 1)}


def test_real_package_call_with_differently_named_receiver_is_preserved():
    assert _rules(_summary('exec.Command(raw)', receiver="worker Runner")) == {
        ("raw", 0, "exec.Command", 0),
    }


def test_literal_only_member_does_not_invent_input_origin():
    summary = _summary('exec.Command("raw")')
    assert _rules(summary) == set()
    assert "exec.Command" in summary.callees


def test_unknown_function_field_retains_a_data_path_without_external_identity_proof():
    summary = _extract_go_summaries(
        'package fixture\nimport "os/exec"\n'
        'type Callback struct { Command func(string, ...string) *exec.Cmd }\n'
        'func (exec Callback) Run(raw string) { exec.Command(raw) }',
        "callback.go",
    )["Run"]
    assert _rules(summary) == {("raw", 0, "Callback.Command", 0)}
    assert not summary.is_empty()
    assert "exec.Command" in summary.callees  # Retain original source spelling.


def test_mixed_dot_import_call_is_not_silently_retagged_as_a_receiver_only():
    summary = _summaries(
        'func (exec Runner) Run(raw string) { exec.Command(raw); Command(raw) }',
        import_line='import . "os/exec"', binding='var _ = Command',
    )["Run"]
    assert _rules(summary) == {("raw", 0, "exec.Command", 0)}


def test_mixed_alias_package_call_keeps_existing_external_hint():
    summary = _summaries(
        'func (exec Runner) Run(raw string) { exec.Command(raw); stdexec.Command(raw) }',
        import_line='import stdexec "os/exec"', binding='var _ = stdexec.Command',
    )["Run"]
    assert _rules(summary) == {("raw", 0, "exec.Command", 0)}


def test_duplicate_bare_method_name_does_not_borrow_earlier_receiver_metadata():
    summaries = _summaries(
        'func (exec Runner) Run(raw string) { exec.Command(raw) }\n'
        'func (worker Other) Run(raw string) { exec.Command(raw) }',
    )
    # The short-name summary map cannot certify either physical owner.
    assert "Run" not in summaries


def test_result_signature_outside_metadata_slice_preserves_existing_unknown_hint():
    assert _rules(_summary('exec.Command(raw); return 0', result="int")) == {
        ("raw", 0, "exec.Command", 0),
    }


def test_nested_receiver_shadow_does_not_borrow_outer_declared_type():
    summary = _summary(
        '{ exec := Other{}; exec.Command(raw) }',
    )
    # The conservative result remains unqualified rather than claiming Runner.
    assert _rules(summary) == {("raw", 0, "exec.Command", 0)}


def test_function_literal_parameter_does_not_borrow_outer_receiver_type():
    summary = _summary(
        'invoke := func(exec Other) { exec.Command(raw) }; _ = invoke',
    )
    assert _rules(summary) == {("raw", 0, "exec.Command", 0)}
