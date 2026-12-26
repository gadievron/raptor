"""Go result origins remain heuristic and stop at unmodelled effects."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="user string", results="string"):
    source = f"func run({parameters}) {results} {{\n{body}\n}}"
    summary = _extract_go_summaries(source, "results.go").get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(rule.evidence_tier is EvidenceTier.HEURISTIC for rule in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    "return user",
    "copy := user; return copy",
    "var copy string = user; return copy",
    'copy := "prefix" + user; return copy',
    'left, right := "fixed", user; _ = left; return right',
    'left, right := user, "fixed"; left, right = right, left; _ = left; return right',
])
def test_explicit_return_preserves_original_parameter(body):
    assert _rules(body) == {("user", 0, "return", 0)}


@pytest.mark.parametrize("body", [
    "out = user; return",
    'out = "fixed"; out = user; return',
    'out = "prefix" + user; return',
    "copy := user; out = copy; return",
])
def test_bare_named_return_preserves_current_result_origin(body):
    assert _rules(body, results="(out string)") == {("user", 0, "return", 0)}


def test_grouped_named_results_preserve_result_position():
    assert _rules('first, out = "fixed", user; return',
                  results="(first, out string)") == {("user", 0, "return", 1)}


def test_simultaneous_named_result_reassignment_uses_old_rhs():
    assert _rules("left, right = first, second; left, right = right, left; return",
                  parameters="first, second string", results="(left, right string)") == {
        ("second", 1, "return", 0), ("first", 0, "return", 1),
    }


def test_explicit_multiple_return_keeps_parameter_and_result_indices():
    assert _rules("return second, first", parameters="first, second string",
                  results="(string, string)") == {
        ("second", 1, "return", 0), ("first", 0, "return", 1),
    }


def test_blank_named_result_does_not_shift_origin():
    assert _rules("out = user; return", results="(_ string, out string)") == {
        ("user", 0, "return", 1),
    }


def test_named_result_assignment_reaches_existing_sink_before_call_barrier():
    assert _rules("out = user; exec.Command(out); return", results="(out string)") == {
        ("user", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("prefix", ["go", "defer"])
def test_named_result_origin_reaches_scheduled_sink(prefix):
    expected = {("user", 0, "exec.Command", 0)}
    if prefix == "defer":
        # Inert deferred exec builders evaluate arguments now without running
        # the builder; the named result survives to the following bare return.
        expected.add(("user", 0, "return", 0))
    assert _rules(f"out = user; {prefix} exec.Command(out); return", results="(out string)") == expected


@pytest.mark.parametrize("body, expected", [
    ('out = user; defer exec.Command(out); out = "fixed"; return',
     {("user", 0, "exec.Command", 0)}),
    ('out = "fixed"; defer exec.Command(out); out = user; return',
     {("user", 0, "return", 0)}),
    ("out = user; defer exec.CommandContext(0, out); return",
     {("user", 0, "exec.CommandContext", 1), ("user", 0, "return", 0)}),
    ('out = user; defer fmt.Sprintf("fixed"); return', set()),
], ids=["overwrite-after-capture", "assign-after-clean-capture", "context-builder", "other-deferred-barrier"])
def test_deferred_builder_result_origin_uses_current_binding_and_closed_call_role(body, expected):
    assert _rules(body, results="(out string)") == expected


@pytest.mark.parametrize("body", [
    "return", 'out = "fixed"; return',
    'out = user; out = "fixed"; return',
    'user = "fixed"; out = user; return',
    'out = user; return "fixed"',
])
def test_named_zero_constant_or_overwritten_result_adds_no_raw_return(body):
    assert _rules(body, results="(out string)") == set()


def test_swap_clean_result_does_not_inherit_other_position():
    assert _rules('left, right := user, "fixed"; left, right = right, left; _ = right; return left') == set()


@pytest.mark.parametrize("body", [
    "out = rewrite(user); return",
    "out = user; rewrite(&out); return",
    'out = user; fmt.Sprintf("fixed"); return',
    'if true { out := user; _ = out }; return',
])
def test_unknown_calls_and_nested_shadow_remain_unsupported(body):
    assert _rules(body, results="(out string)") == set()


def test_unnamed_complex_result_shape_is_not_guessed():
    assert _rules("return user", parameters="user map[string]int", results="map[string]int") == set()


def test_named_callback_result_shape_is_not_guessed():
    assert _rules("out = callback; return", parameters="callback func(string)",
                  results="(out func(string))") == set()


def test_known_sink_result_is_not_assumed_to_be_raw_passthrough():
    assert _rules('return fmt.Sprintf("%s", user)') == {("user", 0, "fmt.Sprintf", 1)}


def test_void_bare_return_does_not_create_return_origin():
    assert _rules("return", results="") == set()


def test_simple_slice_result_preserves_original_parameter_origin():
    assert _rules("return user", parameters="user []byte", results="[]byte") == {
        ("user", 0, "return", 0),
    }
