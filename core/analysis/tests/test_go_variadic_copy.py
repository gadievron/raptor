"""Direct configured Go variadic sinks preserve slice-copy origin hints."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="raw []string"):
    summary = _extract_go_summaries(
        f"func run({parameters}) {{\n{body}\n}}", "variadic.go",
    ).get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    'copy := raw; exec.Command("fixed", copy...)',
    'var copy = raw; exec.Command("fixed", copy...)',
    'copy := raw; next := copy; exec.Command("fixed", next...)',
    'copy := raw; exec.Command("fixed", (copy)...)',
    'copy := raw; command := exec.Command("fixed", copy...); _ = command',
    'const note = "unused"; copy := raw; exec.Command("fixed", copy...)',
])
def test_direct_slice_copy_reaches_variadic_argument_slot(body):
    assert _rules(body) == {("raw", 0, "exec.Command", 1)}


def test_context_and_slice_origins_keep_original_parameter_and_argument_positions():
    assert _rules(
        'copy := raw; exec.CommandContext(ctx, "fixed", copy...)',
        "ctx context.Context, raw []string",
    ) == {("ctx", 0, "exec.CommandContext", 0), ("raw", 1, "exec.CommandContext", 2)}


def test_command_name_and_slice_sources_keep_distinct_positions():
    assert _rules(
        'copy := raw; exec.Command(name, copy...)', "raw []string, name string",
    ) == {("name", 1, "exec.Command", 0), ("raw", 0, "exec.Command", 1)}


def test_parallel_slice_swap_reads_old_origins():
    assert _rules(
        'left, right := raw, other; left, right = right, left; '
        'exec.Command("fixed", left...)', "raw []string, other []string",
    ) == {("other", 1, "exec.Command", 1)}


@pytest.mark.parametrize("body", [
    'copy := raw; copy = nil; exec.Command("fixed", copy...)',
    'copy := raw; mutate(copy); exec.Command("fixed", copy...)',
    'copy := raw; exec.Command("fixed", transform(copy)...)',
    'copy := raw; exec.Command("fixed", copy[:1]...)',
    'copy := raw; go exec.Command("fixed", copy...)',
    'copy := raw; defer exec.Command("fixed", copy...)',
    'copy := raw; unknown.Command("fixed", copy...)',
])
def test_effects_slicing_and_delayed_slice_element_reads_stay_unproved(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("body", [
    'copy := raw; exec.Command(copy...)',
    'copy := raw; exec.Command("fixed", "extra", copy...)',
    'copy := raw; exec.Command("fixed", copy..., "extra")',
])
def test_expansion_must_occupy_the_single_declared_variadic_slot(body):
    # Malformed call shapes are not evidence about a valid program's safety.
    assert _rules(body) == set()


def test_unresolved_receiver_shadow_does_not_gain_configured_sink_identity():
    assert _rules(
        'copy := raw; exec.Command("fixed", copy...)', "raw []string, exec runner",
    ) == set()
