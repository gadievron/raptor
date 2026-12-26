"""Go grouping parentheses preserve inert copy values, not call effects."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="raw string"):
    summaries = _extract_go_summaries(
        f"func run({parameters}) {{\n{body}\n}}", "grouping.go",
    )
    summary = summaries.get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(rule.evidence_tier is EvidenceTier.HEURISTIC for rule in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    'copy := (raw); exec.Command(copy)',
    'copy := ((raw)); exec.Command(copy)',
    'var copy string = (raw); exec.Command(copy)',
    'copy := raw; next := (copy); exec.Command(next)',
    'copy := raw; exec.Command((copy))',
    'copy := raw; go exec.Command((copy))',
    'copy := raw; defer exec.Command(((copy)))',
])
def test_grouping_preserves_current_parameter_origin(body):
    assert _rules(body) == {("raw", 0, "exec.Command", 0)}


def test_simultaneous_grouped_rhs_uses_old_values_and_original_argument_positions():
    assert _rules(
        'left, right := raw, other; left, right = (right), (left); '
        'exec.Command((left), (right))',
        "raw string, other string",
    ) == {("other", 1, "exec.Command", 0), ("raw", 0, "exec.Command", 1)}


@pytest.mark.parametrize("body", [
    'copy := ("safe"); exec.Command(copy)',
    'copy := (`safe`); exec.Command(copy)',
    'copy := raw; copy = ("safe"); exec.Command(copy)',
    'copy := (raw); copy = "safe"; exec.Command(copy)',
    'copy := raw; copy = "safe"; exec.Command((copy))',
])
def test_grouped_constants_and_definite_overwrites_do_not_keep_stale_origins(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("body", [
    'copy := (rewrite(raw)); exec.Command(copy)',
    'copy := raw; mutate(&copy); exec.Command((copy))',
    'copy := raw; exec.Command((copy), mutate(&copy))',
    'copy := raw; if true { copy := "safe"; exec.Command((copy)) }',
    'copy := raw; (exec).Command(copy)',
    'copy := (raw[0]); exec.Command(copy)',
    'copy := (raw.field); exec.Command(copy)',
])
def test_grouping_does_not_prove_effects_scopes_receivers_or_other_expressions(body):
    assert _rules(body) == set()


def test_existing_plain_identifier_copy_is_preserved():
    assert _rules('copy := raw; exec.Command(copy)') == {
        ("raw", 0, "exec.Command", 0),
    }
