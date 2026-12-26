"""Literal Go constants must not erase later independent copy evidence."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="raw string"):
    summary = _extract_go_summaries(
        f"func run({parameters}) {{\n{body}\n}}", "constants.go",
    ).get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("declaration", [
    'const label = "unused"',
    'const label string = "unused"',
    'const label = `unused`',
    'const label = 7',
    'const label = true',
    'const first, second = "unused", 7',
    'const label = ("unused")',
])
def test_literal_constant_prefix_preserves_later_copy_origin(declaration):
    assert _rules(f'{declaration}; copy := raw; exec.Command(copy)') == {
        ("raw", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("prefix", ["", "go ", "defer "])
def test_constant_between_copy_and_sink_preserves_capture(prefix):
    assert _rules(f'copy := raw; const note = "unused"; {prefix}exec.Command(copy)') == {
        ("raw", 0, "exec.Command", 0),
    }


def test_constant_does_not_change_parameter_or_argument_positions():
    assert _rules(
        'const note = "unused"; left, right := raw, other; '
        'left, right = right, left; exec.Command(left, right)',
        "raw string, other string",
    ) == {("other", 1, "exec.Command", 0), ("raw", 0, "exec.Command", 1)}


@pytest.mark.parametrize("body", [
    'const fixed = "safe"; copy := fixed; exec.Command(copy)',
    'copy := raw; const fixed = "safe"; copy = fixed; exec.Command(copy)',
    'const note = 1; copy := raw; copy = "safe"; exec.Command(copy)',
    'const note = false; copy := "safe"; exec.Command(copy)',
])
def test_constants_and_overwrites_do_not_invent_origins(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("body", [
    'const (fixed = "safe"); copy := raw; exec.Command(copy)',
    'const size = iota; copy := raw; exec.Command(copy)',
    'const fixed custom = "safe"; copy := raw; exec.Command(copy)',
    'const fixed = len("safe"); copy := raw; exec.Command(copy)',
    'const label = "safe"; copy := raw; mutate(&copy); exec.Command(copy)',
    'const label = "safe"; copy := raw; if true { copy := "safe"; exec.Command(copy) }',
])
def test_unmodelled_constant_forms_calls_and_scopes_stay_unsupported(body):
    assert _rules(body) == set()
