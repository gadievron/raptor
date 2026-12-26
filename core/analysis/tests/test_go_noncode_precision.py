"""Go literal/comment text must not become executable summary evidence."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _summary(body):
    return _extract_go_summaries(
        f"func run(raw string) {{\n{body}\n}}", "noncode.go",
    ).get("run")


def _rules(body):
    summary = _summary(body)
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("body", [
    'const note = "exec.Command(raw)"; _ = note',
    'const note = `exec.Command(raw)`; _ = note',
    r'const note = "quoted \"exec.Command(raw)\""; _ = note',
    '// exec.Command(raw)\n',
    '/* exec.Command(raw) */',
    '/* example:\nexec.Command(raw)\n*/',
    'exec.Command("raw")',
    'exec.Command(`raw`)',
    'exec.Command(/* raw */ "fixed")',
    'fmt.Sprintf("raw")',
])
def test_noncode_parameter_mentions_do_not_create_sink_origins(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("body", [
    'exec.Command(raw)',
    'exec.Command("prefix" + raw)',
    'exec.Command(/* explanation */ raw)',
    "const brace = '{'; _ = brace; exec.Command(raw)",
    r'const note = "slash\\"; _ = note; exec.Command(raw)',
    r'const note = `slash\`; _ = note; exec.Command(raw)',
])
def test_executable_origins_survive_literal_and_comment_filtering(body):
    assert _rules(body) == {("raw", 0, "exec.Command", 0)}


def test_actual_literal_only_sink_remains_a_callee_without_parameter_origin():
    summary = _summary('exec.Command("raw")')
    assert summary is not None
    assert "exec.Command" in summary.callees
    assert summary.taint_rules == []


def test_documented_sink_is_not_an_executable_callee():
    summary = _summary('const note = "exec.Command(raw)"; _ = note')
    assert summary is None or "exec.Command" not in summary.callees


def test_documented_function_header_does_not_create_a_function():
    summaries = _extract_go_summaries(
        'func run(raw string) {\n'
        'const note = `func decoy(raw string) { exec.Command(raw) }`\n'
        '_ = note\nexec.Command(raw)\n}',
        "documented.go",
    )
    assert "decoy" not in summaries
    assert "run" in summaries
    assert {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summaries["run"].taint_rules} == {("raw", 0, "exec.Command", 0)}


def test_literal_comma_does_not_change_real_argument_position():
    assert _rules('exec.Command("prefix,raw", raw)') == {
        ("raw", 0, "exec.Command", 1),
    }


@pytest.mark.parametrize("body", [
    'const note = "exec.Command(raw)',
    '/* exec.Command(raw)',
])
def test_malformed_noncode_endings_do_not_invent_executable_origins(body):
    # Absence of a hint for malformed source is not proof of program safety.
    assert _rules(body) == set()


def test_reviewed_copy_dependency_preserves_its_original_parameter_origin():
    assert _rules('copy := raw; exec.Command(copy)') == {
        ("raw", 0, "exec.Command", 0),
    }
