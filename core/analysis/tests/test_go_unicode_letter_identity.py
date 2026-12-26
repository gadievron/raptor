"""Go letter identity must not use Python's normalising identifier policy."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


@pytest.mark.parametrize("body, parameters", [
    ('const ͺ = "unused"; copy := raw; exec.Command(copy)', "raw string"),
    ('var ͺ = raw; exec.Command(ͺ)', "raw string"),
    ('ͺ := raw; exec.Command(ͺ)', "raw string"),
    ('copy := raw; ͺ := (copy); exec.Command((ͺ))', "raw string"),
    ('copy := ͺ; exec.Command(copy)', "ͺ string"),
])
def test_go_modifier_letter_preserves_exact_source_identity(body, parameters):
    summary = _extract_go_summaries(
        f"func run({parameters}) {{\n{body}\n}}", "letter.go",
    ).get("run")
    rules = set() if summary is None else {
        (r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
        for r in summary.taint_rules
    }
    expected_name = "ͺ" if parameters == "ͺ string" else "raw"
    assert rules == {(expected_name, 0, "exec.Command", 0)}
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
