"""Real captured callee files remain scoped to their original occurrence."""

from dataclasses import replace
import os

import pytest


def _capture(root, file, function, line):
    from core.audit.knowledge_requests import KnowledgeOrigin
    from core.audit.refutation_source import capture_source_identity
    from core.audit.review_context_inputs import context_inputs_from_sources, context_inputs_record_digest
    from core.audit.review_input_scope import CapturedReviewInput, ReviewInputScope

    identity = capture_source_identity(root, file)
    assert identity is not None
    record = context_inputs_from_sources([("target", file, identity.sha256)], complete=True)
    digest = context_inputs_record_digest(record)
    assert digest is not None
    return ReviewInputScope(
        KnowledgeOrigin("source-association", file, function, line, line + 1, identity),
        digest, (CapturedReviewInput("target", root.resolve(), file, identity),),
    )


@pytest.mark.parametrize("condition", ["original", "foreign-root", "replaced-same-bytes"],
                         ids=["current-original", "copied-other-root", "same-bytes-new-occurrence"])
def test_callee_union_uses_original_real_file_scope(tmp_path, condition):
    from core.audit.callee_assessment_context import build_callee_assessment_bundle
    from core.audit.orchestrator import ReviewOutcome

    target = tmp_path / "target"
    foreign = tmp_path / "foreign"
    target.mkdir()
    foreign.mkdir()
    text = "def selected(x):\n    return x\n"
    for root in (target, foreign):
        (root / "selected.py").write_text(text)
    (target / "sibling.py").write_text("def sibling(x):\n    return x + 1\n")
    (target / "caller.py").write_text("def caller(x):\n    return selected(x) + sibling(x)\n")
    caller = ReviewOutcome("caller.py", "caller", "clean", "Caller requires both reviews", line=1,
                           review_result={"relies_on": [
                               {"callee": "selected", "file": "selected.py", "line_start": 1},
                               {"callee": "sibling", "file": "sibling.py", "line_start": 1},
                           ]})
    selected = ReviewOutcome("selected.py", "selected", "suspicious", "Selected concern", line=1)
    sibling = ReviewOutcome("sibling.py", "sibling", "suspicious", "Independent concern", line=1)
    original = _capture(target, "selected.py", "selected", 1)
    selected.review_input_scope = original
    sibling.review_input_scope = _capture(target, "sibling.py", "sibling", 1)
    if condition == "foreign-root":
        foreign_scope = _capture(foreign, "selected.py", "selected", 1)
        assert foreign_scope.origin.source_identity.sha256 == original.origin.source_identity.sha256
        assert foreign_scope.inputs[0].root != original.inputs[0].root
        selected.review_input_scope = foreign_scope
    elif condition == "replaced-same-bytes":
        replacement = target / "replacement.py"
        replacement.write_text(text)
        os.replace(replacement, target / "selected.py")
        observed = _capture(target, "selected.py", "selected", 1)
        assert observed.origin.source_identity.sha256 == original.origin.source_identity.sha256
        assert observed.origin.source_identity.version != original.origin.source_identity.version
        # Preserve the actual original scope; no automatic recapture/adoption.
        assert selected.review_input_scope is original
    selected_scope = selected.review_input_scope
    assert selected_scope.current(target) is (condition == "original")
    bundle = build_callee_assessment_bundle(
        caller, [caller, selected, sibling], include_graph=False, target_root=target)
    assert bundle is not None
    expected = (selected, sibling) if condition == "original" else (sibling,)
    assert bundle.contributors == expected
    assert {row["file"] for row in bundle.payload["assessments"]} == {
        outcome.file for outcome in expected}
    if condition == "original":
        assert "stale_assessment: 1" not in bundle.payload["limitations"]
    else:
        assert "stale_assessment: 1" in bundle.payload["limitations"]
    assert selected.review_input_scope is selected_scope
    assert caller.status == "clean" and selected.status == sibling.status == "suspicious"


def test_original_real_source_scope_cannot_bind_another_line_occurrence(tmp_path):
    from core.audit.callee_assessment_context import build_callee_assessment_bundle
    from core.audit.orchestrator import ReviewOutcome

    (tmp_path / "unit.py").write_text("def selected(x):\n    return x\n\ndef sibling(x):\n    return x + 1\n")
    caller = ReviewOutcome("caller.py", "caller", "clean", "Caller", line=1,
                           review_result={"relies_on": [{"callee": "selected", "file": "unit.py", "line_start": 1}]})
    selected = ReviewOutcome("unit.py", "selected", "suspicious", "Original concern", line=1)
    scope = _capture(tmp_path, "unit.py", "selected", 1)
    selected.review_input_scope = scope
    healthy = build_callee_assessment_bundle(caller, [caller, selected], include_graph=False, target_root=tmp_path)
    assert healthy is not None and healthy.contributors == (selected,)
    other = replace(selected, line=4)
    caller.review_result["relies_on"][0]["line_start"] = 4
    assert other.review_input_scope is scope
    assert build_callee_assessment_bundle(caller, [caller, other], include_graph=False, target_root=tmp_path) is None
    assert selected.review_input_scope is scope and selected.line == 1
