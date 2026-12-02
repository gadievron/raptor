"""Category-only G5 exclusions never manufacture finding evidence; UNRUN."""
import pytest
from core.audit import orchestrator as orch


def outcome(file, cwe, **kwargs):
    return orch.ReviewOutcome(file=file, function="WithUser", status="finding",
        body=kwargs.get("body", "A caller-controlled arithmetic or nil-input path may fail."),
        hypothesis=kwargs.get("hypothesis", "Caller input can reach the described failure."),
        review_result={"cwe_class": cwe}, evidence_tool="")


@pytest.mark.parametrize("file,cwe", [
    ("identity.go", "CWE-190"),
    ("identity.go", "CWE-191"),
    ("identity.go", "CWE-193"),
    ("identity.go", "CWE-476"),
    ("Service.java", "CWE-476"),
    ("boundary.py", "CWE-193"),
])
def test_non_raw_memory_category_keeps_original_g2_refusal(file, cwe):
    actual = outcome(file, cwe)
    original_result = dict(actual.review_result)
    assert orch._check_language_cwe_mismatch(actual) is None
    violations = orch._check_finding_gates(actual)
    assert violations == ["G2: finding emitted without tool-grounded evidence"]
    assert actual.status == "finding"  # Gate inspection itself does not promote or rewrite.
    assert actual.evidence_tool == ""
    assert actual.review_result == original_result
    assert not actual.review_result.get("g2_invariant_bypass")


@pytest.mark.parametrize("file,cwe", [
    ("buffer.py", "CWE-120"),
    ("Buffer.java", "CWE-416"),
    ("buffer.go", "CWE-787"),
    ("buffer.rs", "CWE-415"),
])
def test_raw_memory_categories_still_fail_both_original_g2_and_g5(file, cwe):
    actual = outcome(file, cwe)
    violations = orch._check_finding_gates(actual)
    assert "G2: finding emitted without tool-grounded evidence" in violations
    assert f"G5: language-CWE mismatch: {cwe} (memory corruption) claimed in " + file[file.rfind("."):] + " file" in violations
    assert len(violations) == 2
    assert actual.evidence_tool == ""
    assert not actual.review_result.get("g2_invariant_bypass")


def test_arithmetic_category_correction_preserves_all_other_finding_gates():
    actual = outcome("identity.go", "CWE-191", body="", hypothesis="")
    prior = [{"key": "identity.go:WithUser:3", "action": "orchestrator_review", "status": "suspicious"}]
    violations = orch._check_finding_gates(actual, audit_log=prior)
    assert violations == [
        "G1: finding emitted without testable hypothesis",
        "G2: finding emitted without tool-grounded evidence",
        "G3: re-recording without new tool evidence",
        "G4: finding/suspicious with empty annotation body",
    ]
    assert actual.evidence_tool == "" and actual.review_result == {"cwe_class": "CWE-191"}
