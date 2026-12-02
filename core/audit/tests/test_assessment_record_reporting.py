"""Historical archive report joins do not change selected verdicts or proof."""
from copy import deepcopy
import json

import pytest

from core.audit.assessment_record import ROLE, assessment_record_blocks
from core.audit.tests.test_assessment_record import archive_case as archive_case, intake_and_publish, BODY  # noqa: F401


@pytest.mark.parametrize("body", [BODY, "START " + "α" * 8000 + "z" * 40000 + " END"])
def test_complete_archived_body_reaches_real_report_without_changing_assessment(archive_case, monkeypatch, body):
    from core.audit.findings_export import export_findings, write_graded_findings
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    from core.audit.tests import test_assessment_record as fixture_module
    monkeypatch.setattr(fixture_module, "BODY", body)
    case = archive_case()
    outcome = intake_and_publish(case, monkeypatch)
    selected = (outcome.status, outcome.body, outcome.hypothesis, outcome.cost_usd, outcome.claim_refutations)
    exported = export_findings([outcome]); before = deepcopy(exported)
    write_graded_findings(exported, case.out)
    (case.out / "findings.json").write_text(json.dumps(exported["findings"]))
    report = generate_report(case.out)
    row, = [row for row in report["returned_reviewer_assessments"]["records"] if row["state"] == "recorded"]
    assert row["body"] == body and row["native_sdk_attested"] is False
    _, document = build_audit_document(report, case.out)
    markdown = get_renderer("markdown").render(document).content.decode()
    assert body in markdown.replace("\n", "") and "Historical returned reviewer assessments" in markdown
    assert "does not attest native SDK execution" in markdown
    for key in ("status", "confidence", "verification_tier", "hypothesis"):
        assert exported["findings"][0][key] == before["findings"][0][key]
    assert exported["findings"][0]["discovery"]["confirmed_by"] == []
    assert (outcome.status, outcome.body, outcome.hypothesis, outcome.cost_usd, outcome.claim_refutations) == selected


@pytest.mark.parametrize("rows", [[None], [{"state": "recorded"}], "bad", [{}] * 33])
def test_malformed_archive_presentation_is_bounded_and_nonfatal(rows):
    blocks = assessment_record_blocks({"returned_reviewer_assessments": {"role": ROLE, "records": rows}})
    assert blocks and len(blocks) == 1


def test_binary_archive_blocks_render_complete_body_and_conditional_abi():
    from core.reporting.document import ReportDocument
    from core.reporting.renderers import get_renderer

    body = "START " + "α" * 9000 + " complete returned reasoning END"
    blocks = assessment_record_blocks({"returned_reviewer_assessments": {
        "role": ROLE,
        "records": [{"state": "recorded", "origin": {"pass_id": "binary"},
                     "body": body, "claims": [], "history_omissions": [],
                     "authoritative": False, "native_sdk_attested": False,
                     "binary_initial_inputs": {"role": "conditional_assumption_not_verification_evidence"}}],
    }})
    markdown = get_renderer("markdown").render(ReportDocument(
        "Returned assessments", "audit", "archive", blocks=blocks)).content.decode()
    assert body in markdown.replace("\n", "")
    assert "conditional, not verification evidence" in markdown
    assert "not authoritative" in markdown
