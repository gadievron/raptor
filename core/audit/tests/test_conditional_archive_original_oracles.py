"""UNRUN original archive/report oracles using explicitly LEGACY callbacks.

No actual SDK/provider is used; archives remain native_sdk_attested=False.
This qualifies historical DATA retention, never native completion/publication.
"""
from types import SimpleNamespace
import json

import pytest

from core.audit import orchestrator as orch
from core.audit.orchestrator import _aggregate_ihv_verdicts as normal_aggregate
from core.audit.llm_review import make_review_fn
from core.audit.pipeline import ReviewMode
from core.audit.tests.test_conditional_claim_pipeline import declaration, live as live  # noqa: F401 -- fixture
from core.audit.tests.test_llm_review import FakeStructuredResponse
from core.llm.config import ModelConfig
from core.llm.providers import _dict_schema_to_pydantic


from core.audit.tests.test_conditional_continuation import prepare, continue_review
from core.audit.assessment_record import load_assessment_records
from core.audit.orchestrator import _aggregate_ihv_verdicts as actual_aggregate

@pytest.fixture(autouse=True)
def private_process_logs(tmp_path, monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "LOG_DIR", tmp_path / "private-process-logs")


def _create_legacy_archive_run(live, monkeypatch, request, *, trace=None):  # noqa: F811 -- shared fixture factory
    pending_refinement = getattr(request, "param", None) in {"pending-refinement", "pending-retained-assessment"}
    from core.sage import hooks
    from core.audit import context as context_module
    monkeypatch.setattr(context_module, "_get_tool_catalog", lambda: "")
    monkeypatch.setattr(hooks, "_get_client", lambda: None)
    live.config.prefilter = False
    live.config.max_refinements = 0
    live.config.clean_check = False
    live.config.sage_recall = False
    live.config.propagate_constraints = False
    live.config.sweep_validate_findings = False
    monkeypatch.setattr(orch, "_correlated_mech_detector_tool", lambda *a: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda *a: [])
    monkeypatch.setattr(orch, "_get_llm_client", lambda *a: None)
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **kw: outcome)
    if pending_refinement:
        live.config.max_refinements = 2
        monkeypatch.setattr(orch, "_aggregate_ihv_verdicts", normal_aggregate)
        monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *a, **kw: [{"type": "semgrep"}])
        monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **kw: [])
        monkeypatch.setattr(orch, "_try_bound_ihv_synthesis", lambda *a, **kw: None)
    prompts, states = [], []
    if trace is not None:
        # Expose only actual scripted call observations before retention can
        # cancel initial review; this is no source/owner/ACK capability.
        trace.update(prompts=prompts, states=states)
    after = [lambda: None]
    class ScriptedNative:
        _attempt_admission_protocol = 1
        config = SimpleNamespace(config_for_model=lambda name: ModelConfig(provider="anthropic", model_name=name))
        def supports_prompt_caching_for(self):
            return True
        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            prompts.append(prompt)
            continuation = "Executed conditional source-model result" in prompt
            states.append(continuation)
            if continuation:
                from core.audit.conditional_member_policy import conclusion_signature
                for condition in conclusion_signature().conditions:
                    assert condition in prompt
                assert "### Source" in prompt or "parse_header" in prompt
                after[0]()
            payload = {"status": "suspicious", "body": ("Re-evaluated narrowing with the conditional result; object validity, library bindings and allocation success remain assumptions."
                       if continuation else "Initial concern remains unresolved."),
                       "hypothesis": "", "hypotheses": [], "cwe": "", "counter_hypothesis": "",
                       "counter_direction": "refutes_vuln", "verdict_rationale": "No mechanical security verdict."}
            payload["conditional_verification_requests"] = [] if continuation else [declaration()]
            if continuation and getattr(request, "param", None) in {"merged-assessment", "pending-retained-assessment"}:
                payload["body"] = ("Full returned assessment: " + "Independent conditional reasoning. " * 400
                    + "All external conditions remain assumptions; no target proof. END-OF-RETURNED-ASSESSMENT")
                payload["conditional_verification_requests"] = [declaration("CWE-190"), declaration("CWE-680")]
                payload["cwe"] = "CWE-190"
                payload["hypotheses"] = [
                    {"mechanism": "Narrow member controls allocation while wide length controls copy", "cwe": "CWE-190", "confidence": "high"},
                    {"mechanism": "Independent destination extent concern remains unverified", "cwe": "CWE-680", "confidence": "medium"}]
            if not continuation and getattr(request, "param", None) == "with-reference":
                payload["language_reference_requests"] = [{"topic": "conversion from uint32_t to uint16_t",
                    "source_anchor": {"file": "protocol/parser.c", "line": 38},
                    "needed_for": "Understand member narrowing", "priority": "high"}]
            if pending_refinement:
                payload["cwe"] = "CWE-190"
                payload["hypothesis"] = ("Original allocation versus copy size concern" if len(prompts) == 1
                                         else "Replacement material remains an unresolved copy concern")
                if len(prompts) > 1:
                    payload["conditional_verification_requests"] = None
            parsed = _dict_schema_to_pydantic(schema).model_validate(payload).model_dump()
            return FakeStructuredResponse(result=parsed, cost=0)
    reviewer = make_review_fn(ScriptedNative(), task_type="audit", model_name="scripted-local",
                             mode=ReviewMode.SECURITY, out_dir=live.out, escalate_clean=False)
    item = {"kind": "function", "name": "parse_header", "line_start": 25, "line_end": 50, "sloc": 26}
    checklist = {"files": [{"path": "protocol/parser.c", "items": [item]}]}
    live.config.inventory = checklist
    result = orch.OrchestratorResult()
    from core.audit.shared_state import SharedState
    shared = SharedState(checklist=checklist)
    initial_review = (live.runtime.wrap_unit(orch.review_one_function)
                      if pending_refinement else orch.review_one_function)
    prior = initial_review({"file": "protocol/parser.c", **item, "pinned": True},
        shared, live.config, reviewer, result, knowledge_runtime=live.runtime)
    if not any(value is prior for value in result.outcomes):
        result.outcomes.append(prior)
    live.last = prior
    assert prompts
    if not pending_refinement:
        assert len(prompts) == 1
    return SimpleNamespace(c=live, result=result, prior=prior, reviewer=reviewer, checklist=checklist,
                           prompts=prompts, states=states, cache={}, after=after)


@pytest.fixture
def run(live, monkeypatch, request):
    try:
        yield _create_legacy_archive_run(live, monkeypatch, request)
    finally:
        live.runtime.close("owned legacy archive oracle fixture")


def native_intake_without_engines(monkeypatch):
    # Exercise actual IHV revision/intake/aggregation; no static or paid worker.
    monkeypatch.setattr(orch, "_get_llm_client", lambda config: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda cwe: [])
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *args, **kwargs: [])
    monkeypatch.setattr(orch, "_aggregate_ihv_verdicts", actual_aggregate)
    monkeypatch.setattr(orch, "_try_bound_ihv_synthesis", lambda *args, **kwargs: None)



@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
def test_normal_merged_continuation_retains_full_assessment_in_journal_and_report(run, monkeypatch):  # noqa: F811 -- shared fixture
    from core.audit.findings_export import export_findings, write_graded_findings
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    from core.coverage.journal import load_entries
    from core.coverage import journal_mac
    native_intake_without_engines(monkeypatch)
    frame, reservation = prepare(run)
    original_body = run.prior.body
    continue_review(run, frame, reservation)
    final, = run.result.outcomes
    assert final.body == original_body
    history = final.review_result["review_claims"]
    assert history["review"] is None and history["complete"] is False
    assert "merged-candidate-projection-unmapped" in history["omissions"]
    entries = load_entries(run.c.out, fresh=True)
    assert entries and all(journal_mac.entry_provenance(x) == journal_mac.ROW_VERIFIED for x in entries)
    run.c.runtime.write_artifacts(run.c.out)
    data = load_assessment_records(run.c.out)
    recorded = [x for x in data["records"] if x["state"] == "recorded"]
    assert recorded
    row = next(x for x in recorded if x["origin"]["pass_id"] == reservation.packet.pass_id and x["claims"])
    assert len(row["body"]) > 4000 and row["body"].endswith("END-OF-RETURNED-ASSESSMENT")
    assert {x["hypothesis"]["cwe"] for x in row["claims"]} == {"CWE-190"}
    assert len(row["claims"]) == 2
    assert all(x["reference"]["revision_id"] for x in row["claims"])
    assert {x["file"] for x in row["source_inputs"]["sources"]} == {
        "protocol/parser.c", "protocol/message.c", "protocol/message.h"}
    assert row["authoritative"] is False and row["selected_assessment"] is False
    assert row["native_sdk_attested"] is False
    assert row["history_complete"] is False
    export = export_findings([final])
    write_graded_findings(export, run.c.out, prepared_claim_pipeline=run.c.config.prepared_claim_pipeline)
    (run.c.out / "findings.json").write_text(json.dumps(export["findings"]))
    report = generate_report(run.c.out)
    assert report["returned_reviewer_assessments"]["records"]
    _, document = build_audit_document(report, run.c.out)
    text = get_renderer("markdown").render(document).content.decode()
    assert "END-OF-RETURNED-ASSESSMENT" in text and "merged-candidate-projection-unmapped" in text
    assert "Historical returned reviewer assessments" in text
    assert export["findings"][0]["discovery"]["confirmed_by"] == []
    assert final.body == original_body


@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
@pytest.mark.parametrize("fault", ["missing", "tampered", "wrong_pass", "wrong_claim", "wrong_revision", "donor_revision", "journal_tampered"])
def test_saved_assessment_correspondence_refuses_faults(run, fault, monkeypatch):  # noqa: F811 -- shared fixture
    from core.coverage.journal import load_entries
    native_intake_without_engines(monkeypatch)
    frame, reservation = prepare(run)
    continue_review(run, frame, reservation)
    run.c.runtime.write_artifacts(run.c.out)
    before = load_assessment_records(run.c.out)
    row = next(x for x in before["records"] if x["state"] == "recorded")
    path = run.c.out / row["artifact"]
    if fault == "missing":
        path.unlink()
    elif fault == "tampered":
        data = json.loads(path.read_text()); data["body"] = "forged"; path.write_text(json.dumps(data))
    else:
        journal = run.c.out / "review-journal.jsonl"
        rows = [json.loads(x) for x in journal.read_text().splitlines()]
        if fault == "journal_tampered":
            rows[-1]["body"] = "forged"
        elif fault == "wrong_pass":
            rows[-1]["review_claims"]["intakes"][-1]["review"]["origin"]["pass_id"] = "wrong"
        elif fault == "wrong_claim":
            rows[-1]["review_claims"]["intakes"][-1]["claims"][0]["hypothesis"]["cwe"] = "CWE-999"
        elif fault == "donor_revision":
            from core.audit.claims import ClaimRevision
            from core.audit.claim_verification import ClaimVerification
            from core.audit.check_trace import record_claim_observations
            claim = rows[-1]["review_claims"]["intakes"][-1]["claims"][0]
            donor = ClaimRevision(claim["hypothesis"], pass_id="donor-pass", file="protocol/parser.c",
                                  function="parse_header", line_start=25)
            record_claim_observations(run.c.out, file="protocol/parser.c", function="parse_header", line_start=25,
                                      verifications=[ClaimVerification(claim["hypothesis"], claim_revision=donor)])
            claim["reference"] = donor.reference()
        else:
            rows[-1]["review_claims"]["intakes"][-1]["claims"][0]["reference"]["revision_id"] = "0" * 32
        if fault != "journal_tampered":
            # Reproduce a signed writer misassociation, beyond generic MAC refusal.
            from core.coverage.journal_mac import mint_row
            rows[-1]["integrity"] = mint_row(rows[-1])
        journal.write_text("\n".join(json.dumps(x) for x in rows) + "\n")
        load_entries(run.c.out, fresh=True)
    after = load_assessment_records(run.c.out)
    assert not any(x.get("artifact") == row["artifact"] and x["state"] == "recorded" for x in after["records"])


@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
@pytest.mark.parametrize("fault", ["write", "readback", "oversize", "source_drift"])
def test_retention_failures_are_explicit_without_proof_or_retry(run, monkeypatch, fault):  # noqa: F811 -- shared fixture
    from core.audit import assessment_record as records
    native_intake_without_engines(monkeypatch)
    frame, reservation = prepare(run)
    if fault == "write":
        def fail(*args, **kwargs):
            raise OSError("controlled retention failure")
        monkeypatch.setattr(records, "write_bytes_atomically", fail)
    elif fault == "readback":
        monkeypatch.setattr(records, "open_regular_beneath", lambda *args, **kwargs: None)
    elif fault == "oversize":
        monkeypatch.setattr(records, "MAX_BODY_BYTES", 16)
    else:
        original = records.write_bytes_atomically
        def change(*args, **kwargs):
            original(*args, **kwargs)
            path = run.c.root / "protocol/message.h"
            path.write_text(path.read_text() + "\n/* drift during retention */\n")
        monkeypatch.setattr(records, "write_bytes_atomically", change)
    continue_review(run, frame, reservation)
    assessments = [e for e in run.c.runtime.events() if e.get("event") == "review_assessment"
                   and e.get("pass_id") == reservation.packet.pass_id]
    assert len(assessments) == 1
    assert assessments[0]["assessment_record"]["state"] == "unavailable"
    if fault == "source_drift":
        assert run.result.outcomes[0] is run.prior
        assert not any(e.get("event") == "continuation_completed" for e in run.c.runtime.events())
    assert len(run.prompts) == 2
    assert not run.result.outcomes[0].claim_refutations


def test_malformed_history_cannot_abort_report_or_export(tmp_path, monkeypatch):
    from core.audit import record
    from core.audit.findings_export import write_graded_findings
    from core.audit.report import generate_report
    monkeypatch.setattr(record, "load_verified_audit_log", lambda path: [
        {"action": "audit_knowledge", "knowledge_event": []},
        {"action": "audit_knowledge", "knowledge_event": {"event": "review_assessment", "pass_id": []}}])
    data = load_assessment_records(tmp_path)
    assert data["records"] == []
    write_graded_findings({"findings": [], "clean_review_traces": [], "stats": {}}, tmp_path)
    assert generate_report(tmp_path)["returned_reviewer_assessments"]["records"] == []


@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
@pytest.mark.parametrize("fault", ["unicode", "missing_origin", "wrong_line", "cancel"])
def test_negative_retention_inputs_and_cancellation_remain_unavailable(run, monkeypatch, fault):  # noqa: F811 -- shared fixture
    from copy import deepcopy
    from core.audit import assessment_record as records
    outcome = run.prior
    scope = outcome.review_input_scope
    history = deepcopy(outcome.review_result["review_claims"])
    from core.audit.review_input_scope import CapturedReviewInput
    inputs = (CapturedReviewInput("target", run.c.root, scope.origin.file, scope.origin.source_identity),)
    if fault == "unicode":
        outcome.body = "\ud800"
    elif fault == "missing_origin":
        history["review"] = None
    elif fault == "wrong_line":
        outcome.line += 1
    else:
        class Cancelled(BaseException):
            pass
        def cancel(*args, **kwargs):
            raise Cancelled()
        monkeypatch.setattr(records, "write_bytes_atomically", cancel)
        with pytest.raises(Cancelled):
            records.retain_assessment(run.c.out, outcome, origin=scope.origin, attempt_id="a" * 32,
                history=history, inputs=inputs, observed=True)
        return
    result = records.retain_assessment(run.c.out, outcome, origin=scope.origin, attempt_id="a" * 32,
        history=history, inputs=inputs, observed=True)
    assert result["state"] == "unavailable"


def test_malformed_contributors_still_obey_presentation_cap(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from core.audit import record
    from core.coverage import journal, journal_mac
    from core.audit.assessment_record import MAX_RECORDS
    history = {"version": 1, "role": "review-history-only", "review": {
        "attempt_id": "a" * 32, "origin": [], "assessment_record": {}},
        "intakes": [], "complete": False, "omissions": []}
    # Both historical projections consume original journal rows. The panel
    # projection deliberately rejects foreign duck-typed row objects.
    entries = [journal.ReviewJournalEntry(
        ts="2026-11-26T00:00:00Z", run_id=tmp_path.name, file="unit.py",
        function="caller", verdict="clean", source_hash="0" * 64,
        producer="audit", run_path=str(tmp_path.resolve()), review_claims=history)
        for _ in range(MAX_RECORDS + 5)]
    monkeypatch.setattr(record, "load_verified_audit_log", lambda path: [])
    monkeypatch.setattr(journal, "load_entries_checked", lambda *a, **k: SimpleNamespace(entries=entries, complete=True))
    monkeypatch.setattr(journal, "entry_producer", lambda entry: "audit")
    monkeypatch.setattr(journal_mac, "entry_provenance", lambda entry: journal_mac.ROW_VERIFIED)
    data = load_assessment_records(tmp_path)
    assert len(data["records"]) == MAX_RECORDS and data["omitted"] == 5
    assert all(x["state"] == "unavailable" for x in data["records"])


@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
def test_conflicting_authenticated_return_identity_is_not_last_wins(run, monkeypatch):  # noqa: F811 -- shared fixture
    from copy import deepcopy
    from core.audit import record
    native_intake_without_engines(monkeypatch)
    frame, reservation = prepare(run)
    continue_review(run, frame, reservation)
    run.c.runtime.write_artifacts(run.c.out)
    events = record.load_verified_audit_log(run.c.out)
    actual = next(x for x in events if x.get("action") == "audit_knowledge"
                  and x["knowledge_event"].get("event") == "review_assessment"
                  and x["knowledge_event"].get("pass_id") == reservation.packet.pass_id)
    conflicting = deepcopy(actual)
    conflicting["knowledge_event"]["assessment_record"] = {"state": "unavailable"}
    # Real return later in the list must not hide the conflicting same identity.
    monkeypatch.setattr(record, "load_verified_audit_log", lambda path: [conflicting, *events])
    data = load_assessment_records(run.c.out)
    assert not any(x["state"] == "recorded" for x in data["records"])


@pytest.mark.parametrize("run", ["merged-assessment"], indirect=True)
@pytest.mark.parametrize("fault", ["copied_outcome", "intake_write"])
def test_actual_intake_edge_requires_original_return_owner_and_retention(run, monkeypatch, fault):  # noqa: F811 -- shared fixture
    from copy import copy
    from core.audit import record
    native_intake_without_engines(monkeypatch)
    frame, reservation = prepare(run)
    if fault == "copied_outcome":
        original = orch._verify_hypotheses_immediate
        def copied(outcome, *args, **kwargs):
            return original(copy(outcome), *args, **kwargs)
        monkeypatch.setattr(orch, "_verify_hypotheses_immediate", copied)
    else:
        original = record.append_audit_log
        def fail(path, event):
            if event.get("action") == "returned_assessment_intake":
                raise OSError("controlled intake-link retention fault")
            return original(path, event)
        monkeypatch.setattr(record, "append_audit_log", fail)
    continue_review(run, frame, reservation)
    run.c.runtime.write_artifacts(run.c.out)
    data = load_assessment_records(run.c.out)
    assert data["records"] and not any(x["state"] == "recorded" and x.get("claims") for x in data["records"])
    assert all(x["authoritative"] is False for x in data["records"])


@pytest.mark.parametrize("run", ["pending-retained-assessment"], indirect=True)
def test_ready_advisory_survives_owned_continuation_and_null_withdrawal_in_reports(run):  # noqa: F811
    from core.audit.assessment_record import load_assessment_records
    from core.audit.findings_export import export_findings, write_graded_findings
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.coverage.journal import load_entries
    from core.coverage import journal_mac
    from core.reporting.renderers import get_renderer

    assert len(run.prompts) == 1 and run.result.refinement_rounds == 0
    original_body = run.prior.body
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    assert payload.pending_current(run.c.root)
    continue_review(run, frame, reservation)
    assert run.states == [False, True]
    completed, = [e for e in run.c.runtime.events() if e.get("event") == "continuation_completed"]
    assert completed["pass_id"] == reservation.packet.pass_id
    assert "context:conditional_source_model:" + payload.version in completed["delivered_request_ids"]
    assert run.c.config.prepared_claim_pipeline.conditional_review_contexts() == ()
    assert not payload.pending_current(run.c.root)
    assert payload.current(run.c.root), "historical advisory bytes remain separate from withdrawn facts"
    final, = run.result.outcomes
    assert final.body == original_body
    entries = load_entries(run.c.out, fresh=True)
    assert entries and all(journal_mac.entry_provenance(e) == journal_mac.ROW_VERIFIED for e in entries)
    run.c.runtime.write_artifacts(run.c.out)
    data = load_assessment_records(run.c.out)
    row, = [r for r in data["records"] if r["state"] == "recorded"
            and r["origin"]["pass_id"] == reservation.packet.pass_id]
    assert row["claims"] and all(c["reference"]["revision_id"] for c in row["claims"])
    assert len(row["body"]) > 4000 and row["body"].endswith("END-OF-RETURNED-ASSESSMENT")
    assert row["authoritative"] is False and row["selected_assessment"] is False
    assert row["native_sdk_attested"] is False
    assert {s["file"] for s in row["source_inputs"]["sources"]} == {
        "protocol/parser.c", "protocol/message.c", "protocol/message.h"}
    export = export_findings([final])
    write_graded_findings(export, run.c.out, prepared_claim_pipeline=run.c.config.prepared_claim_pipeline)
    (run.c.out / "findings.json").write_text(json.dumps(export["findings"]))
    report = generate_report(run.c.out)
    exported, = [r for r in report["returned_reviewer_assessments"]["records"]
                 if r["state"] == "recorded" and r["origin"]["pass_id"] == reservation.packet.pass_id]
    assert exported["body"] == row["body"]
    _, document = build_audit_document(report, run.c.out)
    markdown = get_renderer("markdown").render(document).content.decode()
    # Complete historical bodies span bounded paragraph blocks; only renderer
    # separators differ from the exact body already verified in JSON above.
    assert row["body"] in markdown.replace("\n", "") and "Historical returned reviewer assessments" in markdown
    assert final.body == original_body and final.status == "suspicious"
    assert export["findings"][0]["discovery"]["confirmed_by"] == []
