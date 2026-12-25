"""Actual legacy outer graph owns conditional continuation and history.

Scripted callback admission is measured, not native SDK/provider attestation.
The explicit caller-managed AUTO path uses no fake llm_budget_client. Genuine
SDK wire/source-owner controls live in test_original_conditional_admission_currentness.
"""
import json
from threading import Event, Lock
from types import SimpleNamespace

import pytest

from core.audit import capabilities, orchestrator as orch
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_conditional_claim_pipeline import declaration
from core.audit.tests.test_member_copy_observation import FIXTURES
from core.audit.tests.test_llm_review import FakeStructuredResponse
from core.llm.config import ModelConfig
from core.llm.providers import _dict_schema_to_pydantic
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.wallclock import wall_deadline


@pytest.mark.parametrize("drift", [False, True], ids=["complete", "late-source-change"])
def test_outer_graph_conditional_continuation_and_historical_report(tmp_path, monkeypatch, drift):
    from core.audit.assessment_record import load_assessment_records
    from core.audit.findings_export import export_findings, write_graded_findings
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.coverage.journal import load_entries
    from core.coverage import journal_mac
    from core.reporting.renderers import get_renderer
    from core.sage import hooks
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    target, out = tmp_path / "target", tmp_path / "run"
    out.mkdir()
    for name, source in {**FIXTURES, "unrelated.c": "int unrelated(void) { return 0; }\n"}.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    checklist = {"target_path": str(target.resolve()), "files": [
        {"path": "protocol/parser.c", "items": [{"name": "parse_header", "kind": "function", "line_start": 25, "line_end": 50, "sloc": 26}]},
        {"path": "unrelated.c", "items": [{"name": "unrelated", "kind": "function", "line_start": 1, "line_end": 1, "sloc": 1}]}]}
    (out / "checklist.json").write_text(json.dumps(checklist))
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(capabilities, "probe_capabilities", lambda *a, **k: capabilities.AuditCapabilities())
    monkeypatch.setattr(hooks, "_get_client", lambda: None)
    monkeypatch.setattr(orch, "_get_llm_client", lambda *a: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda *a: [])
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *a, **k: [{"type": "semgrep"}])
    monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_try_bound_ihv_synthesis", lambda *a, **k: None)
    monkeypatch.setattr(orch, "_correlated_mech_detector_tool", lambda *a: None)
    a, b, done, lock = Event(), Event(), Event(), Lock()
    calls = []
    full_body = "Conditional continuation reasoning. " * 180 + "ALL-CONDITIONS-REMAIN-ASSUMPTIONS-END"
    class ScriptedLegacyClient:
        _attempt_admission_protocol = 1
        _call_cost_history = None
        config = SimpleNamespace(config_for_model=lambda name: ModelConfig(provider="anthropic", model_name=name))
        def is_budget_exhausted(self):
            return False
        def supports_prompt_caching_for(self):
            return True
        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            conditional = "Executed conditional source-model result" in prompt
            unrelated = "int unrelated(void)" in prompt
            with lock:
                calls.append((unrelated, conditional, prompt))
            if unrelated:
                b.set()
                assert a.wait(5), "unrelated work must overlap initial review"
                assert done.wait(5), "continuation/refusal must proceed while unrelated work is held"
            elif not conditional:
                a.set()
                assert b.wait(5), "initial review must overlap unrelated work"
            if conditional:
                done.set()
                from core.audit.conditional_member_policy import conclusion_signature
                assert all(c in prompt for c in conclusion_signature().conditions)
            payload = {"status": "clean" if unrelated else "suspicious", "body": full_body if conditional else "Original selected assessment.",
                "hypothesis": "" if unrelated else ("Replacement concern" if conditional else "Allocation versus copy size concern"),
                "hypotheses": [], "cwe": "" if unrelated else "CWE-190", "counter_hypothesis": "",
                "counter_direction": "refutes_vuln", "verdict_rationale": "No target proof.",
                "conditional_verification_requests": [declaration()] if not unrelated and not conditional else None}
            return FakeStructuredResponse(result=_dict_schema_to_pydantic(schema).model_validate(payload).model_dump(), cost=0)
    client = ScriptedLegacyClient()
    monkeypatch.setattr(orch, "_run_llm_client", lambda cfg: client)
    original_ready = AuditKnowledgeRuntime.ready_continuations
    changed, runtimes = [], []
    def ready(runtime, *args, **kwargs):
        if not runtimes:
            runtimes.append(runtime)
        assert runtime is runtimes[0] and runtime._accounting_config is None
        if drift and not changed and any(e.get("event") == "context_delta_offered" for e in runtime.events()):
            path = target / "protocol/message.h"
            path.write_bytes(path.read_bytes() + b"\n")
            changed.append(True)
            done.set()
        return original_ready(runtime, *args, **kwargs)
    monkeypatch.setattr(AuditKnowledgeRuntime, "ready_continuations", ready)
    config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=checklist,
        max_workers=2, resume=False, prefilter=False, prefilter_skip=False, triage=False,
        vendored_triage=False, batch_sloc_threshold=0, validate=False, immediate_verify=True,
        sweep_validate_findings=False, max_refinements=2, deepen_suspicious=False,
        open_discovery=False, sage_recall=False, iris=False, adversarial=False, clean_check=False,
        joern_overrides={"enabled": False}, max_seconds=20,
        enable_session_context=False, on_demand_synthesis=False, propagate_constraints=False,
        no_binary_oracle=True, dynamic_validation=False, library_replay=False,
        cross_run_import=False, domain_model_import=False, annotations_read=False)
    # No configured SDK or typed persisted state: original AUTO factory selects
    # its documented caller-managed legacy disposition, never fake SDK credit.
    assert config.llm_budget_client is None
    with isolated_audit_shutdown(orch), wall_deadline(30, code_bound_s=float("inf"), what="outer conditional graph"):
        result = orch.run_orchestrator(config, make_review_fn(client, task_type="audit", model_name="scripted-local", escalate_clean=False))
    assert runtimes and runtimes[0]._accounting_config is None
    assert "caller-managed" in (config._knowledge_checkpoint_unavailable or "")
    trace = json.loads((out / "knowledge-results.json").read_text())
    completed = [e for e in trace["events"] if e.get("event") == "continuation_completed"]
    units = {tuple(u["unit"]): u for u in trace["units"]}
    parser = units[("protocol/parser.c", "parse_header", 25)]
    assert parser["all_model_calls"] == parser["owned_dispatch_attempts"] == (1 if drift else 2)
    assert len([e for e in trace["events"] if e.get("event") == "review_attempt"
                and e["origin"]["file"] == "unrelated.c"]) == 1
    assert all(u["cycle"]["max_continuations"] == 2 and u["cycle"]["max_model_calls"] == 6 for u in trace["units"])
    assert not any(e.get("event") == "attempt_count_unknown" for e in trace["events"])
    assert result.total_cost_usd == 0
    final = next(x for x in result.outcomes if x.function == "parse_header")
    assert final.body == "Original selected assessment." and final.status == "suspicious"
    entries = load_entries(out, fresh=True)
    assert entries and all(journal_mac.entry_provenance(e) == journal_mac.ROW_VERIFIED for e in entries)
    if drift:
        assert len(calls) == 2 and changed and not completed
        assert not any(conditional for _, conditional, _ in calls)
        return
    assert len(calls) == 3 and sum(c for _, c, _ in calls) == 1
    completion, = completed
    assert any(x.startswith("context:conditional_source_model:") for x in completion["delivered_request_ids"])
    assert not config.prepared_claim_pipeline.conditional_review_contexts()
    final = next(x for x in result.outcomes if x.function == "parse_header")
    assert final.body == "Original selected assessment." and final.status == "suspicious"
    entries = load_entries(out, fresh=True)
    assert entries and all(journal_mac.entry_provenance(e) == journal_mac.ROW_VERIFIED for e in entries)
    row, = [r for r in load_assessment_records(out)["records"] if r["state"] == "recorded"
            and r["origin"]["pass_id"] == completion["pass_id"]]
    assert row["body"] == full_body and row["claims"] and not row["authoritative"]
    assert row["native_sdk_attested"] is False
    export = export_findings(result.outcomes)
    write_graded_findings(export, out, prepared_claim_pipeline=config.prepared_claim_pipeline)
    (out / "findings.json").write_text(json.dumps(export["findings"]))
    report = generate_report(out)
    (out / "report.json").write_text(json.dumps(report))
    disk = json.loads((out / "report.json").read_text())
    assert any(r.get("body") == full_body for r in disk["returned_reviewer_assessments"]["records"])
    _, document = build_audit_document(disk, out)
    markdown = get_renderer("markdown").render(document).content.decode()
    assert full_body in markdown
    assert all(not f["discovery"]["confirmed_by"] for f in export["findings"])


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
