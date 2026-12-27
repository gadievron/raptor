"""The actual post-loop disagreement uses the original run-owned runtime."""
from contextlib import ExitStack
import json

import pytest

from core.audit import capabilities, orchestrator as orch
from core.audit.layer_resolution import Disagreement, DisagreementKind, LayerClaim, LayerVerdict
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.json import save_json
from core.run.metadata import tracked_run
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.wallclock import wall_deadline


@pytest.mark.slow
def test_actual_pipeline_keeps_owner_through_disagreement(tmp_path, monkeypatch, sdk_clients):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / "unit.py").write_text("def reviewed(value):\n    return value\n")
    checklist = {"files": [{"path": "unit.py", "items": [
        {"name": "reviewed", "kind": "function", "line_start": 1, "line_end": 2}]}]}
    (out / "checklist.json").write_text(json.dumps(checklist))
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(capabilities, "probe_capabilities", lambda *a, **k: capabilities.AuditCapabilities())
    disagreement = Disagreement(file="unit.py", function="reviewed",
        kind=DisagreementKind.MECHANICAL_VS_LLM,
        mechanical_claim=LayerClaim(LayerVerdict.MECHANICAL, reachable=True, has_flow=True),
        resolution="Controlled advisory signal needs source review", winner=LayerVerdict.MECHANICAL)
    monkeypatch.setattr(orch, "_check_layer_disagreement", lambda *a: disagreement)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
        "checkpoint_io_timeout_s": 30.0})
    handle = acquire_run_lock(out, "owned pipeline SDK fixture")
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out, "audit", target=str(target.resolve())))
        bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=out, max_calls=20)
        client = bundle.client
        prompts = []

        def observe_request(request):
            user = [message["content"] for message in json.loads(request.content)["messages"]
                    if message["role"] == "user"]
            assert user and all(type(content) is str for content in user)
            prompts.append("\n".join(user))

        def response(row):
            payload = {"status": "clean" if len(prompts) == 1 else "suspicious",
                "body": "Independent scripted assessment", "hypothesis": "Unresolved validation concern"}
            payload.setdefault("hypothesis", "")
            payload.update(counter_hypothesis="", counter_direction="refutes_vuln",
                hypotheses=[], cwe="", verdict_rationale=payload["body"])
            message = row["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return row

        bundle.state["handler"] = observe_request
        bundle.state["transform"] = response
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=checklist,
            max_workers=1, batch_sloc_threshold=0, resume=False, triage=False, prefilter=False,
            validate=False, immediate_verify=False, sweep_validate_findings=False, max_refinements=0,
            deepen_suspicious=False, clean_check=False, open_discovery=False, sage_recall=False,
            iris=False, adversarial=False, propagate_constraints=False,
            joern_overrides={"enabled": False}, llm_budget_client=client)
        config._knowledge_checkpoint_requirement = "required"
        config._knowledge_checkpoint_policy = "bc63-core-v1"
        with isolated_audit_shutdown(orch), wall_deadline(30, code_bound_s=float("inf"), what="owned disagreement pipeline"):
            result = orch.run_orchestrator(config, make_review_fn(client, escalate_clean=False))
        assert len(prompts) == 2
        assert "Advisory mechanical disagreement" in prompts[1]
        assert len(result.outcomes) == 1 and result.outcomes[0].status == "suspicious"
        trace = json.loads((out / "knowledge-results.json").read_text())
        assert trace["units"][0]["all_model_calls"] == 2
        completed = [e for e in trace["events"] if e["event"] == "continuation_completed"]
        assert len(completed) == 1 and completed[0]["delivered_request_ids"]
        assert len(bundle.state["requests"]) == client._governed_calls == 2
        assert not client.is_budget_exhausted(), "count oracle requires paid-call headroom"
        assert not client.pending_usage_reservations
        assert not client._prepared_resource_reservations
