"""Normal scheduling links knowledge to one bounded reassessment."""
import json
import re

import pytest

from core.audit import capabilities, orchestrator as orch
from core.audit.llm_review import make_review_fn
from core.audit import primary_review_input as primary
from core.audit.run_lock import acquire_run_lock
from core.audit.resume import save_run_config
from core.coverage.journal import require_complete_entries
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.wallclock import wall_deadline
from core.testing.treesitter import ts_parser_available


@pytest.mark.slow
@pytest.mark.parametrize("workers,max_seconds", [(1, None), (2, 20)], ids=["serial", "parallel"])
@pytest.mark.parametrize("second_status", ["clean", "suspicious"])
def test_normal_audit_delivers_source_and_reference_then_retains_prior(tmp_path, monkeypatch, sdk_clients, workers, max_seconds, second_status):
    parsed_selection = ts_parser_available("c")
    target = tmp_path / "target"
    target.mkdir()
    (target / "types.h").write_text("typedef struct { unsigned length; } foo_t;\n")
    (target / "owned.c").write_text('#include "types.h"\nunsigned f(foo_t item) { return item.length + 1; }\nint sibling(void) { return 0; }\n')
    out = tmp_path / "out"
    out.mkdir()
    inventory = build_inventory(str(target), str(out), parallel=False)
    source_entry, = [entry for entry in inventory["files"] if entry["path"] == "owned.c"]
    source_item, = [item for item in source_entry["items"] if item["name"] == "f"]
    assert (source_item["line_start"], source_item["line_end"]) == (2, 2)
    save_checklist(out, {**inventory, "files": [{**source_entry, "items": [source_item]}]})
    save_run_config(out, {"target_path": str(target.resolve()), "checkpoint_io_timeout_s": 30.0})
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(capabilities, "probe_capabilities", lambda *a, **k: capabilities.AuditCapabilities())
    calls = []

    bundle = sdk_clients(run_dir=out, cap=2.0, max_calls=3, token_cap=100000,
                         model_name="gpt-4o", max_output_tokens=1024)
    client = bundle.client
    selected_payload = []
    receipts = []

    def observe_wire(request):
        body = json.loads(request.content)
        properties = body["tools"][0]["function"]["parameters"]["properties"]
        task = "study" if "subject_answers" in properties else "audit"
        prompt = "\n".join(str(message.get("content", "")) for message in body["messages"])
        pending, = client._attempt_reservation_store.pending()
        assert pending["call_class"] == ("study" if task == "study" else "review")
        assert 0 < pending["reservation_tokens"] <= 100000
        assert 0 <= pending["reservation_usd"] <= 2.0
        calls.append((task, prompt))
        if task == "study":
            assert "typedef struct" in prompt and "return item.length" in prompt
            request_id = re.search(r'"request_id"\s*:\s*"([^"]+)"', prompt).group(1)
            material_ids = list(dict.fromkeys(re.findall(r'"material_id"\s*:\s*"([^"]+)"', prompt)))
            assert material_ids
            selected_payload[:] = [{"subject_answers": [{"request_id": request_id, "status": "partial",
                "explanation": "The target type carries length; callers are not supplied.",
                "reason": "Other users are not supplied", "material_ids": material_ids}]}]
            return
        receipt = primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        assert receipt.owner.occurrence == ("owned.c", "f", 2)
        receipts.append(receipt)
        if sum(task == "audit" for task, _ in calls) == 1:
            # Arithmetic selects definedness initially. Repeating that
            # request buys no pass; the source-study answer is new.
            assert "c.integer-promotion v1:" in prompt
            assert "c.integer-conversion v1:" in prompt
            assert ("c.integer-definedness v1:" in prompt) is parsed_selection
            payload = {"status": "suspicious", "body": "Length may wrap before its caller checks it.",
                "hypothesis": "length wraps before caller validation",
                "hypotheses": [{"mechanism": "length wraps before caller validation", "confidence": "medium"}],
                "cwe": "CWE-190",
                "counter_hypothesis": "A caller might bound length, but no callers are supplied.",
                "counter_direction": "refutes_vuln",
                "verdict_rationale": "Unsigned arithmetic may wrap; caller validation remains unresolved.",
                "reading_list": [{"subject": "foo_t", "resolution": "identifier", "context": "role of the target type"}],
                "language_reference_requests": [{"topic": "integer arithmetic definedness",
                                                  "entry_id": "c.integer-definedness",
                                                      "needed_for": "Determine whether the unsigned addition wraps before caller validation."}]}
        else:
            assert "The target type carries length" in prompt
            assert "c.integer-definedness v1:" in prompt
            assert "language reference" in prompt.lower()
            payload = {"status": second_status, "body": "The reviewer has reassessed it.",
                       "hypothesis": "", "hypotheses": [], "cwe": "",
                       "counter_hypothesis": "The supplied type declaration does not establish caller guarantees.",
                       "counter_direction": "refutes_vuln",
                       "verdict_rationale": "No additional local mechanism is asserted by this reassessment.",
                       "reading_list": [], "language_reference_requests": []}
            if second_status == "suspicious":
                payload.update(hypothesis="a distinct conversion needs review", cwe="CWE-190",
                               hypotheses=[{"mechanism": "a distinct conversion needs review",
                                            "confidence": "medium"}],
                               verdict_rationale="A distinct conversion concern remains unverified after the study.")
        selected_payload[:] = [payload]

    def respond(response):
        payload, = selected_payload
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        else:
            message["content"] = json.dumps(payload)
        return response

    bundle.state["handler"] = observe_wire
    bundle.state["transform"] = respond
    monkeypatch.setattr(orch, "_run_llm_client", lambda cfg: client)
    config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory,
        _knowledge_checkpoint_requirement="required", _knowledge_checkpoint_policy="bc63-core-v1",
        models=["gpt-4o"], max_workers=workers,
        resume=False, prefilter=False, validate=False, immediate_verify=False,
        sweep_validate_findings=False, max_refinements=0, deepen_suspicious=False,
        open_discovery=False, sage_recall=False, iris=False,
        joern_overrides={"enabled": False}, llm_budget_client=client, max_seconds=max_seconds)
    lock = acquire_run_lock(out, "normal knowledge SDK continuation")
    assert lock is not None and lock.held
    try:
        with tracked_run(out, "audit", target=str(target.resolve())):
            with isolated_audit_shutdown(orch), wall_deadline(30, code_bound_s=float("inf"), what="normal knowledge continuation"):
                result = orch.run_orchestrator(config, make_review_fn(client, escalate_clean=False))
    finally:
        lock.release()
    assert [task for task, _ in calls] == ["audit", "study", "audit"]
    assert len(result.outcomes) == 1
    assert result.outcomes[0].status == "suspicious", "knowledge is not scoped refutation"
    assert result.reviewed == 1 and result.suspicious == 1 and not result.clean
    trace = json.loads((out / "knowledge-results.json").read_text())
    request_ids = {r["request_id"] for r in trace["requests"]}
    assert len(request_ids) == 2
    assert len({r["origin"]["pass_id"] for r in trace["requests"]}) == 1
    completed = [e for e in trace["events"] if e["event"] == "continuation_completed"]
    reason = "prior_retained" if second_status == "clean" else "new_unverified_candidates"
    assert len(completed) == 1 and completed[0]["reason"] == reason
    if second_status == "suspicious":
        canonical = result.outcomes[0]
        assert canonical.hypothesis == "length wraps before caller validation"
        added = next(h for h in canonical.hypotheses if h["mechanism"] == "a distinct conversion needs review")
        assert added["confidence"] == "medium" and not canonical.evidence_tool
    already = [event for event in trace["events"] if event["event"] == "reference_already_delivered"]
    assert len(already) == int(parsed_selection)
    assert set(completed[0]["delivered_request_ids"]) == request_ids - {
        event["request_id"] for event in already}
    assert completed[0]["published_status"] == "suspicious"
    assert trace["units"][0]["all_model_calls"] == 3
    assert trace["units"][0]["cycle"]["started"] == 1
    assessments = [e for e in trace["events"] if e["event"] == "review_assessment"]
    assert [e["status"] for e in assessments] == ["suspicious", second_status]
    assert assessments[1]["pass_id"] == completed[0]["pass_id"]

    # The source/reference/retained-prior oracle above now has actual paid-SDK
    # accounting and authentic original publications, not a duck-typed client.
    store = client._attempt_reservation_store
    assert store.pending() == [] and store.gap is None
    reported = store.reported()
    assert len(reported) == len(bundle.state["requests"]) == 3
    assert [row["call_class"] for row in reported].count("review") == 2
    assert [row["call_class"] for row in reported].count("study") == 1
    assert 0 < store.known_spend_usd <= 2.0
    assert store.known_spend_usd == pytest.approx(sum(row["cost_usd"] for row in reported))
    assert len(receipts) == 2 and receipts[0] is not receipts[1]
    admitted = [row for row in require_complete_entries(out)
                if has_descriptor(row) and row_admitted(row, out_dir=out)]
    assert admitted and all((row.file, row.function, row.line_start) == ("owned.c", "f", 2)
                            for row in admitted)
    invoice_ids = set()
    reported_by_id = {row["attempt_id"]: row for row in reported}
    for row in admitted:
        native = descriptor(row)
        assert native["accounting_complete"] is True
        for contributor in native["contributors"]:
            assert contributor["unknown_holds"] == []
            for invoice in contributor["reported_attempts"]:
                invoice_ids.add(invoice["attempt_id"])
                assert invoice["cost_usd"] == reported_by_id[invoice["attempt_id"]]["cost_usd"]
    assert {row["attempt_id"] for row in reported if row["call_class"] == "review"} <= invoice_ids
