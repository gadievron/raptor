"""Original source request routing through the maintained SDKMock transport."""

import json

import pytest

from core.audit.context import assemble_context
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, StudyQueue
from core.audit.refutation_source import capture_source_identity
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.slow
def test_actual_sdk_response_reaches_original_source_request_channels(tmp_path, sdk_clients):
    filename = "unit.c"
    source = "unsigned f(unsigned value) { return value; }\n"
    (tmp_path / filename).write_text(source)
    original_identity = capture_source_identity(tmp_path, filename)
    out = tmp_path / "run"
    bundle = sdk_clients(cap=20.0, token_cap=1000000, max_calls=1, run_dir=out)
    response_body = {
        "hypothesis": "",
        "counter_hypothesis": "",
        "counter_direction": "refutes_vuln",
        "hypotheses": [],
        "body": "Captured ordinary source review; retain requested context separately.",
        "cwe": "",
        "verdict_rationale": "No finding asserted by this routing fixture.",
        "status": "clean",
        "reading_list": [{
            "subject": "value", "resolution": "identifier",
            "context": "declaration of the input value",
        }],
        "language_reference_requests": [{
            "topic": "integer arithmetic definedness",
            "needed_for": "Keep the language rule separate from target-specific study.",
            "entry_id": "c.integer-definedness",
            "source_anchor": {"file": filename, "line": 1},
        }],
    }

    def transform(response):
        message = response["choices"][0]["message"]
        arguments = json.dumps(response_body)
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = arguments
        else:
            message["content"] = arguments
        return response

    bundle.state["transform"] = transform
    config = OrchestratorConfig(
        target_path=tmp_path, out_dir=out, enable_session_context=False,
        immediate_verify=False, sweep_validate_findings=False,
        llm_budget_client=bundle.client,
    )
    queue = StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"), window=0)
    try:
        ctx = assemble_context(
            target_path=tmp_path, file_path=filename, function_name="f",
            line_start=1, line_end=1,
        )
        outcome = runtime.wrap_review(make_review_fn(
            bundle.client, escalate_clean=False
        ))(ctx, config)
        assert len(bundle.state["requests"]) == bundle.client._governed_calls == 1
        wire = json.loads(bundle.state["requests"][0].content)
        parameters = wire["tools"][0]["function"]["parameters"]
        assert {"reading_list", "language_reference_requests"} <= set(parameters["properties"])
        assert {
            "hypothesis", "counter_hypothesis", "counter_direction", "hypotheses",
            "body", "cwe", "verdict_rationale", "status",
        } <= set(parameters["required"])
        assert any("return value;" in str(message.get("content", ""))
                   for message in wire["messages"])
        assert bundle.client.reported_spend_usd > 0
        assert not bundle.client.pending_usage_reservations
        assert outcome.cost_usd > 0 and outcome.status == "clean"
        assert not outcome.evidence_tool
        study, reference = runtime.requests()
        assert study.kind == "target_study" and reference.kind == "language_reference"
        assert study.origin is reference.origin
        assert study.origin.source_identity == original_identity
        assert study.origin.file == filename and study.origin.function == "f"
        assert (study.origin.line_start, study.origin.line_end) == (1, 1)
        assert study.request_id != reference.request_id
        queued = queue.dequeue_batch(timeout=0)
        assert len(queued) == 1 and queued[0] is study
        answers = [event["answer"] for event in runtime.events()
                   if event["event"] == "reference_answer"]
        assert len(answers) == 1 and answers[0]["request_id"] == reference.request_id
        assert "c.integer-definedness" in {
            entry["entry_id"] for entry in answers[0]["entries"]
        }
        assert answers[0]["status"] == "needs_target_facts"
        assert len(bundle.state["requests"]) == 1
    finally:
        runtime.close()
