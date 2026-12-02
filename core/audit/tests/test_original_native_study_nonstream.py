# No run_phase2/_run_one_batch monkeypatch. Original Phase2 code is observed
# using sys.setprofile, which delegates execution unchanged.
import json
import sys

import pytest
from core.audit import knowledge_study as study
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import orchestrator
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, make_original_source_review,
)
from core.concepts import study as phase2
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _actual_payload(response, payload):
    if "choices" in response:
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        else:
            message["content"] = json.dumps(payload)
    else:
        block = response["content"][0]
        if block["type"] == "tool_use":
            block["input"] = payload
        else:
            block["text"] = json.dumps(payload)
    return response


@pytest.mark.parametrize("study_job_call_limit", [None, 2], ids=["uncapped", "cap2"])
def test_actual_native_phase2_selects_nonstreaming_before_prepared_sdk(
        sdk_clients, tmp_path, monkeypatch, study_job_call_limit):
    # Anthropic's explicit per-call stream override is the actual failing path;
    # the old shared-return fixture defaults to OpenAI and does not exercise it.
    def anthropic_sdk(**kwargs):
        return sdk_clients("anthropic", model_name="claude-haiku-4-5-20251001", **kwargs)
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    assert phase2._BATCH_CALLS_STREAM is True  # Leave legacy opt-in unchanged.
    token_cap = 30000  # Actual Anthropic wire bytes plus output, not a production allowance.
    with original_native_case(anthropic_sdk, tmp_path, token_cap=token_cap,
                              study_job_call_limit=study_job_call_limit) as (runtime, config, ctx, bundle):
        bundle.state["transform"] = lambda response: _actual_payload(response, {
            "status": "clean", "body": "Source-only question.",
            "reading_list": [{"subject": "foo_t", "context": "construction"}]})
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        result = runtime.wrap_unit(lambda gap: selected(ctx, config))(
            {"file": "unit.py", "name": "caller", "line_start": 3})
        assert result is not None and len(bundle.state["requests"]) == 1
        review_wire = bundle.state["requests"][0]
        review_body = json.loads(review_wire.content)
        assert review_body["model"] == "claude-haiku-4-5-20251001"
        assert review_body["max_tokens"] == 16
        assert bundle.state["original_source_quote_tokens"] == [len(review_wire.content) + 16]
        assert bundle.state["original_source_quote_tokens"][0] <= token_cap
        requests = tuple(request for request in runtime.requests() if request.kind == "target_study")
        assert len(requests) == 1
        request, = requests
        key = runtime._key(request.origin)
        controller = hooks.original_controller(runtime)
        assert controller is not None
        assert runtime._calls[key] == controller.state.floor(key)["calls"] == 1
        seen = []
        original_begin = runtime.begin_original_ordinary_source_dispatch
        def observe_actual_begin(**kwargs):
            token, reason = original_begin(**kwargs)
            assert token is not None and reason == ""
            assert runtime.original_ordinary_study_dispatch_current(kwargs["requests"], token)
            seen.append((token, kwargs["packet"]))
            return token, reason
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", observe_actual_begin)
        def actual_study_response(response):
            assert len(seen) == 1
            token, packet = seen[0]
            assert runtime.original_ordinary_study_dispatch_current(requests, token)
            return _actual_payload(response, {"subject_answers": [{
                "request_id": subject.request_id, "status": "partial",
                "explanation": "foo_t is the supplied class declaration.",
                "reason": "No behavior or target proof is established.",
                "material_ids": [material.material_id for material in packet.materials],
            } for subject in packet.subjects]})
        bundle.state["transform"] = actual_study_response
        wire = []
        def actual_nonstream_wire(http_request):
            body = json.loads(http_request.content)
            assert body.get("stream") in (None, False)
            assert body.get("n", 1) == 1
            row, = bundle.client._attempt_reservation_store.pending()
            assert row["work_id"] == seen[0][0].lease_id
            assert 0 < row["reservation_tokens"] <= token_cap
            assert 0 <= row["reservation_usd"] <= 0.12
            assert body["max_tokens"] == 1024
            assert body["model"] == "claude-haiku-4-5-20251001"
            assert row["reservation_tokens"] == len(http_request.content) + 1024
            wire.append(row["attempt_id"])
        bundle.state["handler"] = actual_nonstream_wire
        reached = set()
        code_names = {phase2.run_phase2.__code__: "run_phase2",
                      phase2._run_one_batch.__code__: "_run_one_batch"}
        prior = sys.getprofile()
        def profile(frame, event, arg):
            if event == "call" and frame.f_code in code_names:
                reached.add(code_names[frame.f_code])
            if prior is not None:
                prior(frame, event, arg)
        try:
            sys.setprofile(profile)
            study_result = orchestrator.OrchestratorResult()
            study.study_batch(requests, runtime, config, study_result,
                              checklist={}, should_stop=lambda: False)
        finally:
            sys.setprofile(prior)
        assert reached == {"run_phase2", "_run_one_batch"}
        assert len(seen) == len(wire) == 1
        token, packet = seen[0]
        assert len(bundle.state["requests"]) == 2
        assert not runtime.original_ordinary_study_dispatch_current(requests, token)
        assert runtime._calls[key] == controller.state.floor(key)["calls"] == 2
        assert bundle.client._attempt_reservation_store.pending() == []
        reported = bundle.client._attempt_reservation_store.reported()
        study_row, = [row for row in reported if row["work_id"] == token.lease_id]
        assert study_row["attempt_id"] == wire[0]
        assert study_result.total_cost_usd == pytest.approx(study_row["cost_usd"])
        assert bundle.client.reported_spend_usd == pytest.approx(sum(row["cost_usd"] for row in reported))
        answers = tuple(runtime._source_answers[request.request_id])
        assert len(answers) == 1 and answers[0].status == "partial" and answers[0].producer == "model"
        assert normal.original_answer_dispatch(runtime, answers[0]) is not None
        ledger = runtime._dispatch_ledger(token)
        lease, = [row for row in ledger.snapshot()["leases"] if row["lease_id"] == token.lease_id]
        assert lease["active"] is False and lease["accounting_known"] is True
        assert lease["counted_admissions"] == 1
        assert runtime.study_jobs_enabled is (study_job_call_limit is not None)

