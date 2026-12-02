"""UNRUN: original study/deepen callbacks retain selected source/unit ownership."""
import json
from time import monotonic

import pytest

from core.audit import knowledge_study as study, knowledge_calls, orchestrator
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import primary_review_input as primary
from core.audit.deepen_continuation import DeepenContinuations
from core.audit.refutation_source import capture_source_identity
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _issue_original_requests, make_original_source_review,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def actual_json(response, payload):
    message = response["choices"][0]["message"]
    if message.get("tool_calls"):
        message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
    else:
        message["content"] = json.dumps(payload)
    return response


def settle_original_question(runtime, config, ctx, bundle, monkeypatch):
    requests = _issue_original_requests(runtime, config, ctx, bundle)
    request, = requests
    key = runtime._key(request.origin)
    prior = runtime._primary_source_observations[key][2]
    begins = []
    original_begin = runtime.begin_original_ordinary_source_dispatch
    def begin(**kwargs):
        lease, reason = original_begin(**kwargs)
        assert lease is not None and reason == ""
        begins.append((kwargs["packet"], lease))
        return lease, reason
    monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", begin)
    explanation = "The supplied foo_t declaration is empty; no caller or construction proof."
    def reply(response):
        packet = begins[0][0]
        return actual_json(response, {"subject_answers": [{
            "request_id": request.request_id, "status": "partial", "explanation": explanation,
            "reason": "Source-only context.",
            "material_ids": [m.material_id for m in packet.materials]}]})
    bundle.state["transform"] = reply
    result = orchestrator.OrchestratorResult()
    study.study_batch(requests, runtime, config, result, checklist={}, should_stop=lambda: False)
    assert len(bundle.state["requests"]) == 2 and len(begins) == 1
    assert runtime._source_answers[request.request_id][0].status == "partial"
    assert runtime._calls[key] == 2
    # Match the original _review_one commit stamp (orchestrator.py:4235).
    # This indexes the actual returned outcome; it creates no owner or receipt.
    assert (prior.file, prior.function) == (request.origin.file, request.origin.function)
    prior.line = request.origin.line_start
    result.outcomes.append(prior)  # The actual original returned outcome, not a synthetic status.
    return key, result, explanation


@pytest.mark.parametrize("route", ["study", "deepen"])
@pytest.mark.parametrize("stale", [False, True], ids=["original-wire", "source-retired-before-dispatch"])
def test_actual_native_study_and_deepen_callbacks_select_original_producer(
        sdk_clients, tmp_path, monkeypatch, route, stale):
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    started = monotonic()
    with original_native_case(sdk_clients, tmp_path, study_job_call_limit=None, token_cap=30000) as (runtime, config, ctx, bundle):
        key, result, explanation = settle_original_question(runtime, config, ctx, bundle, monkeypatch)
        assert runtime._study_jobs is None
        config.immediate_verify = False
        config.automatic_witnesses = False
        actual_contexts, wires, dispatches = [], [], []
        original_selector = orchestrator._knowledge_review_for_run
        def select(actual_config, actual_runtime, raw):
            selected = original_selector(actual_config, actual_runtime, raw)
            def observed(actual_ctx, selected_config):
                actual_contexts.append(actual_ctx)
                return selected(actual_ctx, selected_config)
            return observed
        monkeypatch.setattr(orchestrator, "_knowledge_review_for_run", select)
        original_unit_dispatch = orchestrator._knowledge_continuation_unit
        def dispatch(actual_config, actual_runtime, gap, selected_call):
            assert not runtime._busy.get(key)
            dispatches.append(gap)
            if stale:
                (config.target_path / "unit.py").write_text("def caller(): return 'changed'\n")
            return original_unit_dispatch(actual_config, actual_runtime, gap, selected_call)
        monkeypatch.setattr(orchestrator, "_knowledge_continuation_unit", dispatch)
        original_wire = bundle.state["handler"]
        previous_owner = runtime._assessment_owners.current[key]
        controller = hooks.original_controller(runtime)
        def wire(request):
            original_wire(request)
            actual_ctx = actual_contexts[-1]
            receipt = primary.native_primary_input(actual_ctx)
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None and receipt.unit_lease is issued.lease
            assert receipt.owner is runtime._assessment_owners.current[key]
            assert receipt.owner is not previous_owner
            assert receipt.owner.generation == previous_owner.generation + 1
            assert receipt.source.source_identity == capture_source_identity(config.target_path, "unit.py")
            scope = knowledge_calls._current.get()
            assert scope.preparation_current() and not scope.closed.is_set()
            assert scope.work_id == "review:" + receipt.origin.pass_id
            assert runtime._calls[key] == controller.state.floor(key)["calls"] == 3
            assert explanation in request.content.decode()
            wires.append((receipt, issued))
        bundle.state["handler"] = wire
        bundle.state["transform"] = lambda response: actual_json(response, {
            "status": "clean", "body": "Source-informed ordinary continuation.", "reading_list": []})
        raw = make_original_source_review(bundle.client)
        if route == "study":
            reservation, = runtime.ready_continuations(
                admission=lambda: not orchestrator._check_budget(config, started, result))
            try:
                orchestrator._re_review_study_enriched(
                    result, config, raw, {}, None, {}, None, set(), {key}, started, None,
                    knowledge_runtime=runtime, knowledge_reservation=reservation, max_workers=1)
            finally:
                runtime.fail(reservation, "control-scope-ended")
        else:
            owner = DeepenContinuations(runtime, raw,
                lambda: not orchestrator._check_budget(config, started, result))
            deepen_ctx = dict(ctx)
            deepen_ctx["deepen"] = True
            deepen_ctx["deepen_quality_selection"] = {
                "policy": "deepen-quality-v1", "reason": "unresolved_concern"}
            try:
                if stale:
                    with pytest.raises(ValueError, match="^knowledge continuation source changed before review$"):
                        owner.dispatch(0, deepen_ctx, config)
                else:
                    outcome = owner.dispatch(0, deepen_ctx, config)
                    assert outcome.status == "clean" and not outcome.evidence_tool
                    assert owner.can_publish(0)
                    assert owner.complete(0, "clean")
            finally:
                owner.close()
        assert len(dispatches) == 1  # Both routes must reach the genuine unit-dispatch seam.
        assert len(bundle.state["requests"]) == (2 if stale else 3)
        assert len(wires) == (0 if stale else 1)
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd > 0
        assert runtime._calls[key] == (2 if stale else 3)
        if wires:
            assert wires[0][1].retired.is_set() and wires[0][1].lease.closed.is_set()
        assert bundle.client.config.max_cost_per_scan == 0.12
        assert bundle.client.config.max_tokens_per_scan == 30000


def test_existing_actual_unit_is_reused_without_new_lease_or_double_selection(
        sdk_clients, tmp_path, monkeypatch):
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    with original_native_case(sdk_clients, tmp_path, study_job_call_limit=None, token_cap=30000) as (runtime, config, ctx, bundle):
        key, result, _ = settle_original_question(runtime, config, ctx, bundle, monkeypatch)
        reservation, = runtime.ready_continuations(admission=lambda: not orchestrator._check_budget(
            config, monotonic(), result))
        enriched = dict(ctx)
        assert runtime.enrich_context(enriched, reservation)
        selected = orchestrator._knowledge_review_for_run(config, runtime, make_original_source_review(bundle.client))
        bundle.state["transform"] = lambda response: actual_json(response, {
            "status": "clean", "body": "Original unit retained.", "reading_list": []})
        observed = []
        original_wire = bundle.state["handler"]
        def wire(request):
            original_wire(request)
            receipt = primary.native_primary_input(enriched)
            assert receipt.unit_lease is observed[0].lease
            assert runtime._resume_original_issued_unit(key) is observed[0]
        bundle.state["handler"] = wire
        gap = {"file": "unit.py", "name": "caller", "line_start": 3}
        def actual_unit(actual_gap):
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None
            observed.append(issued)
            return orchestrator._knowledge_continuation_unit(
                config, runtime, actual_gap, lambda: selected(enriched, config))
        try:
            outcome = runtime.wrap_unit(actual_unit)(gap)
            assert outcome.status == "clean" and len(bundle.state["requests"]) == 3
            assert observed[0].retired.is_set()
        finally:
            runtime.fail(reservation, "control-scope-ended")
