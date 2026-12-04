"""UNRUN: original source question ->settled study ->native ROUND ->first wire.

No cycle/owner/Scope/floor/store is seeded. The original failed-round terminal
route deliberately releases this control's real reservation after observation;
it neither rolls back consumed allowance nor claims publication/completion.
Direct producer APIs, not the CLI/task-graph/queue scheduler, are exercised.
"""
import json
import time

import pytest
from core.audit import knowledge_study as study
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import primary_review_input as primary
from core.audit import knowledge_calls, orchestrator
from core.audit.refutation_source import capture_source_identity
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _issue_original_requests, make_original_source_review,
)
from core.llm import prepared_admission
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def actual_json(response, payload):
    message = response["choices"][0]["message"]
    if message.get("tool_calls"):
        message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
    else:
        message["content"] = json.dumps(payload)
    return response


@pytest.mark.slow
@pytest.mark.parametrize("edit_after_round", [False, True], ids=["original-round-wire", "changed-source-refused"])
def test_actual_ordinary_round_floor_and_first_wire_original_source_identity(
        sdk_clients, tmp_path, monkeypatch, edit_after_round):
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    started = time.monotonic()
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        requests = _issue_original_requests(runtime, config, ctx, bundle)
        request, = requests
        key = runtime._key(request.origin)
        controller = hooks.original_controller(runtime)
        assert controller is not None
        dispatches = []
        original_begin = runtime.begin_original_ordinary_source_dispatch
        def actual_begin(**kwargs):
            lease, reason = original_begin(**kwargs)
            assert lease is not None and reason == ""
            assert runtime.original_ordinary_study_dispatch_current(requests, lease)
            dispatches.append((kwargs["packet"], lease))
            return lease, reason
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", actual_begin)
        explanation = "The supplied foo_t declaration is empty; behavior is not established."
        def study_response(response):
            packet = dispatches[0][0]
            return actual_json(response, {"subject_answers": [{
                "request_id": request.request_id, "status": "partial",
                "explanation": explanation, "reason": "Source-only partial context.",
                "material_ids": [material.material_id for material in packet.materials],
            }]})
        bundle.state["transform"] = study_response
        result = orchestrator.OrchestratorResult()
        study.study_batch(requests, runtime, config, result, checklist={}, should_stop=lambda: False)
        assert len(dispatches) == 1 and len(bundle.state["requests"]) == 2
        with runtime._lock:
            answer, = runtime._source_answers[request.request_id]
            cycle = runtime._cycles[key]
        assert answer.status == "partial" and normal.original_answer_dispatch(runtime, answer) is not None
        assert runtime._calls[key] == controller.state.floor(key)["calls"] == 2
        assert controller.state.floor(key)["rounds"] == cycle.started == 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert all(job["spent"] == 1 and job["accounting_unknown"] is False
                   for job in runtime._study_jobs.snapshot()["jobs"])

        # Original production budget predicate, real time, no always-true hook
        # or synthetic future coordinator clock. All actual questions finished,
        # so the native Cycle's normal pending-window rule may reserve now.
        ready = runtime.ready_continuations(
            admission=lambda: not orchestrator._check_budget(config, started, result),
            required_calls=1)
        reservation, = ready
        assert reservation.origin is cycle.origin
        assert runtime._active[reservation.packet.pass_id] is reservation
        assert runtime._active_units[key] is reservation
        assert reservation.packet.explanations == (answer,)
        assert controller.state.floor(key)["rounds"] == cycle.started == 1
        assert controller.state.floor(key)["calls"] == runtime._calls[key] == 2
        round_ctx = dict(ctx)
        assert runtime.enrich_context(round_ctx, reservation)
        assert any(value is answer for value in round_ctx["study_explanations"])
        assert capture_source_identity(config.target_path, request.origin.file) == reservation.origin.source_identity
        old_owner = runtime._assessment_owners.current[key]
        original_wire = bundle.state["handler"]
        wire = []
        def actual_round_wire(http_request):
            original_wire(http_request)  # Existing real quote/target-source bounds.
            assert prepared_admission._original_admission_callback_active_here() is False
            assert runtime._lock._is_owned() is False and cycle._lock._is_owned() is False
            receipt = primary.native_primary_input(round_ctx)
            assert receipt is not None and receipt.owner is runtime._assessment_owners.current[key]
            assert receipt.owner is not old_owner and receipt.owner.generation == old_owner.generation + 1
            assert receipt.origin.pass_id == reservation.packet.pass_id
            assert receipt.source.source_identity == capture_source_identity(config.target_path, request.origin.file)
            scope = knowledge_calls._current.get()
            assert type(scope) is knowledge_calls._Scope and scope.preparation_current()
            assert scope.work_id == "review:" + reservation.packet.pass_id
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None and receipt.unit_lease is issued.lease and not issued.retired.is_set()
            assert cycle.started == controller.state.floor(key)["rounds"] == 1
            assert runtime._calls[key] == controller.state.floor(key)["calls"] == 3
            row, = bundle.client._attempt_reservation_store.pending()
            assert row["work_id"] == scope.work_id and tuple(row["beneficiaries"]) == (reservation.packet.pass_id,)
            user = "\n".join(message["content"] for message in json.loads(http_request.content)["messages"]
                             if message["role"] == "user" and type(message["content"]) is str)
            assert explanation in user and "def caller():" in user and "return foo_t()" in user
            wire.append((receipt, issued, scope, row["attempt_id"]))
        bundle.state["handler"] = actual_round_wire
        bundle.state["transform"] = lambda response: actual_json(response, {
            "status": "clean", "body": "Observed source context only, no publication claim.", "reading_list": []})
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        invoke = runtime.wrap_unit(lambda gap: selected(round_ctx, config))
        try:
            if edit_after_round:
                (config.target_path / request.origin.file).write_text(
                    "class foo_t:\n    pass\ndef caller():\n    return None\n")
                with pytest.raises(ValueError, match="knowledge continuation source changed before review"):
                    invoke({"file": "unit.py", "name": "caller", "line_start": 3})
                assert wire == [] and len(bundle.state["requests"]) == 2
                assert runtime._assessment_owners.current[key] is old_owner
                assert runtime._calls[key] == controller.state.floor(key)["calls"] == 2
            else:
                outcome = invoke({"file": "unit.py", "name": "caller", "line_start": 3})
                assert outcome is not None and len(wire) == 1 and len(bundle.state["requests"]) == 3
                receipt, issued, scope, _ = wire[0]
                assert scope.closed.is_set() and issued.retired.is_set() and issued.lease.closed.is_set()
                assert primary._primary_delivery_observation(receipt)["recorded"] is True
                assert primary._primary_delivery_observation(receipt)["dispatch_retired"] is True
                assert primary._primary_delivery_observation(receipt)["authority"] is False
                assert bundle.client._attempt_reservation_store.pending() == []
                assert bundle.client.pending_usage_reservations == []
                assert len(bundle.client._attempt_reservation_store.reported()) == 3
                assert runtime._calls[key] == controller.state.floor(key)["calls"] == 3
        finally:
            # Original terminal path, not direct registry removal or floor reset.
            # This control has no genuine completion/publication/ACK issuer.
            assert runtime.fail(reservation, "owned round observation stopped without publication", ctx=round_ctx)
        assert not runtime._owned_reservation(reservation)
        assert cycle.state_record()["active_pass_id"] is None
        assert cycle.started == controller.state.floor(key)["rounds"] == 1
        assert all(job["spent"] == 1 for job in runtime._study_jobs.snapshot()["jobs"])
