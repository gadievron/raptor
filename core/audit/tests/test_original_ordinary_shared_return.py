"""UNRUN original ordinary shared-return custody controls; no Full/proof claim.

Two genuine source reviews register the questions. The actual study_batch
constructs StudySubjects, binds/resolves real source, issues the real shared
lease/Scope, calls the original SDK through HTTPX MockTransport and settles its
actual answers. No private native registry/cycle/owner/token/store is seeded.
The direct original producer call does not test the CLI/queue scheduler.
"""
from copy import deepcopy
from dataclasses import replace
import json

import pytest
from core.audit import knowledge_study as study
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_journal as journal
from core.audit import knowledge_resume_auxiliary as auxiliary
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import orchestrator
from core.audit.record import load_verified_audit_log
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, make_original_source_review,
)
from core.llm.coerce import structured_result
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


SHARED_SOURCE = (
    "class Alpha:\n    pass\n"
    "class Beta:\n    pass\n"
    "def first():\n    return Alpha()\n"
    "def second():\n    return Beta()\n"
)


def replace_actual_json_response(response, payload):
    message = response["choices"][0]["message"]
    if message.get("tool_calls"):
        message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
    else:
        message["content"] = json.dumps(payload)
    return response


def issue_original_question(runtime, config, bundle, function, start, subject):
    source = f"def {function}():\n    return {subject}()\n"
    ctx = {"file": "shared.py", "function": function, "line_start": start,
           "line_end": start + 1, "source": source, "language": "python"}
    def actual_review_response(response):
        return replace_actual_json_response(response, {
            "status": "clean", "body": "Source-only question, not a target proof.",
            "reading_list": [{"subject": subject, "context": "Explain this supplied declaration only."}]})
    bundle.state["transform"] = actual_review_response
    selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
    outcome = runtime.wrap_unit(lambda gap: selected(ctx, config))(
        {"file": "shared.py", "name": function, "line_start": start})
    assert outcome is not None
    requests = [request for request in runtime.requests()
                if request.origin.function == function and request.kind == "target_study"]
    assert len(requests) == 1 and requests[0].subject == subject
    return requests[0]


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("replace_ledger_after_wal", [False, True], ids=["stable-ledger", "replaced-after-wal"])
@pytest.mark.parametrize("study_job_call_limit", [None, 1, 2], ids=["uncapped", "cap1", "cap2"])
@pytest.mark.parametrize("copy_return_before_binding", [False, True], ids=["original-return", "copied-return-refused"])
def test_actual_shared_sdk_return_settlement_and_all_beneficiary_lineage_floors(
        sdk_clients, tmp_path, monkeypatch, copy_return_before_binding, study_job_call_limit, replace_ledger_after_wal):
    # Existing public output-size setting, reduced from16384 to1024 BEFORE
    # original factory. Its genuine batch ceiling2 admits our two declarations;
    # scan/governor limits10000tokens/$0.12 and ModelConfig16 stay unchanged.
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    def sdk_with_owned_source(**kwargs):
        target = tmp_path / "target"
        assert target.is_dir()
        (target / "shared.py").write_text(SHARED_SOURCE)
        return sdk_clients(**kwargs)
    with original_native_case(sdk_with_owned_source, tmp_path,
                              study_job_call_limit=study_job_call_limit) as (runtime, config, _, bundle):
        assert config.study_job_call_limit is study_job_call_limit
        assert runtime.study_jobs_enabled is (study_job_call_limit is not None)
        if study_job_call_limit is None:
            assert runtime._study_jobs is None
        wire_quotes = []
        def bounded_actual_wire(request):
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row["reservation_tokens"] <= 10000
            assert 0 <= row["reservation_usd"] <= 0.12
            body = json.loads(request.content)
            output = body.get("max_tokens", body.get("max_completion_tokens"))
            assert output == (1024 if len(bundle.state["requests"]) == 3 else 16)
            user = "\n".join(message["content"] for message in body["messages"]
                             if message["role"] == "user" and type(message["content"]) is str)
            assert any(word in user for word in ("def first():", "def second():", "Requested source understanding"))
            wire_quotes.append((row["attempt_id"], row["reservation_tokens"], row["reservation_usd"]))
        bundle.state["handler"] = bounded_actual_wire
        first = issue_original_question(runtime, config, bundle, "first", 5, "Alpha")
        second = issue_original_question(runtime, config, bundle, "second", 7, "Beta")
        requests = (first, second)
        keys = tuple(runtime._key(request.origin) for request in requests)
        assert len(set(keys)) == 2 and len(bundle.state["requests"]) == 2
        controller = hooks.original_controller(runtime)
        assert controller is not None
        assert all(runtime._calls[key] == controller.state.floor(key)["calls"] == 1 for key in keys)

        dispatches, events, returns, bindings, settlements = [], [], [], [], []
        original_begin = runtime.begin_original_ordinary_source_dispatch
        def actual_begin(**kwargs):
            token, reason = original_begin(**kwargs)
            assert token is not None and reason == ""
            assert type(kwargs["subjects"]) is study.StudySubjects
            assert len(kwargs["packet"].subjects) == 2
            assert {r.request_id for r in kwargs["requests"]} == {first.request_id, second.request_id}
            assert runtime.original_ordinary_study_dispatch_current(kwargs["requests"], token)
            assert not runtime.original_ordinary_study_dispatch_current(kwargs["requests"], replace(token))
            assert len(token.jobs) == 2 and len({job.lineage for job in token.jobs}) == 2
            dispatches.append((kwargs["subjects"], kwargs["packet"], token))
            return token, reason
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", actual_begin)
        original_observe = auxiliary._OriginalSourcePreparation.__call__
        def actual_observe(observer, event, client, identity, response):
            result = original_observe(observer, event, client, identity, response)
            events.append((event, dict(identity)))  # Actual accepted/response only.
            return result
        monkeypatch.setattr(auxiliary._OriginalSourcePreparation, "__call__", actual_observe)
        original_capture = normal.capture_original_source_return
        def actual_capture(runtime_, subjects, packet, response, lease, scope):
            assert runtime_ is runtime and scope.closed.is_set() is False
            assert runtime.original_ordinary_study_dispatch_current(requests, lease)
            result = original_capture(runtime_, subjects, packet, response, lease, scope)
            assert result is True
            returns.append((subjects, packet, structured_result(response), lease, scope))
            return result
        monkeypatch.setattr(normal, "capture_original_source_return", actual_capture)
        original_bind = normal.bind_original_source_answers
        def actual_bind(runtime_, subjects, packet, response, answers):
            assert len(returns) == 1
            captured = returns[0]
            assert runtime_ is runtime and subjects is captured[0] and packet is captured[1]
            assert response is captured[2] and captured[4].closed.is_set()
            assert not runtime.original_ordinary_study_dispatch_current(requests, captured[3])
            candidate = deepcopy(response) if copy_return_before_binding else response
            result = original_bind(runtime_, subjects, packet, candidate, answers)
            bindings.append((answers, result))
            assert result is (not copy_return_before_binding)
            return result
        monkeypatch.setattr(normal, "bind_original_source_answers", actual_bind)
        original_settle = normal.record_admitted_source_answers
        def actual_settle(runtime_, answers, *, deadline_monotonic):
            result = original_settle(runtime_, answers, deadline_monotonic=deadline_monotonic)
            settlements.extend(answers)
            return result
        monkeypatch.setattr(normal, "record_admitted_source_answers", actual_settle)

        def shared_response(response):
            assert len(dispatches) == 1
            packet = dispatches[0][1]
            payload = {"subject_answers": [{
                "request_id": subject.request_id, "status": "partial",
                "explanation": f"{subject.subject} is a declaration in this supplied packet.",
                "reason": "No behavior or exploitability is established.",
                "material_ids": [m.material_id for m in packet.materials],
            } for subject in packet.subjects]}
            assert len(json.dumps(payload, separators=(",", ":")).encode()) < 1024
            return replace_actual_json_response(response, payload)
        bundle.state["transform"] = shared_response
        replaced_ledgers = []
        if replace_ledger_after_wal:
            from core.audit.study_job_ledger import SourceDispatchLedger, SemanticStudyJobLedger
            original_append = controller._append
            def append_then_replace(action, body, deadline_monotonic):
                receipt = original_append(action, body, deadline_monotonic)
                if action == "consumption_reserved" and body["jobs"]:
                    assert len(dispatches) == 1 and not replaced_ledgers
                    old = runtime._dispatch_ledger(dispatches[0][2])
                    assert old is not None
                    replaced_ledgers.append(old)
                    with runtime._lock:
                        if study_job_call_limit is None:
                            runtime._ordinary_dispatch_custody = SourceDispatchLedger()
                        else:
                            runtime._study_jobs = SemanticStudyJobLedger(study_job_call_limit)
                return receipt
            monkeypatch.setattr(controller, "_append", append_then_replace)
        result = orchestrator.OrchestratorResult()
        study.study_batch(requests, runtime, config, result, checklist={}, should_stop=lambda: False)

        if replace_ledger_after_wal:
            assert len(dispatches) == len(replaced_ledgers) == 1
            assert returns == bindings == events == []
            assert len(bundle.state["requests"]) == len(wire_quotes) == 2
            token = dispatches[0][2]
            assert runtime._dispatch_ledger(token) is None
            assert not runtime.original_ordinary_study_dispatch_current(requests, token)
            assert set(keys) <= runtime._unknown_calls
            assert all(runtime._calls[key] >= 2 for key in keys)
            assert all(row["accounting_unknown"] for row in replaced_ledgers[0].snapshot()["jobs"])
            assert bundle.client._attempt_reservation_store.pending() == []
            assert len(bundle.client._attempt_reservation_store.reported()) == 2
            assert result.total_cost_usd == 0
            return
        assert len(dispatches) == len(returns) == len(bindings) == 1
        subjects, packet, token = dispatches[0]
        assert [event for event, _ in events] == ["accepted", "response"]
        assert events[0][1] == events[1][1]
        shared_identity = events[0][1]
        assert shared_identity["work_id"] == token.lease_id
        assert set(shared_identity["beneficiaries"]) == {first.origin.pass_id, second.origin.pass_id}
        assert len(bundle.state["requests"]) == len(wire_quotes) == 3
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.pending_usage_reservations == []
        reported = bundle.client._attempt_reservation_store.reported()
        assert len(reported) == 3
        shared_row, = [row for row in reported if row["work_id"] == token.lease_id]
        assert shared_row["attempt_id"] == shared_identity["attempt_id"]
        assert result.total_cost_usd == pytest.approx(shared_row["cost_usd"])
        assert bundle.client.reported_spend_usd == pytest.approx(sum(row["cost_usd"] for row in reported))
        assert all(runtime._calls[key] == controller.state.floor(key)["calls"] == 2 for key in keys)
        ledger = runtime._dispatch_ledger(token)
        assert ledger is not None and ledger.job_call_limit == study_job_call_limit
        snapshot = ledger.snapshot()
        by_lineage = {row["lineage"]: row for row in snapshot["jobs"]}
        for descriptor in token.jobs:
            assert by_lineage[descriptor.lineage]["generation"] == descriptor.generation
            assert by_lineage[descriptor.lineage]["spent"] == 1
            assert by_lineage[descriptor.lineage]["accounting_unknown"] is False
            assert controller.state.items[journal._key("j", descriptor.lineage)]["spent"] == 1
        lease, = [row for row in snapshot["leases"] if row["lease_id"] == token.lease_id]
        assert lease["active"] is False and lease["counted_admissions"] == 1 and lease["accounting_known"] is True
        assert not runtime.original_ordinary_study_dispatch_current(requests, token)
        with runtime._lock:
            answers = tuple(answer for request in requests for answer in runtime._source_answers[request.request_id])
        response_rows = [row for row in load_verified_audit_log(config.out_dir)
                         if row.get("action") == "knowledge_resume_response" and row.get("work_id") == token.lease_id]
        if copy_return_before_binding:
            assert response_rows == []  # Known SDK money alone is not a source outcome.
            assert all(answer.status == "unavailable" for answer in answers)
            assert all(normal.original_answer_dispatch(runtime, answer) is None for answer in bindings[0][0])
            # Money is known, but copied result data cannot clear unresolved
            # original explanation custody or fabricate a saved answer.
            with normal._LOCK:
                job = normal._LIVE_DISPATCHES[runtime][token.lease_id]
            for intent in job["intents"].values():
                row = controller.state.items["i:" + intent]
                assert row["answer"] is None and row["outcome_unknown"] is True
        else:
            assert len(response_rows) == 2
            assert {tuple(unit) for row in response_rows for unit in row["units"]} == set(keys)
            assert all(row["authority"] is False and row["source_verified"] is False for row in response_rows)
            assert {issuer["request_id"] for row in response_rows for issuer in row["issuers"]} == {first.request_id, second.request_id}
            assert len(answers) == 2 and {answer.request_id for answer in answers} == {first.request_id, second.request_id}
            assert all(answer.status == "partial" and answer.producer == "model" for answer in answers)
            assert all(any(answer is settled for settled in settlements) for answer in answers)
            for answer in answers:
                association = normal.original_answer_dispatch(runtime, answer)
                assert association is not None and association["answer"] is answer
                assert normal.original_answer_dispatch(runtime, replace(answer)) is None
                job = association["job"]
                row = controller.state.items["i:" + job["intents"][answer.request_id]]
                assert row["status"] == "answer_saved" and row["answer"] is not None
                assert row["outcome_unknown"] is False and row["billing_unknown"] is False
            with normal._LOCK:
                assert token.lease_id not in normal._LIVE_DISPATCHES.get(runtime, {})
