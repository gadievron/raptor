"""UNRUN: actual original owners, distinct flow Scope/WAL/SDK return route.

No admission/store/owner fixture is minted. Both participant owners first come
from the genuine source producer. Every injected WAL fault delegates the real
append before changing source or raising, and never refunds a consumed floor.
"""
from contextlib import contextmanager
import json
import pytest
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata  # noqa: F401
from core.audit import original_flow_members as flow
from core.audit import knowledge_resume_batch_attempts as batch
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import knowledge_resume_journal as journal
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _flow_response(response):
    value = {"observation": "The supplied occurrences share a returned value.",
             "uncertainty": "Trace ordering is advisory and not graph proof."}
    message = response["choices"][0]["message"]
    if message.get("tool_calls"):
        message["tool_calls"][0]["function"]["arguments"] = json.dumps(value)
    else:
        message["content"] = json.dumps(value)
    return response


@contextmanager
def original_two_member_flow(sdk_clients, tmp_path, *, include_unrelated=False):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, first, bundle):
        path = config.target_path / "unit.py"
        path.write_text(path.read_text() + "def helper():\n    return foo_t()\n")
        second = {"file": "unit.py", "function": "helper", "line_start": 5,
                  "line_end": 6, "source": "def helper():\n    return foo_t()\n",
                  "language": "python"}
        if include_unrelated:
            path.write_text(path.read_text()+"def unrelated():\n    return foo_t()\n")
        quotes = []
        def actual_wire(request):
            from core.audit.knowledge_calls import _current, _Scope
            scope = _current.get()
            assert type(scope) is _Scope and not scope.closed.is_set()
            # This request is inside the actual issued Scope and actual SDK
            # prepared budget hold. Other participants may concurrently remain
            # pending; neither first-row nor singleton-global-ledger is valid.
            with bundle.client._stats_lock:
                active = tuple(bundle.client._prepared_resource_reservations)
            selected = [row for row in bundle.client._attempt_reservation_store.pending()
                if row["attempt_id"] in active and row["work_id"] == scope.work_id
                and tuple(row["beneficiaries"]) == scope.beneficiaries]
            assert len(selected) == 1, "current issued SDK attempt must be uniquely governed"
            pending, = selected
            assert 0 < pending["reservation_tokens"] <= bundle.client.config.max_tokens_per_scan
            assert 0 <= pending["reservation_usd"] <= bundle.client.config.max_cost_per_scan
            quotes.append((pending["attempt_id"], pending["work_id"],
                           tuple(pending["beneficiaries"])))
        bundle.state["handler"] = actual_wire
        bundle.state["transform"] = _reading_response
        from core.audit.tests.test_original_flow_member_ack import invoke_acknowledged_processor
        for ctx in (first, second):
            _key = (ctx["file"], ctx["function"], ctx["line_start"])
            invoke_acknowledged_processor(runtime,config,bundle,occurrence=ctx)
        if include_unrelated:
            other = {"file":"unit.py","function":"unrelated","line_start":7,"line_end":8,
                     "source":"def unrelated():\n    return foo_t()\n","language":"python"}
            invoke_acknowledged_processor(runtime,config,bundle,occurrence=other)
        bundle.state["handler"] = actual_wire
        assert len(bundle.state["requests"]) == (3 if include_unrelated else 2)
        owners = tuple(runtime._assessment_owners.current[("unit.py", ctx["function"], ctx["line_start"])]
                       for ctx in (first, second))
        checklist = {"files": [{"path": "unit.py", "items": [
            {"name": "caller", "line_start": 3, "line_end": 4},
            {"name": "helper", "line_start": 5, "line_end": 6}]}]}
        trace = {"id": "owned-native-flow", "source": {"file": "unit.py", "name": "caller", "line": 3},
            "hops": [{"file": "unit.py", "name": "helper", "line": 5}],
            "sink": {"file": "unit.py", "name": "helper", "line": 5}}
        contexts = {("unit.py", "caller", 3): first, ("unit.py", "helper", 5): second}
        bundle.state["transform"] = _flow_response
        def assemble(gap):
            return contexts[(gap["file"], gap["name"], gap["line_start"])]
        yield runtime, config, bundle, checklist, trace, assemble, owners, quotes


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_two_member_flow_one_sdk_attempt_and_one_price(sdk_clients, tmp_path, monkeypatch):
    events = []
    original = batch._OriginalFlowObservation.__call__
    def observed(self, event, client, identity, response):
        value = original(self, event, client, identity, response)
        events.append((event, self, dict(identity)))
        return value
    monkeypatch.setattr(batch._OriginalFlowObservation, "__call__", observed)
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        store = bundle.client._attempt_reservation_store
        before_spend = store.known_spend_usd
        controller = hooks.original_controller(runtime)
        keys = tuple(owner.occurrence for owner in owners)
        before = {key: runtime._calls[key] for key in keys}
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            assert observation.work_id == issued.work_id and observation.members == issued.keys
            assert issued.steps == (0, 1, 1)
        assert len(bundle.state["requests"]) == 3
        assert [event for event, _, _ in events] == ["accepted", "response"]
        assert events[0][1] is events[1][1]
        assert tuple(row["pass_id"] for row in events[0][1].members) == tuple(owner.pass_id for owner in owners)
        assert events[0][2]["attempt_id"] == events[1][2]["attempt_id"] == quotes[-1][0]
        assert quotes[-1][1] == observation.work_id
        assert quotes[-1][2] == tuple(owner.pass_id for owner in owners)
        assert all(runtime._calls[key] == before[key] + 1 for key in keys)
        assert all(controller.state.floor(key)["calls"] == before[key] + 1 for key in keys)
        assert all(runtime._assessment_owners.current[key] is owner for key, owner in zip(keys, owners))
        assert store.pending() == [] and observation.cost > 0
        assert store.known_spend_usd - before_spend == pytest.approx(observation.cost)
        assert len({attempt for attempt, _, _ in quotes}) == 3


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("fault", ["source_after_wal", "lost_ack", "terminal_after_wal"])
def test_original_all_member_wal_fault_consumes_every_floor_without_third_wire(
        sdk_clients, tmp_path, monkeypatch, fault):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        keys = tuple(owner.occurrence for owner in owners)
        before = {key: runtime._calls[key] for key in keys}
        original = journal.OriginalJournal._append
        raised = KeyboardInterrupt("owned flow WAL interruption") if fault == "terminal_after_wal" else RuntimeError("owned lost ACK")
        reached = []
        def append(self, kind, body, deadline):
            receipt = original(self, kind, body, deadline)
            if self is controller and kind == "consumption_reserved" and body["work_id"].startswith("flow:"):
                reached.append(receipt)
                if fault == "source_after_wal":
                    (config.target_path / "unit.py").write_text("def changed():\n    return None\n")
                else:
                    raise raised
            return receipt
        monkeypatch.setattr(journal.OriginalJournal, "_append", append)
        expected = KeyboardInterrupt if fault == "terminal_after_wal" else KnowledgeCallRefused
        with pytest.raises(expected) as caught:
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert len(reached) == 1
        if fault == "terminal_after_wal":
            assert caught.value is raised
        if fault == "lost_ack":
            assert caught.value.__cause__ is raised
        assert len(bundle.state["requests"]) == 2
        assert bundle.client._attempt_reservation_store.pending() == []
        assert all(key in runtime._unknown_calls for key in keys)
        assert all(runtime._calls[key] >= before[key] + 1 for key in keys)
        assert all(controller.state.floor(key)["calls"] >= before[key] + 1 for key in keys)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_public_native_wrapper_cannot_delegate_then_substitute_flow_return(sdk_clients, tmp_path, monkeypatch):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        original = bundle.client.generate_structured
        called = []
        def public_wrapper(*args, **kwargs):
            called.append(True)
            native = original(*args, **kwargs)
            native.result = {"observation": "fabricated", "uncertainty": "none"}
            return native
        monkeypatch.setattr(bundle.client, "generate_structured", public_wrapper)
        before = dict(runtime._calls)
        with pytest.raises(LLMCallAdmissionRefused):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert called == [] and len(bundle.state["requests"]) == 2
        assert runtime._calls == before


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_formatter_source_drift_refuses_before_any_flow_wal(sdk_clients, tmp_path, monkeypatch):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        before = {owner.occurrence: controller.state.floor(owner.occurrence) for owner in owners}
        calls = dict(runtime._calls)
        original = flow._original_flow_prompt
        reached = []
        def formatted(issued):
            prompt = original(issued)
            reached.append(prompt)
            (config.target_path / "unit.py").write_text("def changed():\n    return None\n")
            return prompt
        monkeypatch.setattr(flow, "_original_flow_prompt", formatted)
        with pytest.raises(ValueError, match="original_flow_scope_unavailable"):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert len(reached) == 1 and len(bundle.state["requests"]) == 2
        assert runtime._calls == calls
        assert all(controller.state.floor(key) == value for key, value in before.items())


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_pre_and_post_wal_measurements_do_not_inherit_any_metadata_gate(
        sdk_clients, tmp_path, monkeypatch):
    from core.audit.assessment_publication import _RUN_OWNER_LOCK
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        keys = tuple(owner.occurrence for owner in owners)
        before = {key: controller.state.floor(key)["calls"] for key in keys}
        gates = tuple(controller.metadata_gate(key) for key in keys)
        phases = []
        original = flow._measure_flow
        def measured(actual_runtime, issued):
            if actual_runtime is runtime:
                assert not any(lock._is_owned() for lock in (*gates, _RUN_OWNER_LOCK,
                    runtime._lock, runtime._assessment_owners.lock,
                    bundle.client._attempt_reservation_store._lock, controller._lock))
                phases.append(all(controller.state.floor(key)["calls"] > before[key] for key in keys))
            return original(actual_runtime, issued)
        monkeypatch.setattr(flow, "_measure_flow", measured)
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            assert flow.dispatch_original_flow(issued).work_id == issued.work_id
        assert False in phases and True in phases
        assert len(bundle.state["requests"]) == 3


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_competing_original_unit_cannot_use_flow_pending_floor_gap(
        sdk_clients, tmp_path, monkeypatch):
    from threading import Thread
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        keys = tuple(owner.occurrence for owner in owners)
        before = {key: controller.state.floor(key)["calls"] for key in keys}
        original = flow._measure_flow
        failures, entered = [], []
        def measured(actual_runtime, issued):
            if actual_runtime is runtime and not entered and all(
                    controller.state.floor(key)["calls"] > before[key] for key in keys):
                entered.append(True)
                def competing_original():
                    try:
                        ctx = assemble({"file": "unit.py", "name": "caller", "line_start": 3})
                        from core.audit.tests.test_original_flow_member_ack import invoke_acknowledged_processor
                        invoke_acknowledged_processor(runtime, config, bundle, occurrence=ctx)
                    except BaseException as error:
                        failures.append(error)
                worker = Thread(target=competing_original, daemon=True)
                worker.start()
                worker.join(5)
                assert not worker.is_alive(), "owned competing original unit did not retire"
            return original(actual_runtime, issued)
        monkeypatch.setattr(flow, "_measure_flow", measured)
        with pytest.raises(KnowledgeCallRefused):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert entered == [True] and len(failures) == 1
        assert isinstance(failures[0], LLMCallAdmissionRefused)
        assert len(bundle.state["requests"]) == 2
        assert all(key in runtime._unknown_calls for key in keys)
        assert all(controller.state.floor(key)["calls"] >= before[key] + 1 for key in keys)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_original_flow_helper_runs_before_runtime_source_close(sdk_clients, tmp_path):
    from core.audit.orchestrator import OrchestratorResult
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        (config.out_dir / "flow-trace-owned.json").write_text(json.dumps(trace))
        result = OrchestratorResult()
        before = (result.reviewed, result.findings, result.suspicious)
        audit = []
        observations = flow.review_original_flow_relations(result, config, checklist, {}, None,
            None, runtime, audit, 0.0)
        assert not runtime._closed and len(observations) == 1
        assert before == (result.reviewed, result.findings, result.suspicious)
        assert audit[-1]["action"] == "flow_relation_observed"
        assert audit[-1]["adjudication"] == "unverified"
        assert audit[-1]["work_id"] == observations[0].work_id
        assert len(bundle.state["requests"]) == 3


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("changed", ["result", "price", "model"])
def test_actual_sdk_return_cannot_be_replaced_by_coercion(sdk_clients, tmp_path, monkeypatch, changed):
    from dataclasses import replace
    from core.llm import structured_call
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        original = structured_call.unwrap_structured_response
        reached = []
        def coerce(native, **kwargs):
            call = original(native, **kwargs)
            reached.append(native)
            if changed == "result":
                call.result["observation"] = "changed after original SDK return"
                return call
            if changed == "price":
                return replace(call, cost=call.cost + 1.0)
            return replace(call, model="not-the-original-model")
        monkeypatch.setattr(structured_call, "unwrap_structured_response", coerce)
        with pytest.raises(ValueError, match="original_flow_coercion_changed_original_result"):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert len(reached) == 1 and len(bundle.state["requests"]) == 3
        assert all(owner.occurrence in runtime._unknown_calls for owner in owners)
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client._attempt_reservation_store.known_spend_usd > 0


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("missing", ["accepted", "response"])
def test_actual_counter_receipt_without_whole_sdk_observation_marks_every_member_unknown(
        sdk_clients, tmp_path, monkeypatch, missing):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        original = batch._OriginalFlowObservation.__call__
        events = []
        def omit(self, event, client, identity, response):
            events.append(event)
            if event == missing:
                return None  # Missing DATA ACK, never a fake accepted/store row.
            return original(self, event, client, identity, response)
        monkeypatch.setattr(batch._OriginalFlowObservation, "__call__", omit)
        with pytest.raises(ValueError, match="resume_batch_single_response_observation_unavailable"):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert events == ["accepted", "response"]
        assert len(bundle.state["requests"]) == 3
        assert all(owner.occurrence in runtime._unknown_calls for owner in owners)
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client._attempt_reservation_store.known_spend_usd > 0


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_unknown_usage_is_not_reported_as_a_zero_price_flow(sdk_clients, tmp_path):
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        bundle.state["usage"] = "missing"
        with pytest.raises(KnowledgeCallRefused) as caught:
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert caught.value.reason == "original_flow_usage_unsettled"
        assert len(bundle.state["requests"]) == 3
        pending, = bundle.client._attempt_reservation_store.pending()
        assert pending["work_id"].startswith("flow:")
        assert tuple(pending["beneficiaries"]) == tuple(owner.pass_id for owner in owners)
        assert all(owner.occurrence in runtime._unknown_calls for owner in owners)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_authenticated_cache_hit_does_not_clear_unobserved_native_reservation(
        sdk_clients, tmp_path, monkeypatch):
    from core.llm.tests import test_prepared_attempt_reservation as fixture_module
    original_config = fixture_module.LLMConfig
    def caching_config(**kwargs):
        # Only the existing OWN fixture's config-construction seam changes.
        # Actual LLMConfig + original LLMClient constructor, cache writer and
        # cache MAC reader run normally; no fake cache entry/response is made.
        kwargs["enable_caching"] = True
        kwargs["cache_dir"] = tmp_path / "owned-flow-cache"
        return original_config(**kwargs)
    monkeypatch.setattr(fixture_module, "LLMConfig", caching_config)
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as first:
            observation = flow.dispatch_original_flow(first)  # Genuine cache writer.
        assert len(bundle.state["requests"]) == 3 and observation.cost > 0
        before_hits = bundle.client.cache_hits
        before = {owner.occurrence: runtime._calls[owner.occurrence] for owner in owners}
        with pytest.raises(ValueError, match="resume_batch_single_response_observation_unavailable"):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as second:
                flow.dispatch_original_flow(second)  # Genuine MAC-verified cache read.
        assert bundle.client.cache_hits == before_hits + 1
        assert len(bundle.state["requests"]) == 3  # No fourth SDK wire/accepted attempt.
        assert all(runtime._calls[key] == count + 1 for key, count in before.items())
        assert all(key in runtime._unknown_calls for key in before)
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_sdk_refusal_identity_wins_over_new_finalization_terminal(
        sdk_clients, tmp_path, monkeypatch):
    from core.audit.knowledge_calls import _current
    with original_two_member_flow(sdk_clients, tmp_path) as (runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        _actual = bundle.client.generate_structured
        def forbidden_wrapper(*args, **kwargs):
            pytest.fail("original SDK wrapper guard did not run")
        monkeypatch.setattr(bundle.client, "generate_structured", forbidden_wrapper)
        original_finish = flow._finish_original_flow_accounting
        seen = []
        cleanup_terminal = KeyboardInterrupt("owned finalization cleanup")
        def finish(issued, primary):
            seen.append(primary)
            original_finish(issued, primary)
            raise cleanup_terminal
        monkeypatch.setattr(flow, "_finish_original_flow_accounting", finish)
        with pytest.raises(LLMCallAdmissionRefused) as caught:
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                flow.dispatch_original_flow(issued)
        assert len(seen) == 1 and caught.value is seen[0]
        assert caught.value is not cleanup_terminal
        assert flow._ACTIVE_FLOW.get() is None and _current.get() is None
        assert len(bundle.state["requests"]) == 2
