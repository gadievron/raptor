"""Actual G ACK progress while another original Flow SDK request remains live."""
import pytest
from concurrent.futures import ThreadPoolExecutor
from threading import Event, local
from time import monotonic
import json

from core.audit import orchestrator as orch, original_flow_members as flow
from core.audit import ordinary_primary_publication as publication
from core.audit.knowledge_calls import _current, _Scope
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_flow_native_route import original_two_member_flow, _flow_response
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_actual_flow_blocked_wire_allows_unrelated_original_G_ACK(sdk_clients, tmp_path):
    with original_two_member_flow(sdk_clients, tmp_path, include_unrelated=True) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        entered, release = Event(), Event()
        thread = local()
        original_handler = bundle.state["handler"]
        active_attempts = []
        issued_flows = []
        store = bundle.client._attempt_reservation_store
        controller = original_controller(runtime)
        before = {owner.occurrence: runtime._calls[owner.occurrence] for owner in owners}
        before_spend = store.known_spend_usd

        def actual_wire(request):
            original_handler(request)
            scope = _current.get()
            assert type(scope) is _Scope and not scope.closed.is_set()
            with bundle.client._stats_lock:
                active = tuple(bundle.client._prepared_resource_reservations)
            selected = [row for row in store.pending() if row["attempt_id"] in active
                and row["work_id"] == scope.work_id
                and tuple(row["beneficiaries"]) == scope.beneficiaries]
            assert len(selected) == 1
            row = selected[0]
            assert 0 < row["reservation_tokens"] <= 30000
            assert 0 <= row["reservation_usd"] <= .12
            thread.is_flow = flow._ACTIVE_FLOW.get() is not None
            active_attempts.append((thread.is_flow, row["attempt_id"], row["work_id"]))
            if thread.is_flow:
                entered.set()
                assert release.wait(120), "unrelated native progress did not finish"

        def route_original_response(response):
            # Fixed router installed BEFORE concurrency; no shared transform
            # swap while either request is running. Actual issued thread-local
            # Scope distinguishes responses, never prompt substring matching.
            if thread.is_flow:
                return _flow_response(response)
            payload = {"status":"clean", "body":"Owned unrelated source control.",
                       "reading_list":[]}
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return response
        bundle.state["handler"] = actual_wire
        bundle.state["transform"] = route_original_response
        reviewer = make_review_fn(bundle.client,
            system_prompt="Inspect supplied source; return bounded source-test JSON.",
            schema=SOURCE_ONLY_REVIEW_SCHEMA, escalate_clean=False)
        gap = {"file":"unit.py", "name":"unrelated", "kind":"function",
               "line_start":7, "line_end":8, "sloc":2, "force_review":True}
        inventory = {"files":[{"path":"unit.py", "items":[dict(gap)]}]}
        shared = SharedState(checklist=inventory)
        result = orch.OrchestratorResult()
        unit = runtime.wrap_unit(orch.review_one_function)
        def actual_flow():
            with flow._original_flow_selection(runtime, config, bundle.client,
                    checklist, trace, assemble) as issued:
                issued_flows.append(issued)
                return flow.dispatch_original_flow(issued)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(actual_flow)
            try:
                assert entered.wait(120), "actual Flow wire not entered"
                outcome = unit(gap, shared, config, reviewer, result,
                    start_time=monotonic(), knowledge_runtime=runtime)
                assert not release.is_set() and not future.done()
                assert result.reviewed == 1 and result.outcomes == [outcome]
                assert publication.require_original_completion_or_publication(outcome)
                current = journal.latest_entry(config.out_dir, "unit.py:unrelated")
                assert current is not None and current.line_start == 7
                assert row_admitted(current, out_dir=config.out_dir)
                assert all(publication.original_flow_member_ack_current(member.acknowledgement)
                    for member in issued_flows[0].members)
                assert all(runtime._assessment_owners.current[owner.occurrence] is owner
                    for owner in owners)
                pending = store.pending()
                assert len(pending) == 1 and pending[0]["attempt_id"] == active_attempts[0][1]
                scalar = (outcome.status, outcome.body, outcome.cost_usd,
                          result.reviewed, result.findings, result.suspicious, result.total_cost_usd)
            finally:
                release.set()
            observation = future.result(timeout=120)
        assert [row[0] for row in active_attempts] == [True, False]
        assert len({row[1] for row in active_attempts}) == 2
        assert len(bundle.state["requests"]) == 5
        assert observation.work_id == active_attempts[0][2] and observation.cost > 0
        assert store.known_spend_usd > before_spend
        assert store.pending() == [] and bundle.client.pending_usage_reservations == []
        assert not bundle.client._prepared_resource_reservations
        assert all(runtime._calls[key] == value + 1 for key,value in before.items())
        assert all(controller.state.floor(key)["calls"] == value + 1 for key,value in before.items())
        assert (outcome.status,outcome.body,outcome.cost_usd,result.reviewed,result.findings,
                result.suspicious,result.total_cost_usd) == scalar
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.max_calls_per_scan == 8
