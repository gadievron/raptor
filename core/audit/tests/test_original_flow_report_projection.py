"""UNRUN: exact original flow DATA retention and unrelated native-unit progress.

HTTPX MockTransport is the only model transport. No generic FlowReviewLease,
DarkReviewLease, fake owner, source receipt, accounting row or runtime is issued.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import copy
import json
from threading import Event, local

import pytest
from core.audit import original_flow_members as flow
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.orchestrator import OrchestratorResult
from core.audit.report import generate_report, write_markdown_report
from core.audit.tests.test_original_flow_native_route import original_two_member_flow
from core.audit.tests.test_original_ordinary_source_producer import make_original_source_review
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.fixture(autouse=True)
def private_process_logs(tmp_path, monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "LOG_DIR", tmp_path / "private-process-logs")


@pytest.mark.slow
def test_original_callsite_retains_only_advisory_data_without_scalar_tallies(sdk_clients, tmp_path):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        (config.out_dir / "flow-trace-owned.json").write_text(json.dumps(trace))
        result = OrchestratorResult()
        before = (result.reviewed, result.findings, result.suspicious, tuple(result.outcomes))
        observations = flow.review_original_flow_relations(result, config, checklist, {}, None,
            None, runtime, [], 0.0)
        assert len(observations) == 1 and not runtime._closed
        rows = flow.load_original_flow_observations(config.out_dir)
        row, = rows
        assert row["work_id"] == observations[0].work_id
        assert row["authoritative"] is row["mechanical_proof"] is False
        assert row["publication_state"] == "not_a_function_publication"
        assert row["model_response"]["observation"] == observations[0].observation
        assert row["model_response"]["uncertainty"] == observations[0].uncertainty
        assert row["source_currentness"] == "measured_by_original_dispatch_not_rechecked_at_retention"
        assert all(m["canonical_member_ack"] == "not_established_by_this_protocol" for m in row["members"])
        assert before == (result.reviewed, result.findings, result.suspicious, tuple(result.outcomes))
        assert row["cost_usd"] == pytest.approx(observations[0].cost)
        assert len(bundle.state["requests"]) == 3
        assert bundle.client._attempt_reservation_store.pending() == []
        report = generate_report(config.out_dir, target_path=config.target_path)
        assert report["relation_assessments"] == rows
        markdown = write_markdown_report(report, config.out_dir).read_text()
        assert observations[0].observation in markdown
        assert "not function verdicts" in markdown and "member publication ACKs" in markdown


@pytest.mark.slow
@pytest.mark.parametrize("fault", ["copied_return", "observation", "relation", "commit", "missing_commit"])
def test_original_report_requires_exact_producer_and_all_integrity_parts(
        sdk_clients, tmp_path, fault):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            if fault == "copied_return":
                with pytest.raises(ValueError, match="original_flow_publication_not_original_return"):
                    flow.retain_original_flow_observation(issued, copy(observation))
                assert flow.load_original_flow_observations(config.out_dir) == []
                return
            row = flow.retain_original_flow_observation(issued, observation)
        identity = observation.work_id.removeprefix("flow:")
        directory = {"observation": "flow-observations", "relation": "flow-relations",
                     "commit": "flow-commits", "missing_commit": "flow-commits"}[fault]
        path = config.out_dir / directory / (identity + ".json")
        if fault == "missing_commit":
            path.unlink()
        elif fault == "commit":
            value = json.loads(path.read_bytes())
            value["record_sha256"] = "0" * 64
            path.write_text(json.dumps(value))
        else:
            path.write_bytes(path.read_bytes() + b" ")
        diagnostics = []
        assert flow.load_original_flow_observations(config.out_dir, diagnostics=diagnostics) == []
        assert diagnostics
        assert row["publication_state"] == "not_a_function_publication"
        assert len(bundle.state["requests"]) == 3  # No writer/reader retry purchases a call.
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_unrelated_actual_native_unit_progresses_while_original_flow_wire_is_pending(
        sdk_clients, tmp_path):
    entered, progressed = Event(), Event()
    state = local()
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        controller = hooks.original_controller(runtime)
        assert controller is not None
        other_source = "def unrelated():\n    return 1\n"
        (config.target_path / "other.py").write_text(other_source)
        ctx = {"file": "other.py", "function": "unrelated", "line_start": 1,
               "line_end": 2, "source": other_source, "language": "python"}
        key = ("other.py", "unrelated", 1)
        keys = tuple(owner.occurrence for owner in owners)
        before = {member: runtime._calls[member] for member in keys}
        original_observations = tuple(runtime._primary_source_observations[member] for member in keys)
        original_material = tuple((record[2].status, record[2].body, record[2].cost_usd)
                                  for record in original_observations)

        def wire(request):
            body = json.loads(request.content)
            tool, = body["tools"]
            properties = tool["function"]["parameters"]["properties"]
            is_flow = "observation" in properties and "uncertainty" in properties
            rows = bundle.client._attempt_reservation_store.pending()
            matching = [row for row in rows if row["work_id"].startswith("flow:" if is_flow else "review:")]
            row, = matching
            assert 0 < row["reservation_tokens"] <= 10000
            assert 0 <= row["reservation_usd"] <= 0.12
            if is_flow:
                state.payload = {"observation": "A source relation was reviewed.",
                                 "uncertainty": "This is not execution proof."}
                entered.set()
                assert progressed.wait(10), "unrelated real native unit did not finish while flow wire was pending"
            else:
                assert entered.is_set()
                user = "\n".join(m["content"] for m in body["messages"]
                                 if m["role"] == "user" and type(m["content"]) is str)
                assert "def unrelated():" in user
                state.payload = {"status": "clean", "body": "Independent source review.", "reading_list": []}

        def response(value):
            value["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json.dumps(state.payload)
            return value

        bundle.state["handler"] = wire
        bundle.state["transform"] = response
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        def relation():
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                return flow.dispatch_original_flow(issued)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(relation)
            try:
                assert entered.wait(10), "original flow never reached actual mock wire"
                independent = runtime.wrap_unit(lambda gap: selected(ctx, config))(
                    {"file": key[0], "name": key[1], "line_start": key[2]})
                assert independent.status == "clean"
                assert runtime._calls[key] == controller.state.floor(key)["calls"] == 1
                progressed.set()
                observation = future.result(timeout=10)
            finally:
                progressed.set()  # Owned blocked call always gets a chance to retire.
        assert entered.is_set() and progressed.is_set()
        assert observation.members == keys
        assert len(bundle.state["requests"]) == 4
        assert bundle.client._attempt_reservation_store.pending() == []
        assert all(runtime._calls[member] == before[member] + 1 for member in keys)
        assert all(controller.state.floor(member)["calls"] == before[member] + 1 for member in keys)
        assert all(runtime._assessment_owners.current[member] is owner for member, owner in zip(keys, owners))
        assert all(runtime._primary_source_observations[member] is record
                   for member, record in zip(keys, original_observations))
        assert original_material == tuple((record[2].status, record[2].body, record[2].cost_usd)
                                          for record in original_observations)
        rows = bundle.client._attempt_reservation_store.reported()
        relation_row, = [row for row in rows if row["work_id"] == observation.work_id]
        assert relation_row["cost_usd"] == pytest.approx(observation.cost)
        assert bundle.client.reported_spend_usd == pytest.approx(sum(row["cost_usd"] for row in rows))


@pytest.mark.parametrize("cost", [0, 1, 0.0, 3.75e-05])
def test_report_cost_accepts_only_explicit_finite_nonnegative_numbers(cost):
    payload = {"action": "original_flow_observation", "cost_usd": cost,
               "model_response": {"observation": "advisory", "uncertainty": "unknown"}}
    flow._flow_report_tree(payload)
    assert payload["cost_usd"] is cost


@pytest.mark.parametrize("cost", [float("nan"), float("inf"), -float("inf"),
                                  -0.01, -1, True, None, "0.01", {}, []])
def test_report_cost_refuses_nonfinite_negative_or_malformed_numbers(cost):
    with pytest.raises(ValueError, match="original_flow_report_cost"):
        flow._flow_report_tree({"action": "original_flow_observation", "cost_usd": cost})


def test_report_cost_missing_and_foreign_float_do_not_relax_native_tree():
    with pytest.raises(ValueError, match="original_flow_report_cost"):
        flow._flow_report_tree({"action": "original_flow_observation"})
    with pytest.raises(flow.FlowSelectionRefused, match="flow_selection_primitive"):
        flow._flow_report_tree({"action": "original_flow_observation", "cost_usd": 0.01,
                               "model_response": {"foreign": 0.25}})
    with pytest.raises(flow.FlowSelectionRefused, match="flow_selection_primitive"):
        flow._flow_report_tree({"action": "original_flow_retention_complete", "foreign": 0.25})
    with pytest.raises(flow.FlowSelectionRefused, match="flow_selection_primitive"):
        flow._tree({"cost_usd": 0.01})
