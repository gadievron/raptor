"""Actual native accounting rails at an already-admitted drain boundary."""
from time import monotonic
import pytest
from core.audit import orchestrator as orch
from core.llm.tests.test_prepared_attempt_reservation import _generate

pytest_plugins = ("core.llm.tests.test_prepared_attempt_reservation",)


def poll(bundle, tmp_path):
    config = orch.OrchestratorConfig(tmp_path,tmp_path / "report",max_cost_usd=.12,max_seconds=120)
    config.llm_budget_client = bundle.client
    result = orch.OrchestratorResult()
    return orch._check_budget(config,monotonic(),result,already_admitted_drain=True), result


def test_actual_reported_overspend_still_stops_admitted_drain(sdk_clients,tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run")
    def usage(response):
        response["usage"] = {"prompt_tokens":1000000,"completion_tokens":3,"total_tokens":1000003}
        return response
    bundle.state["transform"] = usage
    _generate(bundle)
    assert len(bundle.state["requests"]) == 1
    assert bundle.client.reported_spend_usd > .12
    stopped,result = poll(bundle,tmp_path)
    assert stopped and result.terminated_by == "llm_budget_exceeded"
    assert bundle.client._attempt_reservation_store.pending() == []


def test_actual_unknown_attempt_retains_conservative_probe_and_hold(sdk_clients,tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run",token_cap=30000)
    def fail_after_wire(request):
        raise OSError("owned transport uncertainty")
    bundle.state["handler"] = fail_after_wire
    with pytest.raises(Exception):
        _generate(bundle,prompt="x" * 20000)
    unknown = bundle.client.pending_usage_reservations
    assert unknown and len(bundle.state["requests"]) == 1
    assert bundle.client.is_budget_exhausted() is True
    stopped,result = poll(bundle,tmp_path)
    assert stopped and result.terminated_by == "environment"
    assert "billing is unknown" in result.environment_fault
    assert bundle.client.pending_usage_reservations == unknown
    assert len(bundle.state["requests"]) == 1


def test_unknown_failed_attempt_stops_a_drain_with_remaining_budget(sdk_clients,tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run", cap=2, token_cap=30000)

    def fail_after_wire(request):
        raise OSError("owned transport uncertainty")

    bundle.state["handler"] = fail_after_wire
    with pytest.raises(Exception):
        _generate(bundle)

    assert not bundle.client.is_budget_exhausted()
    hold, = bundle.client._attempt_reservation_store.pending()
    assert hold["outcome_event"] == "attempt_failed"

    stopped, result = poll(bundle, tmp_path)
    assert stopped and result.terminated_by == "environment"
    assert "billing is unknown" in result.environment_fault
    assert bundle.client._attempt_reservation_store.pending() == [hold]
    assert orch._check_budget(
        orch.OrchestratorConfig(tmp_path, tmp_path / "report"), monotonic(), result,
    )
    assert result.terminated_by == "environment"


def test_missing_success_usage_also_stops_the_drain(sdk_clients,tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run", cap=2, usage="missing")
    response = _generate(bundle)
    assert response.usage_reported is False
    hold, = bundle.client._attempt_reservation_store.pending()
    assert hold["outcome_event"] == "call"
    assert not bundle.client.is_budget_exhausted()

    stopped, result = poll(bundle, tmp_path)
    assert stopped and result.terminated_by == "environment"
    assert bundle.client._attempt_reservation_store.pending() == [hold]


def test_inflight_admission_does_not_stop_the_drain(sdk_clients,tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run", cap=2)

    def inspect_inflight(request):
        hold, = bundle.client._attempt_reservation_store.pending()
        assert "outcome_event" not in hold
        stopped, result = poll(bundle, tmp_path)
        assert not stopped and result.terminated_by == "complete"

    bundle.state["handler"] = inspect_inflight
    _generate(bundle)
    assert bundle.client._attempt_reservation_store.pending() == []


def test_legacy_no_argument_budget_probe_contract_is_unchanged(tmp_path):
    calls = []
    class Legacy:
        def is_budget_exhausted(self):
            calls.append(True)
            return True
    config = orch.OrchestratorConfig(tmp_path,tmp_path / "out",max_cost_usd=.12)
    config.llm_budget_client = Legacy()
    result = orch.OrchestratorResult()
    assert orch._check_budget(config,monotonic(),result,already_admitted_drain=True)
    assert calls == [True] and result.terminated_by == "llm_budget_exceeded"
