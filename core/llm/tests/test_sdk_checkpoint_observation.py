"""SOURCE ONLY: actual SDK/MockTransport observation controls; no paid calls.

These qualify the proposed SDK API boundary, not checkpoint resume authority.
"""
from threading import Event

import pytest

from core.llm.budget_errors import LLMCallAdmissionRefused, LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize("structured",[False,True])
def test_actual_sdk_observes_exact_accepted_identity_before_transport_then_actual_return(tmp_path,sdk_clients,structured):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,run_dir=tmp_path/"run")
    events=[]
    def observer(kind,client,identity,response):
        assert client is bundle.client
        with client._attempt_reservation_store._lock:
            original=dict(client._attempt_reservation_store._rows[identity["attempt_id"]])
        assert original["call_id"]==identity["call_id"] and original["work_id"]==identity["work_id"]
        if kind=="accepted":
            assert not bundle.state["requests"] and response is None
            assert original["billing_state"]=="unknown"
            with pytest.raises(TypeError):identity["work_id"]="forged"
        else:
            assert len(bundle.state["requests"])==1 and response is not None
            assert original["billing_state"]=="reported" and original["outcome_event"]=="call"
        events.append((kind,dict(identity),response))
    if structured:
        result=bundle.client.generate_structured("Owned observer control",{
            "type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],
            "additionalProperties":False},max_tokens=16,accounting_attempt_observer=observer)
    else:
        result=bundle.client.generate("Owned observer control",max_tokens=16,accounting_attempt_observer=observer)
    assert [e[0] for e in events]==["accepted","response"] and events[-1][2] is not result
    assert events[0][1]==events[1][1]
    assert events[0][1]["work_id"]==events[0][1]["call_id"]
    assert bundle.client.reported_spend_usd>0 and not bundle.client.pending_usage_reservations


@pytest.mark.slow
def test_actual_sdk_missing_billing_has_response_without_known_money(tmp_path,sdk_clients):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,usage="missing",run_dir=tmp_path/"run")
    events=[]
    result=bundle.client.generate("Owned unknown billing control",max_tokens=16,
        accounting_attempt_observer=lambda kind,client,identity,response:events.append((kind,dict(identity),response)))
    assert [e[0] for e in events]==["accepted","response"] and events[-1][2] is not result
    pending=bundle.client.pending_usage_reservations
    assert len(pending)==1 and pending[0]["attempt_id"]==events[0][1]["attempt_id"]
    assert pending[0]["outcome_event"]=="call" and pending[0]["billing_state"]=="unknown"
    assert bundle.client.reported_spend_usd==0


@pytest.mark.slow
@pytest.mark.parametrize("fault",["ordinary","terminal","retired_owner"])
def test_actual_sdk_post_admission_refusal_never_enters_transport_or_provider_retry(tmp_path,sdk_clients,fault):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,retries=3,run_dir=tmp_path/"run")
    retired=Event();events=[]
    def observer(kind,client,identity,response):
        assert kind=="accepted" and not bundle.state["requests"]
        events.append(dict(identity))
        if fault=="ordinary":raise OSError("owned checkpoint write refused")
        if fault=="terminal":raise KeyboardInterrupt("owned cancellation")
        retired.set()
    expected=KeyboardInterrupt if fault=="terminal" else LLMCallAdmissionRefused
    with pytest.raises(expected):
        bundle.client.generate("Owned refusal control",max_tokens=16,
            accounting_attempt_validity=lambda:not retired.is_set(),accounting_attempt_observer=observer)
    assert len(events)==1 and bundle.state["requests"]==[]
    # Original admission was consumed before this phase. Keep the actual hold;
    # a zero-charge/refund receipt must not be fabricated by this new API.
    pending=bundle.client.pending_usage_reservations
    assert len(pending)==1 and pending[0]["attempt_id"]==events[0]["attempt_id"]
    assert pending[0]["billing_state"]=="unknown"


@pytest.mark.slow
def test_actual_sdk_native_success_survives_optional_response_projection_failure(tmp_path,sdk_clients):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,retries=3,run_dir=tmp_path/"run")
    events=[]
    def observer(kind,client,identity,response):
        events.append(kind)
        if kind=="response":raise OSError("owned optional descriptive write refused")
    result=bundle.client.generate("Owned successful native response",max_tokens=16,
        accounting_attempt_observer=observer)
    assert result is not None and events==["accepted","response"]
    assert len(bundle.state["requests"])==1 and bundle.client.reported_spend_usd>0
    assert not bundle.client.pending_usage_reservations


@pytest.mark.slow
def test_actual_sdk_retry_keeps_distinct_original_attempts_and_only_successful_return(tmp_path,sdk_clients,monkeypatch):
    import httpx
    import core.llm.client as client_module
    from core.testing.module_bindings import patch_module_attribute
    patch_module_attribute(monkeypatch,client_module,"time","sleep",lambda _:None)
    bundle=sdk_clients(cap=20.0,token_cap=1000000,retries=2,run_dir=tmp_path/"run")
    events=[]
    def fail_first(request):
        if len(bundle.state["requests"])==1:raise httpx.ReadError("owned first transport failure",request=request)
    bundle.state["handler"]=fail_first
    result=bundle.client.generate("Owned SDK retry control",max_tokens=16,
        accounting_attempt_observer=lambda kind,client,identity,response:events.append((kind,dict(identity),response)))
    accepted=[e[1] for e in events if e[0]=="accepted"]
    returned=[e for e in events if e[0]=="response"]
    assert len(accepted)==2 and accepted[0]["attempt_id"]!=accepted[1]["attempt_id"]
    assert accepted[0]["call_id"]==accepted[1]["call_id"]
    assert len(returned)==1 and returned[0][1]==accepted[1] and returned[0][2] is not result
    pending=bundle.client.pending_usage_reservations
    assert len(pending)==1 and pending[0]["attempt_id"]==accepted[0]["attempt_id"]
    assert pending[0]["outcome_event"]=="attempt_failed" and pending[0]["billing_state"]=="unknown"


@pytest.mark.slow
@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("boundary", ["accepted", "response"])
@pytest.mark.parametrize("terminal_class", [LLMBudgetExceededError, LLMCallAdmissionRefused])
def test_original_typed_terminal_identity_survives_observation_without_retry(
        tmp_path, sdk_clients, structured, boundary, terminal_class):
    bundle = sdk_clients(cap=20.0, token_cap=1000000, retries=3, run_dir=tmp_path/"run")
    terminal = terminal_class("owned typed stop")
    seen = []
    def observer(kind, client, identity, observation):
        seen.append(kind)
        if kind == boundary:
            raise terminal
    with pytest.raises(terminal_class) as raised:
        if structured:
            bundle.client.generate_structured("Owned typed stop", {
                "type":"object", "properties":{"answer":{"type":"string"}},
                "required":["answer"], "additionalProperties":False},
                max_tokens=16, accounting_attempt_observer=observer)
        else:
            bundle.client.generate("Owned typed stop", max_tokens=16,
                accounting_attempt_observer=observer)
    assert raised.value is terminal
    assert len(bundle.state["requests"]) == (0 if boundary == "accepted" else 1)
    assert seen == (["accepted"] if boundary == "accepted" else ["accepted", "response"])
    if boundary == "accepted":
        assert len(bundle.client.pending_usage_reservations) == 1
        assert bundle.client.pending_usage_reservations[0]["billing_state"] == "unknown"
    else:
        assert bundle.client.reported_spend_usd > 0
        assert not bundle.client.pending_usage_reservations


@pytest.mark.slow
@pytest.mark.parametrize("structured", [False, True])
def test_detached_response_mutation_then_failure_cannot_change_native_result_or_spend(
        tmp_path, sdk_clients, structured):
    bundle = sdk_clients(cap=20.0, token_cap=1000000, retries=3, run_dir=tmp_path/"run")
    observed = []
    def observer(kind, client, identity, observation):
        if kind != "response":
            return
        observed.append(observation)
        assert not hasattr(observation, "content") and not hasattr(observation, "data")
        assert type(observation.tokens_used) is int
        with pytest.raises(AttributeError):
            observation.cost = 0
        with pytest.raises(AttributeError):
            observation.tokens_used = 0
        raise OSError("owned failed mutation projection")
    if structured:
        result = bundle.client.generate_structured("Owned detached response", {
            "type":"object", "properties":{"answer":{"type":"string"}},
            "required":["answer"], "additionalProperties":False},
            max_tokens=16, accounting_attempt_observer=observer)
    else:
        result = bundle.client.generate("Owned detached response", max_tokens=16,
            accounting_attempt_observer=observer)
    assert len(observed) == 1 and observed[0] is not result
    assert result.cost == observed[0].cost and result.tokens_used == observed[0].tokens_used
    assert result.cost > 0 and bundle.client.reported_spend_usd > 0
    assert len(bundle.state["requests"]) == 1 and not bundle.client.pending_usage_reservations


@pytest.mark.slow
@pytest.mark.parametrize("structured", [False, True])
def test_observer_keeps_actual_nondefault_work_and_beneficiaries(tmp_path, sdk_clients, structured):
    bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=tmp_path/"run")
    events = []
    def observer(kind, client, identity, observation):
        events.append((kind, dict(identity)))
        with client._attempt_reservation_store._lock:
            row = dict(client._attempt_reservation_store._rows[identity["attempt_id"]])
        assert row["work_id"] == "review:explicit-original"
        assert tuple(row["beneficiaries"]) == ("owned:first", "owned:second")
        assert identity["work_id"] == row["work_id"]
    kwargs = dict(max_tokens=16, accounting_work_id="review:explicit-original",
        accounting_beneficiaries=("owned:first", "owned:second"), accounting_attempt_observer=observer)
    if structured:
        bundle.client.generate_structured("Owned original work", {
            "type":"object", "properties":{"answer":{"type":"string"}},
            "required":["answer"], "additionalProperties":False}, **kwargs)
    else:
        bundle.client.generate("Owned original work", **kwargs)
    assert [row[0] for row in events] == ["accepted", "response"]
    assert events[0][1] == events[1][1]
    assert events[0][1]["work_id"] != events[0][1]["call_id"]
