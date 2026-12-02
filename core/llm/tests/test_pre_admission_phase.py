"""SOURCE ONLY: actual registered private phase and real SDK MockTransport.

No checkpoint or owner-restoration authority is supplied by these callbacks.
"""
from threading import Event, Thread

import httpx
import pytest

from core.llm.budget_errors import LLMCallAdmissionRefused, LLMBudgetExceededError
from core.llm.prepared_admission import WIRE_HEADER, prepared_attempt, admit_prepared_request
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def request_for(state):
    return httpx.Request("POST", "https://scripted.invalid/owned", headers={WIRE_HEADER:state.token})


def test_actual_registered_prephase_runs_outside_owner_and_registry_then_original_commit():
    from core.llm.prepared_admission import _registry_lock
    events=[];actual=None
    def reserve(request):
        assert not actual._lock._is_owned() and not _registry_lock.locked()
        assert not actual.admitted and not actual._issued
        events.append(("reserve", request))
    def commit(request):
        assert actual._lock._is_owned() and actual._pre_ready
        events.append(("commit", request))
    with prepared_attempt(commit,before_admit=reserve) as actual:  # noqa: F811 -- seed callback closure before context-manager binding
        request=request_for(actual)
        admit_prepared_request(request)
        assert events==[("reserve",request),("commit",request)]
        assert actual.admitted and actual._issued
        with pytest.raises(LLMCallAdmissionRefused):actual._prepare_admission(request)
        with pytest.raises(LLMCallAdmissionRefused):actual._admit_reserved(request)
    assert actual._closed.is_set() and actual._pre_request is None


@pytest.mark.parametrize("fault", ["ordinary", "budget", "admission", "cancel"])
def test_prephase_failure_burns_claim_and_preserves_original_terminal(fault):
    error={"ordinary":OSError("owned WAL refusal"),"budget":LLMBudgetExceededError("owned cap"),
           "admission":LLMCallAdmissionRefused("owned source refusal"),"cancel":KeyboardInterrupt("owned stop")}[fault]
    calls=[]
    def reserve(request):calls.append(request);raise error
    with prepared_attempt(lambda request:pytest.fail("native commit after failed reservation"),before_admit=reserve) as actual:
        request=request_for(actual)
        with pytest.raises(type(error)) as seen:admit_prepared_request(request)
        assert seen.value is error and actual._failure is error and actual._pre_issued
        assert not actual.admitted and not actual._issued
        with pytest.raises(LLMCallAdmissionRefused):actual._prepare_admission(request)
        assert calls==[request]


def test_prephase_concurrent_duplicate_close_and_wrong_request_refuse_without_double_commit():
    entered=Event();release=Event();errors=[];calls=[]
    def reserve(request):
        calls.append(request);entered.set();assert release.wait(2)
    with prepared_attempt(lambda request:pytest.fail("closed reservation committed"),before_admit=reserve) as actual:
        request=request_for(actual)
        def work():
            try:admit_prepared_request(request)
            except BaseException as error:errors.append(error)
        worker=Thread(target=work);worker.start()
        try:
            assert entered.wait(2)
            with pytest.raises(LLMCallAdmissionRefused):actual._prepare_admission(request)
            actual._close()
        finally:release.set();worker.join(2)
        assert not worker.is_alive() and len(calls)==1
        assert len(errors)==1 and isinstance(errors[0],LLMCallAdmissionRefused)
        with pytest.raises(LLMCallAdmissionRefused):actual._admit_reserved(request_for(actual))
        assert not actual.admitted


@pytest.mark.parametrize("structured", [False, True])
def test_actual_sdk_preparation_precedes_original_admission_and_wire(tmp_path,sdk_clients,structured):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,run_dir=tmp_path/"run")
    events=[]
    def prepare(client,identity):
        assert client is bundle.client and not bundle.state["requests"]
        assert not client._stats_lock._is_owned()
        assert not client._attempt_reservation_store._lock._is_owned()
        with client._attempt_reservation_store._lock:
            assert identity["attempt_id"] not in client._attempt_reservation_store._rows
        with pytest.raises(TypeError):identity["work_id"]="forged"
        events.append(("prepare",dict(identity)))
    def observe(kind,client,identity,response):events.append((kind,dict(identity)))
    kwargs=dict(max_tokens=16,accounting_attempt_preparation=prepare,accounting_attempt_observer=observe)
    if structured:
        result=bundle.client.generate_structured("Owned pre-admission",{
            "type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],
            "additionalProperties":False},**kwargs)
    else:result=bundle.client.generate("Owned pre-admission",**kwargs)
    assert result is not None and [x[0] for x in events]==["prepare","accepted","response"]
    assert events[0][1]==events[1][1]==events[2][1]
    assert len(bundle.state["requests"])==1 and bundle.client.reported_spend_usd>0


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("fault", ["ordinary", "budget", "admission", "cancel"])
def test_actual_sdk_failed_preparation_never_retries_or_enters_transport(tmp_path,sdk_clients,structured,fault):
    bundle=sdk_clients(cap=20.0,token_cap=1000000,retries=3,run_dir=tmp_path/"run")
    error={"ordinary":OSError("owned durable reservation failure"),"budget":LLMBudgetExceededError("owned budget"),
           "admission":LLMCallAdmissionRefused("owned lease"),"cancel":KeyboardInterrupt("owned cancel")}[fault]
    calls=[]
    def prepare(client,identity):calls.append(dict(identity));raise error
    expected=LLMCallAdmissionRefused if fault=="ordinary" else type(error)
    with pytest.raises(expected) as raised:
        if structured:
            bundle.client.generate_structured("Owned pre-admission failure",{
                "type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],
                "additionalProperties":False},max_tokens=16,accounting_attempt_preparation=prepare)
        else:bundle.client.generate("Owned pre-admission failure",max_tokens=16,accounting_attempt_preparation=prepare)
    if fault!="ordinary":assert raised.value is error
    assert len(calls)==1 and bundle.state["requests"]==[]
    # No positive provider/zero-billing receipt inferred from this pre-wire
    # refusal; existing actual rows/reservations remain SDK-owned accounting.


def test_actual_prephase_reentry_is_burned_before_callback():
    calls=[];actual=None
    def reserve(request):
        calls.append(request)
        with pytest.raises(LLMCallAdmissionRefused):actual._prepare_admission(request)
    with prepared_attempt(lambda request:None,before_admit=reserve) as actual:  # noqa: F811 -- seed callback closure before context-manager binding
        request=request_for(actual);admit_prepared_request(request)
        assert calls==[request] and actual.admitted


def test_actual_sdk_retry_has_distinct_preparation_receipts_and_retains_first_unknown(tmp_path,sdk_clients,monkeypatch):
    import core.llm.client as client_module
    from core.testing.module_bindings import patch_module_attribute
    patch_module_attribute(monkeypatch,client_module,"time","sleep",lambda _:None)
    bundle=sdk_clients(cap=20.0,token_cap=1000000,retries=2,run_dir=tmp_path/"run")
    events=[]
    def fail_first(request):
        if len(bundle.state["requests"])==1:raise httpx.ReadError("owned first request failure",request=request)
    bundle.state["handler"]=fail_first
    result=bundle.client.generate("Owned retry prephase",max_tokens=16,
        accounting_attempt_preparation=lambda client,identity:events.append(dict(identity)))
    assert result is not None and len(events)==2 and len(bundle.state["requests"])==2
    assert events[0]["call_id"]==events[1]["call_id"]
    assert events[0]["attempt_id"]!=events[1]["attempt_id"]
    pending=bundle.client.pending_usage_reservations
    assert len(pending)==1 and pending[0]["attempt_id"]==events[0]["attempt_id"]
    assert pending[0]["billing_state"]=="unknown" and bundle.client.reported_spend_usd>0


@pytest.mark.slow
def test_healthy_registered_prephase_wrong_request_preserves_original_ready_acceptance(tmp_path, sdk_clients):
    # Registered PRE state is the only admission owner exercised here. The SDK
    # client/store are actual inert fixtures observed for absence of effects;
    # this is not an SDK dispatch, billing receipt or runtime-owner proof.
    from copy import deepcopy
    import core.llm.prepared_admission as prepared

    bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=tmp_path / "run")
    client = bundle.client
    store = client._attempt_reservation_store

    def accounting_snapshot():
        with store._lock:
            rows = deepcopy(store._rows)
            sequence = store._sequence
        return (client._governed_calls, client.reported_spend_usd,
                deepcopy(client.pending_usage_reservations), rows, sequence)

    before = accounting_snapshot()
    prepared_requests = []
    committed_requests = []
    actual = None

    def reserve(request):
        assert request is request_a
        assert not actual._lock._is_owned()
        assert not actual._issued and not actual.admitted
        prepared_requests.append(request)

    def commit(request):
        assert request is request_a
        assert actual._lock._is_owned() and actual._pre_ready
        committed_requests.append(request)

    with prepared.prepared_attempt(commit, before_admit=reserve) as actual:  # noqa: F811 -- seed callback closure before context-manager binding
        request_a = request_for(actual)
        request_b = request_for(actual)
        assert request_b is not request_a
        with prepared._registry_lock:
            assert prepared._registry.get(actual.token) is actual
        actual._prepare_admission(request_a)
        assert actual._pre_ready and actual._pre_request is request_a
        assert actual._pre_issued and not actual._closed.is_set()

        # Discriminate request identity while every other readiness predicate
        # remains healthy. Wrong B must neither commit nor poison ready A.
        with pytest.raises(LLMCallAdmissionRefused, match="reserved admission"):
            actual._admit_reserved(request_b)
        assert not actual._closed.is_set() and actual._pre_ready
        assert actual._pre_request is request_a and actual._failure is None
        assert not actual._issued and not actual.admitted
        assert prepared_requests == [request_a] and committed_requests == []
        assert accounting_snapshot() == before and bundle.state["requests"] == []
        with prepared._registry_lock:
            assert prepared._registry.get(actual.token) is actual

        # Complete the actual already-prepared private phase with A itself.
        # Re-running the public HTTPX hook would incorrectly prepare A twice.
        actual._admit_reserved(request_a)
        assert actual.admitted and actual._issued
        assert prepared_requests == [request_a] and committed_requests == [request_a]
        for request in (request_a, request_b):
            with pytest.raises(LLMCallAdmissionRefused):
                actual._admit_reserved(request)
            with pytest.raises(LLMCallAdmissionRefused):
                actual._prepare_admission(request)
        assert not actual._closed.is_set() and actual._failure is None
        assert actual._pre_request is request_a
        assert prepared_requests == [request_a] and committed_requests == [request_a]
        assert accounting_snapshot() == before and bundle.state["requests"] == []
        with prepared._registry_lock:
            assert prepared._registry.get(actual.token) is actual

    assert actual._closed.is_set() and actual._pre_request is None
    with prepared._registry_lock:
        assert prepared._registry.get(actual.token) is not actual
    assert accounting_snapshot() == before and bundle.state["requests"] == []


@pytest.mark.slow
@pytest.mark.parametrize("terminal", [False, True])
def test_original_callback_marker_is_true_nested_and_restored_after_terminal(terminal):
    import core.llm.prepared_admission as prepared
    stop=KeyboardInterrupt("owned callback stop")
    assert not prepared._original_admission_callback_active_here()
    observations=[]
    def inner_callback(request):
        assert prepared._original_admission_callback_active_here()
        observations.append("inner")
        if terminal:raise stop
    def outer_callback(request):
        assert prepared._original_admission_callback_active_here()
        observations.append("outer")
        with prepared.prepared_attempt(inner_callback) as inner:
            if terminal:
                with pytest.raises(KeyboardInterrupt) as raised:inner._admit(request_for(inner))
                assert raised.value is stop
            else:inner._admit(request_for(inner))
        assert prepared._original_admission_callback_active_here()
        observations.append("outer-restored")
        if terminal:raise stop
    with prepared.prepared_attempt(outer_callback) as outer:
        if terminal:
            with pytest.raises(KeyboardInterrupt) as raised:outer._admit(request_for(outer))
            assert raised.value is stop
        else:outer._admit(request_for(outer))
    assert observations==["outer","inner","outer-restored"]
    assert not prepared._original_admission_callback_active_here()
