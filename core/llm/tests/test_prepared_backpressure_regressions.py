"""Prepared backpressure retains headroom, task lifetime and call credits."""
from concurrent.futures import ThreadPoolExecutor
from threading import Condition, Event
from time import monotonic

import httpx
import pytest

from core.llm.budget_errors import LLMCallAdmissionRefused, LLMGovernorExceededError
from core.llm.prepared_budget import quote_prepared_request
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.tests.test_prepared_budget_backpressure import _client


@pytest.mark.parametrize("estimate", [0.1, 1.5, 21.0])
def test_explicit_headroom_includes_active_quotes(estimate):
    client = _client()
    assert client.is_budget_exhausted(estimated_cost=estimate)
    assert not client.is_budget_exhausted()
    assert not client.is_budget_exhausted(estimated_cost=0.0)


def test_legacy_and_settled_probes_keep_their_contract():
    client = _client(spent=48.95, pending=0.0, active=0.0)
    assert client.is_budget_exhausted()
    assert not client.is_budget_exhausted(estimated_cost=0.0)
    client._prepared_admission_enabled = False
    assert client.is_budget_exhausted(estimated_cost=0.1)
    client.config.enable_cost_tracking = False
    assert not client.is_budget_exhausted(estimated_cost=100.0)


def _blocked_pair(bundle, resource):
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "captured"}],
               "max_tokens": 16, "temperature": 0.7}
    request = httpx.Request("POST", "https://scripted.invalid/v1/chat/completions", json=payload)
    quote = quote_prepared_request(request, bundle.provider)
    if resource == "tokens":
        bundle.client.config.max_tokens_per_scan = quote.reservation_tokens + 5
    else:
        bundle.client.config.max_cost_per_scan = quote.reservation_usd * 1.5
    entered, release, waiting = Event(), Event(), Event()

    class ObservedCondition(Condition):
        def wait(self, timeout=None):
            waiting.set()
            return super().wait(timeout)

    bundle.client._prepared_budget_capacity = ObservedCondition(bundle.client._stats_lock)

    def block_first(request):
        if len(bundle.state["requests"]) == 1:
            entered.set()
            assert release.wait(5)

    bundle.state["handler"] = block_first
    return entered, release, waiting


@pytest.mark.parametrize("resource", ["usd", "tokens"])
def test_cancelled_waiter_exits_before_active_call_settles(sdk_clients, resource):
    bundle = sdk_clients()
    entered, release, waiting = _blocked_pair(bundle, resource)
    valid = Event()
    valid.set()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(bundle.client.generate, "captured")
        second = None
        try:
            assert entered.wait(2)
            second = pool.submit(bundle.client.generate, "separate",
                                 accounting_attempt_validity=valid.is_set)
            assert waiting.wait(2)
            valid.clear()
            with pytest.raises(LLMCallAdmissionRefused, match="validity"):
                second.result(timeout=1)
            assert not first.done()
            assert len(bundle.state["requests"]) == 1
            assert bundle.client._governed_calls == 1
        finally:
            release.set()
            first.result(timeout=3)
            if second is not None:
                try:
                    second.result(timeout=3)
                except LLMCallAdmissionRefused:
                    pass


def test_permanent_token_refusal_does_not_consume_call_credit(sdk_clients):
    bundle = sdk_clients(max_calls=2)
    entered, release, waiting = _blocked_pair(bundle, "tokens")
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(bundle.client.generate, "captured")
        second = None
        try:
            assert entered.wait(2)
            second = pool.submit(bundle.client.generate, "separate")
            assert waiting.wait(2)
        finally:
            release.set()
            first.result(timeout=3)
        with pytest.raises(LLMGovernorExceededError):
            second.result(timeout=3)
    assert len(bundle.state["requests"]) == 1
    assert bundle.client._governed_calls == 1
    bundle.client.config.max_tokens_per_scan = 10000
    bundle.client.generate("smaller next attempt")
    assert len(bundle.state["requests"]) == 2
    assert bundle.client._governed_calls == 2
    with pytest.raises(LLMGovernorExceededError):
        bundle.client.generate("past the call cap")
    assert len(bundle.state["requests"]) == 2


def test_waiting_deadline_refusal_does_not_consume_call_credit(sdk_clients):
    bundle = sdk_clients(max_calls=2)
    entered, release, waiting = _blocked_pair(bundle, "usd")
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(bundle.client.generate, "captured")
        second = None
        try:
            assert entered.wait(2)
            bundle.client.bind_run_deadline(monotonic() + 0.2)
            second = pool.submit(bundle.client.generate, "separate")
            assert waiting.wait(2)
            with pytest.raises(LLMGovernorExceededError, match="deadline"):
                second.result(timeout=1)
            assert bundle.client._governed_calls == 1
            assert len(bundle.state["requests"]) == 1
        finally:
            release.set()
            first.result(timeout=3)
            if second is not None:
                try:
                    second.result(timeout=3)
                except LLMGovernorExceededError:
                    pass


def test_capacity_poll_does_not_consume_a_governor_call():
    client = _client(spent=0.0, pending=0.0, active=0.0)
    client.config.max_calls_per_scan = 1
    client._governed_calls = 0
    client._check_governor(count_call=False)
    client._check_governor(count_call=False)
    assert client._governed_calls == 0
    client._check_governor()
    assert client._governed_calls == 1
    with pytest.raises(LLMGovernorExceededError):
        client._check_governor(count_call=False)
    assert client._governed_calls == 1


def test_waiter_validity_callback_runs_without_the_accounting_lock(sdk_clients):
    bundle = sdk_clients()
    entered, release, waiting = _blocked_pair(bundle, "usd")
    valid = Event()
    valid.set()
    def validity():
        assert not bundle.client._stats_lock._is_owned()
        return valid.is_set()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(bundle.client.generate, "captured")
        second = None
        try:
            assert entered.wait(2)
            second = pool.submit(bundle.client.generate, "separate",
                                 accounting_attempt_validity=validity)
            assert waiting.wait(2)
            valid.clear()
            with pytest.raises(LLMCallAdmissionRefused, match="validity"):
                second.result(timeout=1)
        finally:
            release.set()
            first.result(timeout=3)
            if second is not None:
                try:
                    second.result(timeout=3)
                except LLMCallAdmissionRefused:
                    pass


def test_permanent_governor_refuses_before_quote_preparation(sdk_clients, monkeypatch):
    import core.llm.prepared_budget as prepared_budget
    bundle = sdk_clients(max_calls=1)
    bundle.client._governed_calls = 1
    def forbidden_quote(*args, **kwargs):
        pytest.fail("an exhausted call governor must refuse before preparing a quote")
    monkeypatch.setattr(prepared_budget, "quote_prepared_request", forbidden_quote)
    with pytest.raises(LLMGovernorExceededError, match="call limit"):
        bundle.client.generate("past the call cap")
    assert bundle.client._governed_calls == 1
    assert bundle.state["requests"] == []


@pytest.mark.parametrize("fallbacks, stopped", [([], False), (["stand-in:3b"], False),
                                                (["some-model:cloud"], True)])
def test_a_small_cap_does_not_stop_a_run_that_costs_nothing(monkeypatch, fallbacks, stopped):
    from core.llm.config import LLMConfig, ModelConfig
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    client = _client(spent=0.0, pending=0.0, active=0.0)
    client._budget_reserve = 0.0
    client.config = LLMConfig(
        primary_model=ModelConfig(provider="ollama", model_name="stand-in:7b"),
        fallback_models=[ModelConfig(provider="ollama", model_name=name) for name in fallbacks],
        specialized_models={}, max_cost_per_scan=0.01, enable_cost_tracking=True)
    assert client.is_budget_exhausted() is stopped
    # Another request, with its own estimate, is still measured against the cap.
    assert client.is_budget_exhausted(estimated_cost=0.02)
