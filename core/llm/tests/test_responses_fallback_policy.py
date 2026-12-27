"""Explicit Responses fallback policy through original prepared SDK calls."""
from dataclasses import replace
import json

import httpx
import pytest

from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tests.test_openai_responses import SCHEMA, _response
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)
from core.llm.tests.test_responses_wrapper_parity import (
    wrapper_clients as wrapper_clients, responses_clients as responses_clients,
)

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


def _call(client, structured, **kwargs):
    if structured:
        return client.generate_structured("public fallback policy", SCHEMA, timeout_retry_cap=0, **kwargs)
    return client.generate("public fallback policy", timeout_retry_cap=0, **kwargs)


def _fail_primary(state, name):
    def handler(request):
        if json.loads(request.content)["model"] == name:
            raise httpx.ConnectError("offline primary unavailable", request=request)
    state["handler"] = handler


@pytest.mark.parametrize("structured", [False, True])
def test_factory_explicit_responses_fallback_uses_original_admission_and_cache(wrapper_clients, structured):
    b, make = wrapper_clients
    secondary = replace(b.config.primary_model, model_name="gpt-4o-mini", openai_api="responses")
    client = make(config=replace(b.config, enable_caching=True, enable_fallback=True, fallback_models=[secondary]))
    _fail_primary(b.state, client.config.primary_model.model_name)
    first = _call(client, structured)
    assert first.model == secondary.model_name and len(b.state["requests"]) == 2
    pending = client.pending_usage_reservations
    cached = _call(client, structured)
    assert cached.model == secondary.model_name and cached.cost == 0
    assert len(b.state["requests"]) == 2 and client.pending_usage_reservations == pending
    assert {json.loads(r.content)["model"] for r in b.state["requests"]} == {client.config.primary_model.model_name, secondary.model_name}
    assert client.reported_spend_usd == pytest.approx(first.cost)


@pytest.mark.parametrize("structured", [False, True])
def test_factory_rejects_mutated_fallback_policy_before_cached_result(wrapper_clients, structured):
    b, make = wrapper_clients
    client = make(caching=True)
    _call(client, structured)
    client.config.enable_fallback = not client.config.enable_fallback
    with pytest.raises(LLMCallAdmissionRefused, match="policy"):
        _call(client, structured)
    assert len(b.state["requests"]) == 1


def test_factory_rejects_same_name_fallback_instead_of_silently_skipping(wrapper_clients):
    b, make = wrapper_clients
    secondary = replace(b.config.primary_model, openai_api="responses", api_base="https://alternate.invalid/v1")
    with pytest.raises(ValueError, match="distinct model names"):
        make(config=replace(b.config, enable_fallback=True, fallback_models=[secondary]))
    assert b.state["requests"] == []


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
@pytest.mark.parametrize("structured", [False, True])
def test_fallback_exclusion_is_not_bypassed_by_authenticated_cache(sdk_clients, surface, structured):
    b = sdk_clients(enable_caching=True, retries=1)
    primary = replace(b.provider.config, openai_api=surface)
    secondary = replace(primary, model_name="gpt-4o-mini")
    b.client.config.enable_fallback = True
    b.client.config.fallback_models = [secondary]
    if surface == "responses":
        b.state["transform"] = lambda unused: _response()
    _fail_primary(b.state, primary.model_name)
    try:
        result = _call(b.client, structured, model_config=primary)
        assert result.model == secondary.model_name and len(b.state["requests"]) == 2
        with pytest.raises(Exception):
            _call(b.client, structured, model_config=primary, exclude_fallback_to={secondary.model_name})
        assert len(b.state["requests"]) == 3
        assert json.loads(b.state["requests"][-1].content)["model"] == primary.model_name
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("terminal", ["refusal", "content_filter"])
def test_factory_does_not_send_refused_input_to_another_model(wrapper_clients, structured, terminal):
    from core.llm.structured_call import is_content_filter_error, is_refusal_error
    b, make = wrapper_clients
    secondary = replace(b.config.primary_model, model_name="gpt-4o-mini", openai_api="responses")
    client = make(config=replace(b.config, enable_fallback=True, fallback_models=[secondary]))
    def refused(unused):
        value = _response()
        if terminal == "refusal":
            value["output"][0]["content"] = [{"type": "refusal", "refusal": "not returned to caller"}]
        else:
            value["status"] = "incomplete"
            value["incomplete_details"] = {"reason": "content_filter"}
        return value
    b.state["transform"] = refused
    with pytest.raises(Exception) as caught:
        _call(client, structured)
    assert len(b.state["requests"]) == 1
    assert is_content_filter_error(caught.value) or is_refusal_error(caught.value)
    assert client.reported_spend_usd > 0 and client.pending_usage_reservations == []
    row, = b.sink.attempt_projection()["attempts"]
    assert row["event"] == "attempt_failed" and row["billing_state"] == "reported"
    assert row["cost_usd"] == pytest.approx(client.reported_spend_usd)


@pytest.mark.parametrize("structured", [False, True])
def test_original_client_preserves_phase_terminal_auth_error_without_fallback(sdk_clients, monkeypatch, structured):
    from core.llm.client import LLMAuthPersistentError
    b = sdk_clients(retries=1)
    b.client.config.enable_fallback = True
    b.client.config.fallback_models = [replace(b.provider.config, model_name="gpt-4o-mini")]
    error = LLMAuthPersistentError("offline-public-phase", "persistent phase auth refusal")
    def refused(*args, **kwargs):
        raise error
    monkeypatch.setattr(b.provider, "generate_structured" if structured else "generate", refused)
    try:
        with pytest.raises(LLMAuthPersistentError) as caught:
            _call(b.client, structured)
        assert caught.value is error and b.state["requests"] == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True])
def test_mutating_caller_exclusions_after_key_creation_cannot_admit_excluded_fallback(sdk_clients, monkeypatch, structured):
    b = sdk_clients(enable_caching=True, retries=1)
    primary = replace(b.provider.config, openai_api="responses")
    secondary = replace(primary, model_name="gpt-4o-mini")
    b.client.config.enable_fallback = True
    b.client.config.fallback_models = [secondary]
    b.state["transform"] = lambda unused: _response()
    _fail_primary(b.state, primary.model_name)
    exclusions = {secondary.model_name}
    name = "_get_structured_cache_key" if structured else "_get_cache_key"
    original = getattr(b.client, name)
    def key_then_mutate(*args, **kwargs):
        key = original(*args, **kwargs)
        exclusions.clear()
        return key
    monkeypatch.setattr(b.client, name, key_then_mutate)
    try:
        with pytest.raises(Exception):
            _call(b.client, structured, model_config=primary, exclude_fallback_to=exclusions)
        assert len(b.state["requests"]) == 1
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True])
def test_factory_executes_captured_fallback_order_despite_temporary_live_reordering(wrapper_clients, monkeypatch, structured):
    b, make = wrapper_clients
    first = replace(b.config.primary_model, model_name="gpt-4o-mini", openai_api="responses")
    second = replace(first, model_name="gpt-4.1-mini")
    client = make(config=replace(b.config, enable_fallback=True, fallback_models=[first, second]))
    _fail_primary(b.state, client.config.primary_model.model_name)
    name = "_get_structured_cache_key" if structured else "_get_cache_key"
    key = getattr(client, name)
    def key_then_reorder(*args, **kwargs):
        value = key(*args, **kwargs)
        client.config.fallback_models.reverse()
        return value
    provider = client._get_provider
    def restore_before_provider(model):
        client.config.fallback_models[:] = [first, second]
        return provider(model)
    monkeypatch.setattr(client, name, key_then_reorder)
    monkeypatch.setattr(client, "_get_provider", restore_before_provider)
    result = _call(client, structured)
    assert result.model == first.model_name and len(b.state["requests"]) == 2
