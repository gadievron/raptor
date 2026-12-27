"""Offline Responses integration through original SDK and admission owners."""
from dataclasses import replace
import json
from types import SimpleNamespace

import httpx
import pytest

pytest.importorskip("openai")

from core.audit.attempt_reservations import AttemptReservations
from core.json.utils import save_json
from core.llm import prepared_admission
from core.llm.budget_errors import LLMCallAdmissionRefused, LLMGovernorExceededError, _exception_chain
from core.llm.openai_responses import OpenAIResponsesProvider, ResponsesOutputError, make_responses_client
from core.llm.prepared_budget import quote_prepared_request
from core.llm.providers import create_provider
from core.llm.response_validation import SchemaUnknownFieldError
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)
from core.run.report_identity import fresh_identity

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")
SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}},
          "required": ["answer"], "additionalProperties": False}


def _response(text='{"answer":"captured"}', *, status="completed", usage=True, output=None):
    return {"id": "resp_offline", "object": "response", "created_at": 0,
            "model": "gpt-6-sol", "status": status, "error": None,
            "incomplete_details": None if status == "completed" else {"reason": "max_output_tokens"},
            "output": output if output is not None else [
                {"id": "msg_offline", "type": "message", "role": "assistant", "status": "completed",
                 "content": [{"type": "output_text", "text": text, "annotations": []}]}],
            "usage": {"input_tokens": 3, "output_tokens": 5, "total_tokens": 8,
                      "input_tokens_details": {"cached_tokens": 1},
                      "output_tokens_details": {"reasoning_tokens": 2}} if usage else None,
            "parallel_tool_calls": False, "store": False, "tools": [], "tool_choice": "auto"}


@pytest.fixture
def responses_clients(sdk_clients, tmp_path):
    opened = []

    def make(*, retries=1, max_calls=20, effort="high"):
        original = sdk_clients("openai", model_name="gpt-6-sol", retries=retries, max_calls=max_calls)
        client = make_responses_client(original.client.config, reasoning_effort=effort)
        provider = client.primary_provider
        opened.append(provider)
        run = tmp_path / ("run-" + str(len(opened)))
        run.mkdir()
        save_json(run / ".raptor-run.json", {"command": "audit", "status": "running",
                  "reporting_identity": fresh_identity()})
        client.bind_attempt_reservations(AttemptReservations(run, resume=False))
        original.state["transform"] = lambda unused: _response()
        return SimpleNamespace(client=client, provider=provider, state=original.state, sink=original.sink,
                               config=original.client.config)

    try:
        yield make
    finally:
        for provider in opened:
            provider.client.close()


def test_text_wire_and_reasoning_usage_are_admitted_once(responses_clients):
    b = responses_clients()
    assert b.client.config.primary_model.openai_api == "responses"
    assert b.client.config.primary_model.reasoning_effort == "high"
    result = b.client.generate("Owned text", system_prompt="Owned system")
    request, = b.state["requests"]
    body = json.loads(request.content)
    assert request.url.path == "/v1/responses"
    assert prepared_admission.WIRE_HEADER not in request.headers
    assert body == {"model": "gpt-6-sol", "input": [
        {"role": "system", "content": "Owned system"}, {"role": "user", "content": "Owned text"}],
        "max_output_tokens": 16, "store": False, "background": False, "reasoning": {"effort": "high"}}
    assert (result.tokens_used, result.input_tokens, result.output_tokens, result.thinking_tokens) == (8, 3, 3, 2)
    assert result.cache_read_tokens == 1 and result.usage_reported is True
    assert result.resolved_model == "gpt-6-sol"
    assert b.client.reported_spend_usd == pytest.approx(b.provider.total_cost)
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}
    assert b.provider.client.max_retries == 0


def test_native_structured_format_keeps_original_schema_and_usage(responses_clients):
    b = responses_clients()
    original = json.dumps(SCHEMA, sort_keys=True)
    result = b.client.generate_structured("Owned schema", SCHEMA)
    body = json.loads(b.state["requests"][0].content)
    assert result.result == {"answer": "captured"} and result.tokens_used == 8
    assert body["text"]["format"]["type"] == "json_schema"
    assert body["text"]["format"]["strict"] is True
    assert body["text"]["format"]["schema"]["required"] == ["answer"]
    assert body["text"]["format"]["schema"]["additionalProperties"] is False
    assert "tools" not in body and "response_format" not in body
    assert json.dumps(SCHEMA, sort_keys=True) == original
    assert b.client.pending_usage_reservations == []


def test_schema_failure_uses_new_original_outer_attempt_and_accounts_both(responses_clients):
    b = responses_clients(retries=2)
    b.client.config.retry_delay = 0
    preparations = []
    b.state["transform"] = lambda unused: _response('{}' if len(b.state["requests"]) == 1 else '{"answer":"valid"}')
    result = b.client.generate_structured("Owned retry", SCHEMA,
        accounting_attempt_preparation=lambda client, identity: preparations.append(dict(identity)))
    assert result.result == {"answer": "valid"}
    assert len(b.state["requests"]) == len(preparations) == 2
    assert len({x["attempt_id"] for x in preparations}) == 2
    rows = b.sink.attempt_projection()["attempts"]
    assert len(rows) == 2 and {x["event"] for x in rows} == {"attempt_failed", "call"}
    assert sum(x["cost_usd"] for x in rows) == pytest.approx(b.provider.total_cost)
    assert b.client.pending_usage_reservations == []


def test_next_sample_still_requires_governor_admission(responses_clients):
    b = responses_clients(retries=2, max_calls=1)
    b.state["transform"] = lambda unused: _response('{}')
    with pytest.raises(LLMGovernorExceededError):
        b.client.generate_structured("Owned governed retry", SCHEMA)
    assert len(b.state["requests"]) == 1 and b.client.reported_spend_usd > 0
    assert b.client._attempt_reservation_store.gap is None


@pytest.mark.parametrize("mode", ["incomplete", "refusal", "tool", "empty"])
def test_unsupported_received_output_is_billed_without_fallback(responses_clients, mode):
    b = responses_clients()
    if mode == "incomplete":
        payload = _response(status="incomplete")
    elif mode == "refusal":
        payload = _response(output=[{"id": "msg_refusal", "type": "message", "role": "assistant",
            "status": "completed", "content": [{"type": "refusal", "refusal": "offline refusal"}]}])
    elif mode == "tool":
        payload = _response(output=[{"id": "fc_offline", "type": "function_call", "name": "unrequested",
            "call_id": "call_offline", "arguments": "{}", "status": "completed"}])
    else:
        payload = _response(text="")
    b.state["transform"] = lambda unused: payload
    with pytest.raises(RuntimeError) as caught:
        b.client.generate("Unsupported response")
    assert any(isinstance(error, ResponsesOutputError) for error in _exception_chain(caught.value))
    assert len(b.state["requests"]) == 1
    assert b.provider.total_tokens == 8 and b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []


def test_unknown_response_fields_cannot_disappear_in_local_parsing(responses_clients):
    b = responses_clients()
    b.state["transform"] = lambda unused: _response('{"answer":"ok","undeclared":true}')
    with pytest.raises(RuntimeError) as caught:
        b.client.generate_structured("Closed schema", SCHEMA)
    assert any(isinstance(error, SchemaUnknownFieldError) for error in _exception_chain(caught.value))
    assert len(b.state["requests"]) == 1 and b.client.reported_spend_usd > 0


def test_missing_usage_retains_original_uncertainty_hold(responses_clients):
    b = responses_clients()
    b.state["transform"] = lambda unused: _response(usage=False)
    result = b.client.generate("Unknown usage")
    assert result.usage_reported is False and b.client.reported_spend_usd == 0
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_tokens"] > 0 and pending["reservation_usd"] > 0


def test_transport_failure_has_no_sdk_retry_or_chat_fallback(responses_clients):
    b = responses_clients()
    def fail(request):
        raise httpx.ReadTimeout("offline timeout", request=request)
    b.state["handler"] = fail
    with pytest.raises(Exception):
        b.client.generate("Transport failure", timeout_retry_cap=0)
    assert len(b.state["requests"]) == 1
    assert all(r.url.path == "/v1/responses" for r in b.state["requests"])


@pytest.mark.parametrize("option", ["stream", "tools", "previous_response_id", "store", "background", "temperature"])
def test_generation_options_are_not_silently_dropped(responses_clients, option):
    b = responses_clients()
    with pytest.raises(LLMCallAdmissionRefused):
        b.client.generate("Unsupported option", **{option: True})
    assert b.state["requests"] == []


def test_default_provider_and_other_models_are_not_adopted(responses_clients):
    b = responses_clients()
    ordinary = create_provider(b.config.primary_model)
    try:
        assert not isinstance(ordinary, OpenAIResponsesProvider)
    finally:
        ordinary.client.close()
    with pytest.raises(LLMCallAdmissionRefused, match="another route"):
        b.client.generate("No route switch", model_config=replace(b.config.primary_model, model_name="gpt-4o"))
    with pytest.raises(LLMCallAdmissionRefused, match="owned prepared"):
        b.provider.generate("No direct unowned call")
    assert b.provider.supports_tool_use() is True
    with pytest.raises(ValueError, match="conversation missing"):
        b.provider.turn([], [])
    assert b.state["requests"] == []


def test_helper_retains_cache_and_explicit_endpoint_with_dispatcher(responses_clients, monkeypatch):
    b = responses_clients()
    cached = make_responses_client(replace(b.config, enable_caching=True))
    assert cached.config.enable_caching is True and cached.providers == {}
    assert cached._prepared_admission_enabled is True
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/unused-offline-test.sock")
    explicit = make_responses_client(b.config)
    try:
        assert explicit.primary_provider.client.base_url.host == "scripted.invalid"
    finally:
        explicit.primary_provider.client.close()
    assert b.state["requests"] == []


@pytest.mark.parametrize("change", [
    {"store": True}, {"store": None}, {"background": True},
    {"previous_response_id": "resp_remote"}, {"conversation": "conv_remote"},
    {"tools": [{"type": "web_search"}]}, {"stream": True},
    {"input": [{"type": "item_reference", "id": "item_remote"}]},
    {"input": [{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.invalid"}]}]},
    {"max_output_tokens": True}, {"max_output_tokens": 0},
    {"reasoning": {"effort": "unlimited"}}, {"model": "unselected"},
])
def test_quote_refuses_server_side_work_and_unbounded_requests(responses_clients, change):
    b = responses_clients()
    body = {"model": "gpt-6-sol", "input": [{"role": "user", "content": "Owned"}],
            "max_output_tokens": 16, "store": False, "background": False, "reasoning": {"effort": "high"}, **change}
    request = httpx.Request("POST", "https://scripted.invalid/v1/responses", json=body)
    with pytest.raises(LLMCallAdmissionRefused):
        quote_prepared_request(request, b.provider)
    assert b.state["requests"] == []


def test_quote_uses_entire_body_and_output_cap_only_for_opted_provider(responses_clients):
    b = responses_clients()
    body = {"model": "gpt-6-sol", "input": [{"role": "user", "content": "Owned"}],
            "max_output_tokens": 16, "store": False, "background": False, "reasoning": {"effort": "high"}}
    request = httpx.Request("POST", "https://scripted.invalid/v1/responses", json=body)
    quote = quote_prepared_request(request, b.provider)
    assert quote.reservation_tokens == len(request.content) + 16
    original = create_provider(b.config.primary_model)
    try:
        with pytest.raises(LLMCallAdmissionRefused, match="unsupported route"):
            quote_prepared_request(request, original)
    finally:
        original.client.close()
    assert b.state["requests"] == []


def test_bounded_factory_snapshot_refuses_mutated_primary(responses_clients):
    b = responses_clients()
    b.client.config.primary_model.model_name = "gpt-4o"
    with pytest.raises(LLMCallAdmissionRefused, match="another route"):
        b.client.generate("Must refuse mutated route")
    assert b.state["requests"] == []


def test_bounded_factory_does_not_share_callers_specialized_mapping(responses_clients):
    b = responses_clients()
    assert b.client.config.specialized_models == b.config.specialized_models
    assert b.client.config.specialized_models is not b.config.specialized_models
    assert b.config.primary_model.openai_api == "chat_completions"
