"""Benign synthetic SDK terminal responses: preserve refusal and usage."""
from dataclasses import replace
import json

import httpx
import pytest

from core.llm.structured_call import is_content_filter_error, is_refusal_error
from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tests.test_openai_responses import SCHEMA, _response
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")
PROMPT = "Summarize this benign public fixture."


def _fallback(b, surface="chat_completions"):
    primary = replace(b.provider.config, openai_api=surface)
    b.client.config.enable_fallback = True
    b.client.config.fallback_models = [replace(primary, model_name="gpt-4o-mini")]
    return primary


def _call(client, selected, structured):
    if structured:
        return client.generate_structured(PROMPT, SCHEMA, model_config=selected, timeout_retry_cap=0)
    return client.generate(PROMPT, model_config=selected, timeout_retry_cap=0)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("kind", ["refusal", "content_filter"])
@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("usage", [False, True])
def test_chat_received_refusal_is_terminal_and_retains_known_or_unknown_usage(sdk_clients, structured, kind, partial, usage):
    b = sdk_clients(retries=1, enable_caching=True)
    selected = _fallback(b)
    def transform(value):
        if json.loads(b.state["requests"][-1].content)["model"] != selected.model_name:
            return value
        message = value["choices"][0]["message"]
        if kind == "refusal":
            message["refusal"] = "offline refusal"
        value["choices"][0]["finish_reason"] = "content_filter" if kind == "content_filter" else "stop"
        if not partial:
            message["content"] = None
            message["tool_calls"] = None
        elif not structured:
            message["content"] = "partial text"
        if not usage:
            value["usage"] = None
        return value
    b.state["transform"] = transform
    try:
        with pytest.raises(Exception) as caught:
            _call(b.client, selected, structured)
        assert is_content_filter_error(caught.value) or is_refusal_error(caught.value)
        assert len(b.state["requests"]) == 1
        if usage:
            assert b.client.reported_spend_usd > 0 and b.client.pending_usage_reservations == []
            row, = b.sink.attempt_projection()["attempts"]
            assert row["event"] == "attempt_failed" and row["billing_state"] == "reported"
            assert row["cost_usd"] == pytest.approx(b.client.reported_spend_usd)
            assert b.provider.total_cost == pytest.approx(b.client.reported_spend_usd)
        else:
            assert b.client.reported_spend_usd == 0
            assert len(b.client.pending_usage_reservations) == 1
        assert b.client.cache_hits == 0
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("kind", ["refusal", "content_filter"])
def test_plain_responses_client_cannot_forward_refusal_to_its_next_model(sdk_clients, structured, kind):
    b = sdk_clients(retries=1)
    selected = _fallback(b, "responses")
    def transform(unused):
        value = _response(json.dumps({"answer": "captured"}) if structured else "complete")
        if json.loads(b.state["requests"][-1].content)["model"] == selected.model_name:
            if kind == "refusal":
                value["output"][0]["content"] = [{"type": "refusal", "refusal": "offline refusal"}]
            else:
                value["status"] = "incomplete"
                value["incomplete_details"] = {"reason": "content_filter"}
        return value
    b.state["transform"] = transform
    try:
        with pytest.raises(Exception) as caught:
            _call(b.client, selected, structured)
        assert is_content_filter_error(caught.value) or is_refusal_error(caught.value)
        assert len(b.state["requests"]) == 1
        assert b.client.reported_spend_usd > 0 and b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
def test_transport_failure_still_uses_explicit_fallback(sdk_clients, surface):
    b = sdk_clients(retries=1)
    selected = _fallback(b, surface)
    def unavailable(request):
        if json.loads(request.content)["model"] == selected.model_name:
            raise httpx.ConnectError("offline transport unavailable", request=request)
    b.state["handler"] = unavailable
    if surface == "responses":
        b.state["transform"] = lambda unused: _response("complete")
    try:
        result = _call(b.client, selected, False)
        assert result.model == "gpt-4o-mini" and len(b.state["requests"]) == 2
        assert b.client.reported_spend_usd == pytest.approx(result.cost)
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("kind", ["refusal", "content_filter"])
def test_refusal_remains_terminal_when_usage_is_untrustworthy(sdk_clients, kind):
    b = sdk_clients(retries=1)
    selected = _fallback(b)
    def transform(value):
        if json.loads(b.state["requests"][-1].content)["model"] != selected.model_name:
            return value
        value["choices"][0]["message"]["content"] = "partial text"
        if kind == "refusal":
            value["choices"][0]["message"]["refusal"] = "offline refusal"
        else:
            value["choices"][0]["finish_reason"] = "content_filter"
        value["usage"]["prompt_tokens"] = "untrustworthy"
        return value
    b.state["transform"] = transform
    try:
        with pytest.raises(Exception) as caught:
            _call(b.client, selected, False)
        assert is_content_filter_error(caught.value) or is_refusal_error(caught.value)
        assert len(b.state["requests"]) == 1
        assert b.client.reported_spend_usd == 0 and len(b.client.pending_usage_reservations) == 1
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
def test_benign_refusal_vocabulary_is_still_completed_and_cached(sdk_clients, surface):
    b = sdk_clients(retries=1, enable_caching=True)
    selected = _fallback(b, surface)
    text = "This public manual explains a content filter and refusal handling."
    def transform(value):
        if surface == "responses":
            return _response(text)
        value["choices"][0]["message"]["content"] = text
        return value
    b.state["transform"] = transform
    try:
        first = _call(b.client, selected, False)
        second = _call(b.client, selected, False)
        assert first.content == second.content == text
        assert len(b.state["requests"]) == 1 and b.client.cache_hits == 1
        assert b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)
