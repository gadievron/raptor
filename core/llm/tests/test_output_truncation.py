"""Original SDK controls for output truncation."""
from dataclasses import replace
from core.llm.budget_errors import _exception_chain
from core.llm.openai_responses import ResponsesOutputError
from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tests.test_openai_responses import SCHEMA, _response
import pytest
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)
pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


def _limit_response(surface, text, usage=True):
    def respond(value):
        if surface == "responses":
            value = _response(text, status="incomplete", usage=usage)
        else:
            value["choices"][0]["finish_reason"] = "length"
            value["choices"][0]["message"]["content"] = text
            if not usage:
                value["usage"] = None
            else:
                value["usage"]["completion_tokens_details"] = {"reasoning_tokens": 3 if not text else 1}
        return value
    return respond


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
@pytest.mark.parametrize("usage", [True, False])
def test_reasoning_only_limit_is_typed_and_retains_usage_or_unknown_hold(sdk_clients, surface, usage):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1)
    selected = replace(b.provider.config, openai_api=surface, reasoning_effort="low")
    b.state["transform"] = _limit_response(surface, "", usage)
    try:
        with pytest.raises(RuntimeError) as caught:
            b.client.generate("Count beyond the output ceiling", model_config=selected)
        assert any(getattr(e, "llm_truncation", False) is True for e in _exception_chain(caught.value))
        assert len(b.state["requests"]) == 1
        if usage:
            assert b.client.reported_spend_usd > 0 and b.client.pending_usage_reservations == []
            row, = b.sink.attempt_projection()["attempts"]
            assert row["event"] == "attempt_failed" and row["billing_state"] == "reported"
            assert row["cost_usd"] == pytest.approx(b.client.reported_spend_usd)
        else:
            assert b.client.reported_spend_usd == 0
            assert len(b.client.pending_usage_reservations) == 1
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
def test_partial_limit_is_not_returned_or_cached_as_success(sdk_clients, surface):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1, enable_caching=True)
    selected = replace(b.provider.config, openai_api=surface, reasoning_effort="low")
    b.state["transform"] = _limit_response(surface, "partial")
    try:
        for _ in range(2):
            with pytest.raises(RuntimeError) as caught:
                b.client.generate("An incomplete answer", model_config=selected)
            assert any(getattr(e, "llm_truncation", False) is True for e in _exception_chain(caught.value))
        assert len(b.state["requests"]) == 2 and b.client.cache_hits == 0
        assert b.client.reported_spend_usd > 0 and b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("text", ["", '{"answer":"par'])
def test_responses_schema_limit_preserves_error_family_and_typed_marker(sdk_clients, text):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1)
    selected = replace(b.provider.config, openai_api="responses", reasoning_effort="low")
    b.state["transform"] = _limit_response("responses", text)
    try:
        with pytest.raises(RuntimeError) as caught:
            b.client.generate_structured("Incomplete schema", SCHEMA, model_config=selected)
        errors = list(_exception_chain(caught.value))
        assert any(isinstance(e, ResponsesOutputError) for e in errors)
        assert any(getattr(e, "llm_truncation", False) is True for e in errors)
        assert len(b.state["requests"]) == 1 and b.client.pending_usage_reservations == []
        assert b.client.reported_spend_usd > 0
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("mode", ["missing_details", "unknown_reason", "failed", "provider_error", "content_filter"])
def test_other_responses_failures_do_not_gain_truncation_authority(sdk_clients, mode):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1)
    selected = replace(b.provider.config, openai_api="responses", reasoning_effort="low")
    reply = _response(status="incomplete")
    if mode == "missing_details":
        reply["incomplete_details"] = None
    elif mode == "unknown_reason":
        reply["incomplete_details"] = {"reason": "unknown"}
    elif mode == "failed":
        reply["status"] = "failed"
    elif mode == "provider_error":
        reply["error"] = {"code": "server_error", "message": "offline upstream error"}
    else:
        reply["incomplete_details"] = {"reason": "content_filter"}
    b.state["transform"] = lambda unused: reply
    try:
        with pytest.raises(RuntimeError) as caught:
            b.client.generate("Non-limit error", model_config=selected)
        assert not any(getattr(e, "llm_truncation", False) is True for e in _exception_chain(caught.value))
        assert len(b.state["requests"]) == 1 and b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)
