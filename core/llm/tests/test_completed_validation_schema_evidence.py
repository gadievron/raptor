"""Completed SDK validation is schema evidence, not completion-prose metadata; UNRUN."""
import json

import httpx
import pytest
from instructor.core.exceptions import InstructorRetryException

from core.llm import client as client_module, http_pool
from core.llm.budget_errors import _exception_chain
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.tests.test_governed_structured_retry import SCHEMA


def _capture_shape_decisions(monkeypatch):
    decisions = []
    original = client_module._is_response_shape_failure

    def classify(error):
        value = original(error)
        decisions.append((error, value))
        return value
    monkeypatch.setattr(client_module, "_is_response_shape_failure", classify)
    return decisions


def _schema_totals(client):
    values = getattr(client, "_fired_schema", {}).values()
    return {"pass": sum(row["pass"] for row in values),
            "fail": sum(row["fail"] for row in values)}


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.parametrize("prose", [
    "The reviewed server sends HTTP 400 for invalid user data",
    "An empty response is an application-level outcome of this function",
    "This source branch returns empty content to its caller",
])
def test_model_prose_does_not_erase_actual_completed_sdk_schema_failure(
        sdk_clients, tmp_path, monkeypatch, kind, prose):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    b.client.config.retry_delay = 0
    decisions = _capture_shape_decisions(monkeypatch)

    def transform(response):
        payload = {"answer": prose}
        if len(b.state["requests"]) > 1:
            payload["counter_direction"] = "independent counterexample"
        if kind == "openai":
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
        else:
            for block in response["content"]:
                if block["type"] == "tool_use":
                    block["input"] = payload
                elif block["type"] == "text":
                    block["text"] = json.dumps(payload)
        return response
    b.state["transform"] = transform
    result = b.client.generate_structured("Keep strict required fields and actual schema evidence", SCHEMA,
                                         timeout_retry_cap=0)
    assert result.result == {"answer": prose, "counter_direction": "independent counterexample"}
    wrappers = [(error, value) for error, value in decisions
                if isinstance(error, InstructorRetryException)]
    assert wrappers and all(value is True for _, value in wrappers)
    assert all(error.n_attempts == 1 and error.last_completion is not None for error, _ in wrappers)
    assert all(client_module._instructor_typed_causes(error) == () for error, _ in wrappers)
    assert _schema_totals(b.client) == {"pass": 1, "fail": 1}
    assert len(b.state["requests"]) == 2
    rows = b.sink.attempt_projection()["attempts"]
    assert len(rows) == 2 and len({row["attempt_id"] for row in rows}) == 2
    assert {row["event"] for row in rows} == {"attempt_failed", "call"}
    assert all(row["billing_state"] == "reported" and row["cost_usd"] > 0 for row in rows)
    assert b.client.reported_spend_usd > result.cost > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_actual_http400_sdk_request_error_is_not_schema_failure_or_retry(
        sdk_clients, tmp_path, monkeypatch, kind):
    # Return a real HTTP status through MockTransport and the real SDK,
    # rather than forging an Instructor wrapper or class-name sentinel.
    wire = []

    def bad_request(request):
        wire.append(request)
        payload = {"error": {"type": "invalid_request_error", "message": "invalid request parameters"}}
        if kind == "anthropic":
            payload["type"] = "error"
        return httpx.Response(400, request=request, json=payload)
    transport = httpx.MockTransport(bad_request)
    monkeypatch.setattr(http_pool, "_keepalive_transport_and_mounts",
                        lambda **kwargs: (transport, {}))
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    decisions = _capture_shape_decisions(monkeypatch)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("An actual bad request is not model evidence", SCHEMA,
                                     timeout_retry_cap=0)
    import importlib
    sdk = importlib.import_module(kind)
    assert any(isinstance(error, sdk.BadRequestError) for error in _exception_chain(caught.value))
    assert len(wire) == 1
    assert decisions and all(value is False for _, value in decisions)
    assert _schema_totals(b.client) == {"pass": 0, "fail": 0}
    # No usage report is not proof of zero invoice; preserve original hold.
    assert b.client.reported_spend_usd == 0
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_usd"] > 0 and pending["reservation_tokens"] > 0


def test_genuine_contentfilter_cause_remains_blocked_not_schema_failure(sdk_clients, tmp_path):
    import openai
    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=1)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Capture actual SDK validation wrapper", SCHEMA)
    wrapper = next(error for error in _exception_chain(caught.value)
                   if isinstance(error, InstructorRetryException))
    # Explicit classifier-only causal contrast, not a claim of a provider
    # refusal wire response: captured real SDK wrapper plus real SDK cause.
    cause = openai.ContentFilterFinishReasonError()
    wrapper.__cause__ = cause
    wrapper.__context__ = None
    assert client_module._failure_disposition(wrapper) == "blocked"
    assert not client_module._is_response_shape_failure(wrapper)
    assert not client_module._is_retryable_error(wrapper)


def test_actual_empty_anthropic_provider_response_keeps_terminal_paid_boundary(
        sdk_clients, tmp_path, monkeypatch):
    b = sdk_clients("anthropic", run_dir=tmp_path / "run", retries=2)
    # Original supported no-Instructor route: one initial JSON generation,
    # retaining the original native provider's empty-content guard.
    b.provider.instructor_client = None
    decisions = _capture_shape_decisions(monkeypatch)

    def empty(response):
        response["content"] = []
        response["stop_reason"] = "end_turn"
        return response
    b.state["transform"] = empty
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Native empty content is not schema evidence", SCHEMA,
                                     timeout_retry_cap=0)
    assert any("Anthropic returned empty content" in str(error)
               for error in _exception_chain(caught.value))
    assert len(b.state["requests"]) == 1
    assert decisions and all(value is False for _, value in decisions)
    assert _schema_totals(b.client) == {"pass": 0, "fail": 0}
    row, = b.sink.attempt_projection()["attempts"]
    assert row["event"] == "attempt_failed" and row["billing_state"] == "reported"
    assert row["cost_usd"] > 0 and b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []
