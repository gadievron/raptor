"""Real SDK/Instructor completion prose is not transport authority; UNRUN."""
import json

import httpx
import pytest
from instructor.core.exceptions import InstructorRetryException

from core.llm import prepared_budget
from core.llm.client import is_timeout_error
from core.llm.budget_errors import _exception_chain
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.tests.test_governed_structured_retry import SCHEMA


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.parametrize("prose", [
    "err != nil (e.g., network timeout after partial write)",
    "A connection timeout is a property of the reviewed function, not this call",
    "HTTP 401 authentication failure and HTTP 429 rate limit exceeded per_day",
    "error_max_budget_usd and credit balance is too low",
    "content filter blocked the unsafe target payload",

])
def test_completed_validation_failure_with_timeout_prose_retries_with_new_owner(
        sdk_clients, tmp_path, monkeypatch, kind, prose):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    b.client.config.retry_delay = 0
    wrappers = []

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
    quotes, preparations, admissions = [], [], []
    original_quote = prepared_budget.quote_prepared_request

    def quote(*args, **kwargs):
        result = original_quote(*args, **kwargs)
        quotes.append((args[0], result))
        return result
    monkeypatch.setattr(prepared_budget, "quote_prepared_request", quote)

    def prepare(client, identity):
        assert client is b.client
        preparations.append(dict(identity))

    def admit():
        admissions.append(object())
        return True

    def observe(stage, client, identity, response):
        # Capture the genuine SDK wrapper at the classification seam below,
        # not a synthetic exception or a forged completion object.
        assert client is b.client

    import core.llm.client as client_module
    original_classifier = client_module.is_timeout_error

    def classify(error):
        if isinstance(error, InstructorRetryException):
            wrappers.append(error)
        return original_classifier(error)
    monkeypatch.setattr(client_module, "is_timeout_error", classify)
    result = b.client.generate_structured("Review source with strict required fields", SCHEMA,
        timeout_retry_cap=0, accounting_work_id="review:completion-prose",
        accounting_attempt_preparation=prepare, accounting_attempt_admission=admit,
        accounting_attempt_observer=observe)
    assert result.result == {"answer": prose, "counter_direction": "independent counterexample"}
    assert wrappers and all(error.last_completion is not None for error in wrappers)
    assert all(not original_classifier(error) for error in wrappers)
    assert all(client_module._failure_disposition(error) == "fatal" for error in wrappers)
    assert all(not client_module._is_auth_error(error) for error in wrappers)
    assert all(not client_module._is_quota_error(error) for error in wrappers)
    assert all(not client_module._is_daily_quota_error(error) for error in wrappers)
    assert all(not client_module._is_retryable_error(error) for error in wrappers)
    assert all(client_module._is_response_shape_failure(error) for error in wrappers)
    assert not b.client._daily_quota_exhausted
    assert len(b.state["requests"]) == len(quotes) == len(preparations) == len(admissions) == 2
    assert quotes[0][0] is not quotes[1][0]
    assert len({row["attempt_id"] for row in preparations}) == 2
    assert len({row["call_id"] for row in preparations}) == 1
    rows = b.sink.attempt_projection()["attempts"]
    assert len(rows) == 2
    assert {row["event"] for row in rows} == {"attempt_failed", "call"}
    assert all(row["billing_state"] == "reported" and row["cost_usd"] > 0 for row in rows)
    assert {row["attempt_id"] for row in rows} == {row["attempt_id"] for row in preparations}
    assert b.client.reported_spend_usd > result.cost > 0
    assert b.provider.total_cost == pytest.approx(b.client.reported_spend_usd)
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}
    for request in b.state["requests"]:
        body = json.loads(request.content)
        tool = body["tools"][0]
        schema = tool["function"]["parameters"] if kind == "openai" else tool["input_schema"]
        assert "counter_direction" in schema["required"]


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_real_transport_timeout_still_stops_at_zero_cap_and_retains_unknown_hold(
        sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    b.client.config.retry_delay = 0

    def timeout(request):
        raise httpx.ReadTimeout("actual transport deadline", request=request)
    b.state["handler"] = timeout
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Real timeout never buys a second wire", SCHEMA,
                                     timeout_retry_cap=0)
    chain = tuple(_exception_chain(caught.value))
    assert any(isinstance(error, httpx.TimeoutException) for error in chain)
    wrappers = [error for error in chain if isinstance(error, InstructorRetryException)]
    assert wrappers and all(is_timeout_error(error) for error in wrappers)
    assert len(b.state["requests"]) == 1
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_usd"] > 0 and pending["reservation_tokens"] > 0
    assert b.client.reported_spend_usd == 0


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.parametrize("boundary", ["timeout", "quota", "auth", "budget", "admission"])
def test_genuine_instructor_wrapper_preserves_real_typed_causal_boundary(
        sdk_clients, tmp_path, kind, boundary):
    from core.llm import client as client_module
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    import importlib

    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=1)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Obtain original SDK missing-field wrapper", SCHEMA,
                                     timeout_retry_cap=0)
    wrapper = next(error for error in _exception_chain(caught.value)
                   if isinstance(error, InstructorRetryException))
    assert wrapper.last_completion is not None
    request = b.state["requests"][0]
    sdk = importlib.import_module(kind)
    if boundary == "timeout":
        cause = httpx.ReadTimeout("real causal timeout", request=request)
    elif boundary == "quota":
        cause = sdk.RateLimitError("rate limit exceeded", response=httpx.Response(429, request=request),
                                   body={"error": {"message": "rate limit exceeded"}})
    elif boundary == "auth":
        cause = sdk.AuthenticationError("authentication failed", response=httpx.Response(401, request=request),
                                        body={"error": {"message": "authentication failed"}})
    elif boundary == "budget":
        cause = LLMBudgetExceededError("original call budget stop")
    else:
        cause = LLMCallAdmissionRefused("original owner retired")
    wrapper.__cause__ = cause
    wrapper.__context__ = None
    wanted = {"timeout": "timeout", "quota": "quota", "auth": "auth",
              "budget": "budget", "admission": "fatal"}[boundary]
    assert client_module._failure_disposition(wrapper) == wanted
    assert client_module.is_timeout_error(wrapper) is (boundary == "timeout")
    assert client_module._is_quota_error(wrapper) is (boundary == "quota")
    assert client_module._is_auth_error(wrapper) is (boundary == "auth")
    assert client_module._is_retryable_error(wrapper) is (boundary in {"timeout", "quota"})
    assert len(b.state["requests"]) == 1


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_unreported_completed_sample_keeps_original_unknown_invoice_hold(
        sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=1, usage="missing")
    with pytest.raises(Exception):
        b.client.generate_structured("Unknown invoice never becomes free", SCHEMA,
                                     timeout_retry_cap=0)
    assert len(b.state["requests"]) == 1
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_usd"] > 0 and pending["reservation_tokens"] > 0
    assert b.client.reported_spend_usd == 0


@pytest.mark.parametrize("boundary", ["content-filter", "length-finish"])
def test_genuine_sdk_content_filter_cause_is_preserved_without_openai_base_widening(
        sdk_clients, tmp_path, boundary):
    import openai
    from core.llm import client as client_module

    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=1)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Capture original missing-field Instructor wrapper", SCHEMA,
                                     timeout_retry_cap=0)
    wrapper = next(error for error in _exception_chain(caught.value)
                   if isinstance(error, InstructorRetryException))
    assert wrapper.last_completion is not None
    # Explicit classifier-only causal contrast: the wrapper really came from
    # the original SDK/Instructor MockTransport route, and the cause is the
    # real SDK type. This does not claim an actual provider refusal response.
    if boundary == "content-filter":
        cause = openai.ContentFilterFinishReasonError()
    else:
        cause = openai.LengthFinishReasonError(completion=wrapper.last_completion)
    wrapper.__cause__ = cause
    wrapper.__context__ = None
    if boundary == "content-filter":
        assert client_module._instructor_typed_causes(wrapper) == (cause,)
        assert client_module._failure_disposition(wrapper) == "blocked"
        assert not client_module._is_response_shape_failure(wrapper)
    else:
        # APIError's sibling LengthFinishReasonError carries a completion.
        # Admitting all OpenAIError would re-open completion-text authority.
        assert client_module._instructor_typed_causes(wrapper) == ()
        assert client_module._failure_disposition(wrapper) == "fatal"
        assert client_module._is_response_shape_failure(wrapper)
    assert not client_module.is_timeout_error(wrapper)
    assert not client_module._is_retryable_error(wrapper)
    assert len(b.state["requests"]) == 1
