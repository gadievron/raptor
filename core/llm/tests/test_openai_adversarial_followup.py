"""Additional actual-SDK controls; no live provider or operator resources."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import threading
import json

import httpx
import pytest

from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)
from core.llm.tests.test_openai_responses import responses_clients as responses_clients, _response, SCHEMA
from core.llm.tests.test_openai_responses_tools import native_client as native_client, _events
from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tool_use import Message, TextBlock
from core.llm.budget_errors import LLMBudgetExceededError


@pytest.mark.usefixtures("_sdk_main_metadata")
@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("change", [
    {"input_tokens": True}, {"input_tokens": 3.5}, {"total_tokens": 7},
    {"input_tokens_details": {"cached_tokens": 4}},
    {"output_tokens_details": {"reasoning_tokens": 6}},
    {"output_tokens": -1, "total_tokens": 2},
])
def test_malformed_received_usage_retains_admitted_unknown_hold(responses_clients, structured, change):
    b = responses_clients()
    payload = _response()
    payload["usage"].update(change)
    b.state["transform"] = lambda unused: payload
    if structured:
        result = b.client.generate_structured("Untrusted usage", SCHEMA)
    else:
        result = b.client.generate("Untrusted usage")
    assert result.usage_reported is False and b.client.reported_spend_usd == 0
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_tokens"] > 0 and pending["reservation_usd"] > 0
    assert len(b.state["requests"]) == 1


def test_concurrent_same_settings_construct_one_actual_provider(sdk_clients, monkeypatch):
    from core.llm import client as owner
    b = sdk_clients()
    selected = replace(b.provider.config, api_base="https://alternate.invalid/v1")
    original = owner.create_provider
    created = []
    def construct(config):
        provider = original(config)
        created.append(provider)
        return provider
    monkeypatch.setattr(owner, "create_provider", construct)
    barrier = threading.Barrier(2)
    def get():
        barrier.wait(timeout=2)
        return b.client._get_provider(selected)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(get)
            second = pool.submit(get)
            left, right = first.result(timeout=3), second.result(timeout=3)
        assert left is right and created == [left]
        assert left.client.base_url.host == "alternate.invalid"
        assert len(b.client.providers) == 2 and b.state["requests"] == []
    finally:
        _close_alternates(b)


def test_native_concurrent_calls_book_each_received_usage_once(native_client):
    b = native_client
    barrier = threading.Barrier(2)
    def reply(request):
        barrier.wait(timeout=2)
        return _response("done")
    b.state["reply"] = reply
    def generate(text):
        return b.provider.turn([Message("user", [TextBlock(text)])], [])
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(generate, "First")
        second = pool.submit(generate, "Second")
        left, right = first.result(timeout=3), second.result(timeout=3)
    assert left.content == right.content == [TextBlock("done")]
    assert left.input_tokens == right.input_tokens == 3
    assert left.output_tokens == right.output_tokens == 5
    assert b.provider.total_tokens == 16 and b.provider.call_count == 2
    assert b.provider.total_cost == pytest.approx(left.cost_usd + right.cost_usd)
    assert len(b.requests) == 2


@pytest.mark.parametrize("surface", ["responses", "chat_completions"])
@pytest.mark.parametrize("interrupt_type", [KeyboardInterrupt, SystemExit, LLMBudgetExceededError])
def test_original_stream_interrupt_is_not_masked_by_cleanup_error(native_client, surface, interrupt_type):
    b = native_client
    closed = []
    provider = b.provider
    if surface == "chat_completions":
        from core.llm.providers import create_provider
        provider = create_provider(replace(b.provider.config, openai_api="chat_completions", reasoning_effort="none"))
    original = interrupt_type("owned original stream interruption")
    class InterruptedStream(httpx.SyncByteStream):
        def __iter__(self):
            if surface == "responses":
                yield _events(_response(output=[]), no_final=True)
            else:
                chunk = {"id": "chat-owned", "object": "chat.completion.chunk", "created": 0,
                         "model": "gpt-6-sol", "choices": [{"index": 0,
                         "delta": {"role": "assistant", "content": "start"}, "finish_reason": None}]}
                yield ("data: " + json.dumps(chunk) + "\n\n").encode()
            raise original
        def close(self):
            closed.append(True)
            raise RuntimeError("owned ordinary cleanup error")
    b.state["reply"] = lambda request: httpx.Response(200, request=request,
        headers={"content-type": "text/event-stream"}, stream=InterruptedStream())
    try:
        stream = provider.turn_stream([Message("user", [TextBlock("Text")])], [])
        assert next(stream).type == ("response_started" if surface == "responses" else "text_delta")
        with pytest.raises(interrupt_type, match="original stream interruption") as caught:
            next(stream)
        assert caught.value is original
        assert closed == [True] and len(b.requests) == 1
    finally:
        if provider is not b.provider:
            provider.client.close()


def test_stream_failure_classification_uses_original_objects_not_message_text():
    from core.llm.providers import _protected_stream_failure
    assert _protected_stream_failure(RuntimeError("KeyboardInterrupt in untrusted text")) is None
    original = KeyboardInterrupt("owned original")
    class ShadowContext(RuntimeError):
        @property
        def __context__(self):
            raise AssertionError("must not invoke subclass context property")
    wrapper = ShadowContext("ordinary cleanup")
    BaseException.__dict__["__context__"].__set__(wrapper, original)
    wrapper.__suppress_context__ = True
    assert _protected_stream_failure(wrapper) is original


def test_stream_failure_classification_is_cycle_safe():
    from core.llm.providers import _protected_stream_failure
    ordinary = RuntimeError("ordinary")
    ordinary.__context__ = ordinary
    assert _protected_stream_failure(ordinary) is None


@pytest.mark.parametrize("kind", ["admission", "schema", "json", "validation"])
def test_stream_budget_recovery_respects_original_shape_and_admission_barriers(kind):
    from core.llm.providers import _protected_stream_failure
    from core.llm.budget_errors import LLMCallAdmissionRefused, is_budget_exceeded_error
    from core.llm.response_validation import SchemaUnknownFieldError
    from pydantic import BaseModel, ValidationError
    if kind == "admission":
        barrier = LLMCallAdmissionRefused("local call")
    elif kind == "schema":
        barrier = SchemaUnknownFieldError("unknown field")
    elif kind == "json":
        barrier = json.JSONDecodeError("invalid", "", 0)
    else:
        class Payload(BaseModel):
            value: int
        with pytest.raises(ValidationError) as caught:
            Payload.model_validate({"value": "not an integer"})
        barrier = caught.value
    barrier.__cause__ = LLMBudgetExceededError("stale budget")
    wrapper = RuntimeError("ordinary cleanup")
    wrapper.__cause__ = barrier
    assert is_budget_exceeded_error(wrapper) is False
    assert _protected_stream_failure(wrapper) is None


def test_stream_budget_recovery_does_not_promote_suppressed_context():
    from core.llm.providers import _protected_stream_failure
    from core.llm.budget_errors import is_budget_exceeded_error
    wrapper = RuntimeError("ordinary cleanup")
    wrapper.__context__ = LLMBudgetExceededError("suppressed stale budget")
    wrapper.__suppress_context__ = True
    assert is_budget_exceeded_error(wrapper) is False
    assert _protected_stream_failure(wrapper) is None
