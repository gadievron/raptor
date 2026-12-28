"""Selected sampling and endpoint-specific streaming usage via real SDKs."""
from dataclasses import replace
import json

import httpx
import pytest

from core.llm import providers
from core.llm.providers import create_provider
from core.llm.tests.test_openai_responses import _response
from core.llm.tests.test_openai_responses_tools import _events, native_client as native_client
from core.llm.tool_use import Message, TextBlock


@pytest.fixture(autouse=True)
def owned_stream_capabilities(monkeypatch):
    monkeypatch.setattr(providers, "_STREAM_OPTIONS_UNSUPPORTED_WARNED", set())


def _chat_reply(*, streaming=False, usage=True):
    counts = {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
    common = {"id": "chat_offline", "created": 0, "model": "gpt-4o"}
    if not streaming:
        return {**common, "object": "chat.completion", "choices": [{"index": 0,
                "message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
                "usage": counts}
    chunks = [
        {**common, "object": "chat.completion.chunk", "choices": [{"index": 0,
         "delta": {"role": "assistant", "content": "done"}, "finish_reason": None}]},
        {**common, "object": "chat.completion.chunk", "choices": [{"index": 0,
         "delta": {}, "finish_reason": "stop"}]},
    ]
    if usage:
        chunks.append({**common, "object": "chat.completion.chunk", "choices": [], "usage": counts})
    return b"".join(("data: " + json.dumps(chunk) + "\n\n").encode() for chunk in chunks) + b"data: [DONE]\n\n"


def _sse(request, data):
    return httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=data)


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("model,effort,expected", [("gpt-4o", None, 0.23), ("gpt-6-sol", "none", None)])
def test_native_turn_preserves_selected_sampling_without_reasoning_temperature(native_client, surface, streaming, model, effort, expected):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name=model,
        openai_api=surface, reasoning_effort=effort, temperature=0.23))
    def respond(request):
        if surface == "responses":
            response = _response("done")
            response["model"] = model
            return _sse(request, _events(response)) if streaming else response
        return _sse(request, _chat_reply(streaming=True)) if streaming else _chat_reply()
    b.state["reply"] = respond
    try:
        if streaming:
            chunks = list(provider.turn_stream([Message("user", [TextBlock("sample")])], [], max_tokens=16, max_retries=0))
            assert "".join(chunk.text for chunk in chunks if chunk.type == "text_delta") == "done"
            assert chunks[-1].stop_reason.value == "complete"
        else:
            response = provider.turn([Message("user", [TextBlock("sample")])], [], max_tokens=16, max_retries=0)
            assert response.content == [TextBlock("done")]
        request, = b.requests
        body = json.loads(request.content)
        assert request.url.path == ("/v1/responses" if surface == "responses" else "/v1/chat/completions")
        if expected is None:
            assert "temperature" not in body
        else:
            assert body["temperature"] == expected
        assert provider.total_input_tokens == 3 and provider.total_output_tokens == 5
        assert provider.call_count == 1
    finally:
        provider.client.close()


@pytest.mark.parametrize("rejected_status", [400, 422])
@pytest.mark.parametrize("changed", ["endpoint", "credential"])
def test_stream_usage_capability_is_scoped_to_actual_connection(native_client, changed, rejected_status, caplog):
    b = native_client
    first_config = replace(b.provider.config, model_name="gpt-4o", openai_api="chat_completions", reasoning_effort=None)
    second_config = replace(first_config,
        api_base="https://other.invalid/v1" if changed == "endpoint" else first_config.api_base,
        api_key="other-offline" if changed == "credential" else first_config.api_key)
    opened = [create_provider(first_config), create_provider(second_config), create_provider(first_config)]
    def respond(request):
        body = json.loads(request.content)
        first_route = request.url.host == "native.invalid" and request.headers["authorization"] == "Bearer inert-offline"
        if first_route and "stream_options" in body:
            return httpx.Response(rejected_status, request=request, json={"error": {
                "message": "unsupported parameter: stream_options", "type": "invalid_request_error",
                "param": "stream_options", "code": "unsupported_parameter"}})
        return _sse(request, _chat_reply(streaming=True, usage="stream_options" in body))
    b.state["reply"] = respond
    try:
        for provider in opened:
            chunks = list(provider.turn_stream([Message("user", [TextBlock("sample")])], [], max_retries=1))
            assert chunks[-1].stop_reason.value == "complete"
        bodies = [json.loads(request.content) for request in b.requests]
        assert len(bodies) == 4
        assert bodies[0]["stream_options"] == {"include_usage": True}
        assert "stream_options" not in bodies[1]
        assert bodies[2]["stream_options"] == {"include_usage": True}
        assert "stream_options" not in bodies[3]
        assert opened[1].total_input_tokens == 3 and opened[1].total_output_tokens == 5
        assert sum("rejects stream_options.include_usage" in record.getMessage() for record in caplog.records) == 1
        assert all("inert-offline" not in key and "native.invalid" not in key for key in providers._STREAM_OPTIONS_UNSUPPORTED_WARNED)
    finally:
        for provider in opened:
            provider.client.close()


@pytest.mark.parametrize("status", [400, 401, 403, 422, 500])
def test_unrelated_errors_do_not_disable_stream_usage(native_client, status):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name="gpt-4o",
        openai_api="chat_completions", reasoning_effort=None))
    def respond(request):
        if len(b.requests) == 1:
            return httpx.Response(status, request=request, json={"error": {
                "message": "upstream failure while handling stream_options", "type": "api_error"}})
        return _sse(request, _chat_reply(streaming=True, usage="stream_options" in json.loads(request.content)))
    b.state["reply"] = respond
    try:
        first = list(provider.turn_stream([Message("user", [TextBlock("first")])], [], max_retries=0))
        assert first[-1].stop_reason.value == "error" and len(b.requests) == 1
        second = list(provider.turn_stream([Message("user", [TextBlock("second")])], [], max_retries=0))
        assert second[-1].stop_reason.value == "complete" and len(b.requests) == 2
        assert all(json.loads(request.content)["stream_options"] == {"include_usage": True} for request in b.requests)
        assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
        assert provider.total_input_tokens == 3 and provider.total_output_tokens == 5
    finally:
        provider.client.close()


@pytest.mark.parametrize("param,code", [
    ("model", "unsupported_parameter"), ("stream_options", "invalid_model"),
    (["stream_options"], "unsupported_parameter"), ("stream_options", ["unsupported_parameter"]),
])
def test_stream_capability_rejection_refuses_conflicting_or_malformed_metadata(param, code):
    from openai import APIStatusError
    error = APIStatusError("unsupported parameter: stream_options",
        response=httpx.Response(400, request=httpx.Request("POST", "https://native.invalid/v1")),
        body={"message": "unsupported parameter: stream_options", "param": param, "code": code})
    assert providers._stream_options_rejected(error) is False


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize("error_type", ["api_error", "authentication_error"])
@pytest.mark.parametrize("metadata", ["field", "nested_field", "message_only"])
def test_explicit_nonvalidation_sdk_error_never_learns_stream_capability(native_client, status, error_type, metadata, caplog):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name="gpt-4o",
        openai_api="chat_completions", reasoning_effort=None))
    original_message = "unsupported parameter: stream_options (original-test-error)"
    def respond(request):
        if len(b.requests) == 1:
            error = {"type": error_type, "message": original_message}
            if metadata != "message_only":
                error.update(param="stream_options.include_usage" if metadata == "nested_field" else "stream_options",
                             code="unsupported_parameter")
            return httpx.Response(status, request=request, json={"error": error})
        return _sse(request, _chat_reply(streaming=True))
    b.state["reply"] = respond
    try:
        failed = list(provider.turn_stream([Message("user", [TextBlock("first")])], [], max_retries=1))
        assert len(b.requests) == 1
        assert failed[-1].stop_reason.value == "error"
        assert original_message in caplog.text
        assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
        succeeded = list(provider.turn_stream([Message("user", [TextBlock("second")])], [], max_retries=0))
        assert succeeded[-1].stop_reason.value == "complete"
        assert len(b.requests) == 2
        assert all(json.loads(request.content)["stream_options"] == {"include_usage": True}
                   for request in b.requests)
        assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
        assert provider.total_input_tokens == 3 and provider.total_output_tokens == 5
    finally:
        provider.client.close()


@pytest.mark.parametrize("error_type", [
    "api_error", "authentication_error", "server_error", "rate_limit_error",
    "permission_error", "unrecognized_error", "", False, [], {},
])
@pytest.mark.parametrize("nested", [False, True])
def test_stream_capability_classifier_vetoes_explicit_nonvalidation_and_malformed_types(error_type, nested):
    from openai import APIStatusError
    body = {"type": error_type, "message": "unsupported parameter: stream_options",
            "param": "stream_options", "code": "unsupported_parameter"}
    error = APIStatusError(body["message"], response=httpx.Response(400,
        request=httpx.Request("POST", "https://native.invalid/v1")),
        body={"error": body} if nested else body)
    assert providers._stream_options_rejected(error) is False


@pytest.mark.parametrize("error_type", [None, "invalid_request_error", "validation_error"])
@pytest.mark.parametrize("metadata", [True, False])
def test_stream_capability_classifier_retains_validation_and_untyped_legacy_rejections(error_type, metadata):
    from openai import APIStatusError
    body = {"message": "unsupported parameter: stream_options"}
    if error_type is not None:
        body["type"] = error_type
    if metadata:
        body.update(param="stream_options.include_usage", code="unsupported_parameter")
    error = APIStatusError(body["message"], response=httpx.Response(422,
        request=httpx.Request("POST", "https://native.invalid/v1")), body=body)
    assert providers._stream_options_rejected(error) is True


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize("shape", [
    "string_error_with_debug", "null_error_with_debug", "array_error",
    "outer_type_string", "outer_type_null", "outer_type_nested_validation", "oversized_validation",
    "malformed_json_debug",
])
def test_sdk_error_envelopes_cannot_learn_from_diagnostics_or_nonvalidation_metadata(native_client, status, shape, caplog):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name="gpt-4o",
        openai_api="chat_completions", reasoning_effort=None))
    phrase = "unsupported parameter: stream_options"
    validation = {"type": "invalid_request_error", "message": phrase,
                  "param": "stream_options", "code": "unsupported_parameter"}
    bodies = {
        "string_error_with_debug": {"error": "authentication failed", "debug": phrase},
        "null_error_with_debug": {"error": None, "debug": phrase},
        "array_error": [{"type": "authentication_error", "message": phrase}],
        "outer_type_string": {"type": "api_error", "error": phrase},
        "outer_type_null": {"type": "authentication_error", "error": None, "message": phrase},
        "outer_type_nested_validation": {"type": "api_error", "error": validation},
        "oversized_validation": {"error": validation, "padding": "x" * 65536},
    }
    def respond(request):
        if len(b.requests) == 1:
            if shape == "malformed_json_debug":
                return httpx.Response(status, request=request,
                    text='{"error": "authentication failed", "debug": "' + phrase + '"')
            return httpx.Response(status, request=request, json=bodies[shape])
        return _sse(request, _chat_reply(streaming=True))
    b.state["reply"] = respond
    try:
        failed = list(provider.turn_stream([Message("user", [TextBlock("first")])], [], max_retries=1))
        assert len(b.requests) == 1
        assert failed[-1].stop_reason.value == "error"
        # From RAPTOR's own line: httpx may log the status too, or be silenced.
        warned = [record.getMessage() for record in caplog.records
                  if "OpenAICompatibleProvider.turn_stream" in record.getMessage()]
        assert len(warned) == 1 and warned[0].count(f"Error code: {status}") == 1
        assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
        good = list(provider.turn_stream([Message("user", [TextBlock("second")])], [], max_retries=0))
        assert good[-1].stop_reason.value == "complete" and len(b.requests) == 2
        assert all(json.loads(request.content)["stream_options"] == {"include_usage": True}
                   for request in b.requests)
        assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
    finally:
        provider.client.close()


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize("shape", ["plain_text", "json_string", "json_error_string"])
def test_sdk_legacy_error_text_still_learns_only_from_actual_error_value(native_client, status, shape):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name="gpt-4o",
        openai_api="chat_completions", reasoning_effort=None))
    phrase = "unsupported parameter: stream_options"
    def respond(request):
        if "stream_options" in json.loads(request.content):
            if shape == "plain_text":
                return httpx.Response(status, request=request, text=phrase)
            return httpx.Response(status, request=request,
                json={"error": phrase} if shape == "json_error_string" else phrase)
        return _sse(request, _chat_reply(streaming=True, usage=False))
    b.state["reply"] = respond
    try:
        chunks = list(provider.turn_stream([Message("user", [TextBlock("sample")])], [], max_retries=1))
        assert chunks[-1].stop_reason.value == "complete" and len(b.requests) == 2
        assert "stream_options" in json.loads(b.requests[0].content)
        assert "stream_options" not in json.loads(b.requests[1].content)
        assert len(providers._STREAM_OPTIONS_UNSUPPORTED_WARNED) == 1
    finally:
        provider.client.close()


@pytest.mark.parametrize("message,expected", [
    ("create() got an unexpected keyword argument 'stream_options'", True),
    ("create() got an unexpected keyword argument 'temperature'", False),
    ("unsupported parameter: stream_options", False),
    ("unexpected keyword argument 'model': stream_options appeared in debug text", False),
])
def test_old_sdk_type_error_classification_stays_field_specific(message, expected):
    assert providers._stream_options_rejected(TypeError(message)) is expected


def test_unread_status_response_is_not_a_legacy_message_fallback():
    from openai import APIStatusError
    response = httpx.Response(400, request=httpx.Request("POST", "https://native.invalid/v1"),
                              stream=httpx.ByteStream(b"unread"))
    try:
        error = APIStatusError("unsupported parameter: stream_options", response=response, body=None)
        assert providers._stream_options_rejected(error) is False
    finally:
        response.close()


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize("message,expected", [
    ("unsupported parameter: stream_options.other", False),
    ("unsupported parameter: stream_options.include_usage.other", False),
    ("unsupported parameter: stream_options@debug", False),
    ("unsupported parameter: stream_options[other]", False),
    ("unsupported parameter: stream_options_extra", False),
    ("unsupported parameter: 'stream_options'.", True),
    ("unsupported parameter: stream_options.include_usage", True),
    ("stream_options.include_usage is not supported", True),
])
def test_sdk_legacy_field_tokens_are_exact(native_client, status, message, expected):
    b = native_client
    provider = create_provider(replace(b.provider.config, model_name="gpt-4o",
        openai_api="chat_completions", reasoning_effort=None))
    def respond(request):
        if len(b.requests) == 1:
            return httpx.Response(status, request=request,
                json={"error": {"type": "invalid_request_error", "message": message}})
        return _sse(request, _chat_reply(streaming=True,
            usage="stream_options" in json.loads(request.content)))
    b.state["reply"] = respond
    try:
        chunks = list(provider.turn_stream([Message("user", [TextBlock("first")])], [], max_retries=1))
        if expected:
            assert chunks[-1].stop_reason.value == "complete" and len(b.requests) == 2
            assert "stream_options" in json.loads(b.requests[0].content)
            assert "stream_options" not in json.loads(b.requests[1].content)
            assert len(providers._STREAM_OPTIONS_UNSUPPORTED_WARNED) == 1
        else:
            assert chunks[-1].stop_reason.value == "error" and len(b.requests) == 1
            assert providers._STREAM_OPTIONS_UNSUPPORTED_WARNED == set()
            next_chunks = list(provider.turn_stream([Message("user", [TextBlock("second")])], [], max_retries=0))
            assert next_chunks[-1].stop_reason.value == "complete" and len(b.requests) == 2
            assert all(json.loads(request.content)["stream_options"] == {"include_usage": True}
                       for request in b.requests)
    finally:
        provider.client.close()
