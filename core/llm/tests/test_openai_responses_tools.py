"""Native Responses tool turns through the actual SDK and original loop."""
from dataclasses import replace
import json
from types import SimpleNamespace

import httpx
import pytest

pytest.importorskip("openai")

from core.llm import http_pool
from core.llm.config import ModelConfig
from core.llm.openai_responses import ResponsesOutputError
from core.llm.providers import create_provider
from core.llm.tests.test_openai_responses import _response
from core.llm.tool_use import Message, TextBlock, ToolCall, ToolDef, ToolResult
from core.llm.tool_use.loop import ToolUseLoop


@pytest.fixture
def native_client(monkeypatch):
    monkeypatch.delenv("RAPTOR_LLM_SOCKET", raising=False)
    requests = []
    state = {"reply": lambda request: _response('done')}
    def respond(request):
        requests.append(request)
        response = state["reply"](request)
        if isinstance(response, httpx.Response):
            return response
        return httpx.Response(200, request=request, json=response)
    monkeypatch.setattr(http_pool, "_keepalive_transport_and_mounts",
                        lambda **kwargs: (httpx.MockTransport(respond), {}))
    config = ModelConfig(provider="openai", model_name="gpt-6-sol", api_key="inert-offline",
                         api_base="https://native.invalid/v1", openai_api="responses", reasoning_effort="high")
    provider = create_provider(config)
    try:
        yield SimpleNamespace(provider=provider, requests=requests, state=state)
    finally:
        provider.client.close()


def _tool(calls):
    return ToolDef("echo", "Echo a value", {"type": "object", "properties": {"x": {"type": "string"}},
                                         "required": ["x"], "additionalProperties": False},
                   lambda args: calls.append(args) or args["x"])


def _calling(*, arguments='{"x":"hello"}', encrypted="opaque-provider-data", name="echo"):
    return _response(output=[
        {"id": "rs_native", "type": "reasoning", "summary": [], "encrypted_content": encrypted},
        {"id": "fc_native", "type": "function_call", "status": "completed", "call_id": "call_native",
         "name": name, "arguments": arguments}])


def test_original_loop_replays_reasoning_and_dispatches_native_function_once(native_client):
    b = native_client
    calls = []
    b.state["reply"] = lambda request: _calling() if len(b.requests) == 1 else _response("done")
    out = ToolUseLoop(b.provider, [_tool(calls)], max_iterations=3, max_tokens_per_turn=16).run("Echo hello")
    assert out.final_text == "done" and out.terminated_by == "complete"
    assert out.tool_calls_made == 1 and calls == [{"x": "hello"}]
    assert len(b.requests) == 2
    first, second = [json.loads(r.content) for r in b.requests]
    assert first["tools"][0]["type"] == "function" and first["tools"][0]["strict"] is False
    assert first["reasoning"] == {"effort": "high"}
    assert all(body["store"] is False and body["background"] is False for body in (first, second))
    assert second["input"][1]["encrypted_content"] == "opaque-provider-data"
    assert second["input"][2]["call_id"] == "call_native"
    wrapped = next(block.content for message in out.messages for block in message.content
                   if isinstance(block, ToolResult))
    assert wrapped.startswith("<untrusted-") and '\nhello\n</untrusted-' in wrapped
    assert second["input"][3] == {"type": "function_call_output", "call_id": "call_native", "output": wrapped}
    assert b.provider.total_tokens == 16
    assert all(r.url.path == "/v1/responses" for r in b.requests)


@pytest.mark.parametrize("arguments", ['{', 'null', '[1]'])
def test_invalid_native_arguments_are_never_dispatched(native_client, arguments):
    b = native_client
    calls = []
    b.state["reply"] = lambda request: _calling(arguments=arguments) if len(b.requests) == 1 else _response("done")
    out = ToolUseLoop(b.provider, [_tool(calls)], max_iterations=3).run("Echo")
    assert calls == [] and out.final_text == "done"
    result = json.loads(b.requests[1].content)["input"][-1]
    assert result["type"] == "function_call_output" and result["call_id"] == "call_native"


@pytest.mark.parametrize("change", ["missing-reasoning", "unknown-tool", "duplicate-call", "incomplete", "no-usage"])
def test_unsupported_native_output_never_dispatches_or_falls_back(native_client, change):
    b = native_client
    calls = []
    response = _calling()
    if change == "missing-reasoning":
        response["output"][0]["encrypted_content"] = None
    elif change == "unknown-tool":
        response["output"][1]["name"] = "unregistered"
    elif change == "duplicate-call":
        response["output"].append(dict(response["output"][1]))
    elif change == "incomplete":
        response["status"] = "incomplete"
    else:
        response["usage"] = None
    b.state["reply"] = lambda request: response
    with pytest.raises(ResponsesOutputError):
        ToolUseLoop(b.provider, [_tool(calls)]).run("Echo")
    assert calls == [] and len(b.requests) == 1
    assert b.requests[0].url.path == "/v1/responses"
    if change != "no-usage":
        assert b.provider.total_tokens == 8


def test_native_continuation_is_bound_to_route_and_visible_content(native_client):
    b = native_client
    calls = []
    tool = _tool(calls)
    b.state["reply"] = lambda request: _calling()
    response = b.provider.turn([Message("user", [TextBlock("Echo")])], [tool])
    message = Message("assistant", list(response.content), response.provider_continuation)
    result = Message("user", [ToolResult("call_native", "hello")])
    with pytest.raises(ValueError, match="route or content"):
        b.provider.turn([replace(message, content=[ToolCall("call_native", "echo", {"x": "changed"})]), result], [tool])
    continuation = replace(response.provider_continuation, route="foreign")
    with pytest.raises(ValueError, match="route or content"):
        b.provider.turn([replace(message, provider_continuation=continuation), result], [tool])
    assert len(b.requests) == 1
    assert "opaque-provider-data" not in repr(message)


@pytest.mark.parametrize("history", [
    [Message("user", [ToolResult("orphan", "x")])],
    [Message("assistant", [ToolCall("pending", "echo", {})])],
    [Message("assistant", [ToolResult("wrong-role", "x")])],
])
def test_invalid_native_history_refuses_before_transport(native_client, history):
    with pytest.raises(ValueError):
        native_client.provider.turn(history, [_tool([])])
    assert native_client.requests == []


def _events(response, *, mismatch=False, no_final=False):
    events = [{"type": "response.created", "response": {**response, "status": "in_progress", "output": [], "usage": None}}]
    for index, item in enumerate(response["output"]):
        if item["type"] == "function_call":
            events += [
                {"type": "response.output_item.added", "output_index": index, "item": {**item, "arguments": ""}},
                {"type": "response.function_call_arguments.delta", "item_id": item["id"], "output_index": index, "delta": item["arguments"]},
                {"type": "response.function_call_arguments.done", "item_id": item["id"], "output_index": index, "arguments": item["arguments"]}]
        elif item["type"] == "message":
            for block_index, block in enumerate(item["content"]):
                events.append({"type": "response.output_text.delta", "item_id": item["id"], "output_index": index,
                               "content_index": block_index, "delta": "different" if mismatch else block["text"], "logprobs": []})
    if not no_final:
        events.append({"type": "response.completed", "response": response})
    return b"".join(("event: " + item["type"] + "\ndata: " + json.dumps({**item, "sequence_number": index}) + "\n\n").encode()
                    for index, item in enumerate(events))


def test_original_streaming_loop_preserves_native_tool_and_reasoning(native_client):
    b = native_client
    calls = []
    def respond(request):
        response = _calling() if len(b.requests) == 1 else _response("done")
        return httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=_events(response))
    b.state["reply"] = respond
    out = ToolUseLoop(b.provider, [_tool(calls)], stream=True, max_iterations=3).run("Echo")
    assert out.final_text == "done" and out.terminated_by == "complete"
    assert calls == [{"x": "hello"}] and out.tool_calls_made == 1
    assert len(b.requests) == 2 and b.provider.total_tokens == 16
    second = json.loads(b.requests[1].content)
    assert second["stream"] is True
    assert second["input"][1]["encrypted_content"] == "opaque-provider-data"
    assert second["input"][-1]["type"] == "function_call_output"


def test_stream_after_creation_without_final_is_not_retried(native_client):
    b = native_client
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"},
        content=_events(_response(output=[]), no_final=True))
    with pytest.raises(ResponsesOutputError, match="without final") as caught:
        ToolUseLoop(b.provider, [], stream=True).run("Text")
    assert len(b.requests) == 1 and caught.value._llm_usage_reported is False


def test_stream_final_text_mismatch_is_billed_and_never_accepted(native_client):
    b = native_client
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"},
        content=_events(_response("actual"), mismatch=True))
    with pytest.raises(ResponsesOutputError, match="does not match") as caught:
        ToolUseLoop(b.provider, [], stream=True).run("Text")
    assert caught.value.billed_tokens_total == 8 and b.provider.total_tokens == 8
    assert len(b.requests) == 1


def test_stream_invalid_arguments_never_run_handler(native_client):
    b = native_client
    calls = []
    def respond(request):
        response = _calling(arguments='null') if len(b.requests) == 1 else _response("done")
        return httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=_events(response))
    b.state["reply"] = respond
    out = ToolUseLoop(b.provider, [_tool(calls)], stream=True, max_iterations=3).run("Echo")
    assert calls == [] and out.final_text == "done" and len(b.requests) == 2


def test_caller_closing_native_stream_closes_original_transport(native_client):
    b = native_client
    closed = []
    class OwnedStream(httpx.SyncByteStream):
        def __iter__(self):
            yield _events(_response("text"))
        def close(self):
            closed.append(True)
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, stream=OwnedStream())
    stream = b.provider.turn_stream([Message("user", [TextBlock("Text")])], [])
    assert next(stream).type == "response_started"
    stream.close()
    assert closed == [True] and len(b.requests) == 1


def test_original_dispatcher_sdk_worker_route_preserves_admission_hooks(monkeypatch, tmp_path):
    from core.llm.dispatcher import client as dispatcher
    from core.llm.prepared_admission import admit_prepared_request
    from core.llm.prepared_budget import quote_prepared_request
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", str(tmp_path / "owned-unused.sock"))
    monkeypatch.setenv("RAPTOR_LLM_TOKEN_RENEW", "0")
    monkeypatch.setattr(dispatcher, "_get_or_read_token", lambda: "inert-owned-worker-token")
    requests = []
    def respond(request):
        requests.append(request)
        return httpx.Response(200, request=request, json=_response("worker result"))
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kwargs: httpx.MockTransport(respond))
    config = ModelConfig(provider="openai", model_name="gpt-6-sol", openai_api="responses", reasoning_effort="high")
    provider = create_provider(config)
    try:
        assert provider.client.base_url == "http://_/openai/v1/"
        assert admit_prepared_request in provider.client._client.event_hooks["request"]
        result = provider.turn([Message("user", [TextBlock("Text")])], [], max_tokens=16)
        assert result.content == [TextBlock("worker result")]
        request, = requests
        assert request.url.path == "/openai/v1/responses"
        assert request.headers["X-Raptor-Token"] == "inert-owned-worker-token"
        body = {"model": "gpt-6-sol", "input": [{"role": "user", "content": "Text"}],
                "max_output_tokens": 16, "store": False, "background": False, "reasoning": {"effort": "high"}}
        quote = quote_prepared_request(httpx.Request("POST", "http://_/openai/v1/responses", json=body), provider)
        assert quote.reservation_tokens >= 16 and quote.reservation_usd > 0
    finally:
        provider.client.close()


def test_resolved_native_history_survives_removing_current_tool(native_client):
    b = native_client
    b.state["reply"] = lambda request: _calling() if len(b.requests) == 1 else _response("done")
    initial = Message("user", [TextBlock("Echo")])
    first = b.provider.turn([initial], [_tool([])])
    history = [initial, Message("assistant", list(first.content), first.provider_continuation),
               Message("user", [ToolResult("call_native", "hello")])]
    result = b.provider.turn(history, [])
    assert result.content == [TextBlock("done")]
    assert "tools" not in json.loads(b.requests[1].content)
    assert json.loads(b.requests[1].content)["input"][1]["encrypted_content"] == "opaque-provider-data"


def test_native_continuation_distinguishes_bound_dispatcher_clients(monkeypatch, tmp_path):
    from core.llm.dispatcher import client as dispatcher
    monkeypatch.setenv("RAPTOR_LLM_TOKEN_RENEW", "0")
    token = ["inert-worker-one"]
    monkeypatch.setattr(dispatcher, "_get_or_read_token", lambda: token[0])
    requests = []
    def respond(request):
        requests.append(request)
        return httpx.Response(200, request=request, json=_response("done"))
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kwargs: httpx.MockTransport(respond))
    config = ModelConfig(provider="openai", model_name="gpt-6-sol", openai_api="responses")
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", str(tmp_path / "first.sock"))
    first = create_provider(config)
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", str(tmp_path / "second.sock"))
    token[0] = "inert-worker-two"
    second = create_provider(config)
    try:
        assert first.client.base_url == second.client.base_url
        initial = Message("user", [TextBlock("Text")])
        response = first.turn([initial], [])
        history = [initial, Message("assistant", list(response.content), response.provider_continuation),
                   Message("user", [TextBlock("Continue")])]
        with pytest.raises(ValueError, match="route or content"):
            second.turn(history, [])
        assert len(requests) == 1
    finally:
        first.client.close()
        second.client.close()


def test_stream_close_failure_retains_already_reported_usage(native_client):
    b = native_client
    class FailingClose(httpx.SyncByteStream):
        def __iter__(self):
            yield _events(_response("done"))
        def close(self):
            raise RuntimeError("synthetic owned cleanup failure")
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, stream=FailingClose())
    with pytest.raises(RuntimeError, match="owned cleanup") as caught:
        ToolUseLoop(b.provider, [], stream=True).run("Text")
    assert caught.value.billed_tokens_total == 8 and caught.value._llm_usage_reported is True
    assert b.provider.total_tokens == 8 and len(b.requests) == 1


@pytest.mark.parametrize("field,value", [("item_id", "wrong-item"), ("output_index", 7)])
def test_stream_text_identity_must_match_final(native_client, field, value):
    b = native_client
    body = _events(_response("same text"))
    old = '"' + field + '": ' + ('"msg_offline"' if field == "item_id" else '0')
    body = body.replace(old.encode(), ('"' + field + '": ' + json.dumps(value)).encode())
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=body)
    with pytest.raises(ResponsesOutputError, match="does not match"):
        ToolUseLoop(b.provider, [], stream=True).run("Text")
    assert len(b.requests) == 1 and b.provider.total_tokens == 8


def test_stream_aggregate_bound_covers_argument_and_text_bytes(native_client, monkeypatch):
    from core.llm import openai_responses_turns as turns
    b = native_client
    response = _calling(arguments=json.dumps({"x": "x" * 130}))
    response["output"].extend(_response("y" * 130)["output"])
    monkeypatch.setattr(turns, "_LIMIT", 240)
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=_events(response))
    with pytest.raises(ResponsesOutputError, match="native data exceeds"):
        ToolUseLoop(b.provider, [_tool([])], stream=True).run("Text")
    assert len(b.requests) == 1


def test_native_reasoning_contributes_once_to_context_estimate(native_client):
    b = native_client
    b.state["reply"] = lambda request: _calling()
    result = b.provider.turn([Message("user", [TextBlock("Echo")])], [_tool([])])
    message = Message("assistant", list(result.content), result.provider_continuation)
    loop = ToolUseLoop(b.provider, [_tool([])])
    assert result.provider_continuation.reasoning_tokens == 2
    assert loop._estimate_message_tokens(message) == loop._estimate_message_tokens(replace(message, provider_continuation=None)) + 2
    assert loop._estimate_request_tokens([message]) - loop._estimate_request_tokens([]) == loop._estimate_message_tokens(message)
    assert result.output_tokens == 5 and b.provider.total_tokens == 8
    invalid = replace(message.provider_continuation, reasoning_tokens=-1)
    with pytest.raises(ValueError, match="reasoning token estimate"):
        loop._estimate_message_tokens(replace(message, provider_continuation=invalid))


def test_stream_preserves_same_reported_reasoning_context_metadata(native_client):
    b = native_client
    b.state["reply"] = lambda request: httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=_events(_calling()))
    chunks = list(b.provider.turn_stream([Message("user", [TextBlock("Echo")])], [_tool([])]))
    final = chunks[-1].final_response
    assert final.provider_continuation.reasoning_tokens == 2
    assert final.output_tokens == 5 and b.provider.total_tokens == 8


def test_chat_refuses_to_silently_discard_native_continuation(native_client):
    b = native_client
    first = b.provider.turn([Message("user", [TextBlock("Text")])], [])
    chat = create_provider(replace(b.provider.config, openai_api="chat_completions", reasoning_effort="none"))
    try:
        history = [Message("assistant", list(first.content), first.provider_continuation), Message("user", [TextBlock("Continue")])]
        with pytest.raises(ValueError, match="continuation cannot be converted"):
            chat.turn(history, [])
        assert len(b.requests) == 1
    finally:
        chat.client.close()


def test_reasoning_tool_call_without_replayable_reasoning_refuses(native_client):
    b = native_client
    response = _calling()
    response["output"] = response["output"][1:]
    b.state["reply"] = lambda request: response
    calls = []
    with pytest.raises(ResponsesOutputError, match="reasoning continuation unavailable"):
        ToolUseLoop(b.provider, [_tool(calls)]).run("Echo")
    assert calls == [] and b.provider.total_tokens == 8 and len(b.requests) == 1
