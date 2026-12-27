"""Selected sampling and endpoint-specific streaming usage via real SDKs."""
from dataclasses import replace
import json

import httpx
import pytest

from core.llm.providers import create_provider
from core.llm.tests.test_openai_responses import _response
from core.llm.tests.test_openai_responses_tools import _events, native_client as native_client
from core.llm.tool_use import Message, TextBlock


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
