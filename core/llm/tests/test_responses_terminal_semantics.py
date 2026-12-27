"""Responses terminal outcomes through original SDK and tool loop."""
import json

import httpx
import pytest

from core.llm.openai_responses import ResponsesOutputError
from core.llm.tests.test_openai_responses import _response
from core.llm.tests.test_openai_responses_tools import _events, _calling, _tool, native_client as native_client
from core.llm.tool_use import Message, TextBlock, StopReason
from core.llm.tool_use.loop import ToolUseLoop


def _terminal(kind):
    response = _response("partial")
    if kind == "refusal":
        response["output"][0]["content"] = [{"type": "refusal", "refusal": "offline refusal"}]
    else:
        response["status"] = "incomplete"
        response["incomplete_details"] = {"reason": "max_output_tokens" if kind == "length" else "content_filter"}
        response["output"][0]["status"] = "incomplete"
    return response


def _reply(request, response, stream):
    if stream:
        refusal = next((block["refusal"] for item in response["output"] if item["type"] == "message"
                        for block in item["content"] if block["type"] == "refusal"), None)
        if refusal is not None:
            item = response["output"][0]
            events = [
                {"type": "response.created", "response": {**response, "status": "in_progress", "output": [], "usage": None}},
                {"type": "response.refusal.delta", "item_id": item["id"], "output_index": 0, "content_index": 0, "delta": refusal},
                {"type": "response.refusal.done", "item_id": item["id"], "output_index": 0, "content_index": 0, "refusal": refusal},
                {"type": "response.completed", "response": response},
            ]
            data = b"".join(("data: " + json.dumps(event) + "\n\n").encode() for event in events)
        else:
            data = _events(response).replace(b"response.completed", ("response." + response["status"]).encode())
        return httpx.Response(200, request=request, headers={"content-type": "text/event-stream"}, content=data)
    return response


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("kind,stop", [("length", StopReason.MAX_TOKENS), ("content-filter", StopReason.REFUSED), ("refusal", StopReason.REFUSED)])
def test_original_provider_returns_accounted_terminal_stop(native_client, stream, kind, stop):
    b = native_client
    b.state["reply"] = lambda request: _reply(request, _terminal(kind), stream)
    if stream:
        chunks = list(b.provider.turn_stream([Message("user", [TextBlock("terminal")])], [], max_retries=0))
        result = chunks[-1].final_response
        assert chunks[-1].type == "done" and chunks[-1].stop_reason is stop
    else:
        result = b.provider.turn([Message("user", [TextBlock("terminal")])], [], max_retries=0)
    assert result.stop_reason is stop
    assert result.content == ([] if kind == "refusal" else [TextBlock("partial")])
    assert result.input_tokens == 3 and result.output_tokens == 5
    assert result.cost_usd > 0 and result.cost_usd == pytest.approx(b.provider.total_cost)
    assert b.provider.total_tokens == 8 and b.provider.call_count == 1
    assert len(b.requests) == 1


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("kind,reason", [("length", "max_tokens"), ("content-filter", "refused"), ("refusal", "refused")])
def test_original_loop_preserves_terminal_reason_without_tool_dispatch(native_client, stream, kind, reason):
    b = native_client
    calls = []
    b.state["reply"] = lambda request: _reply(request, _terminal(kind), stream)
    result = ToolUseLoop(b.provider, [_tool(calls)], stream=stream, max_iterations=2, max_tokens_nudges=0).run("terminal")
    assert result.terminated_by == reason
    assert result.iterations == 1 and result.tool_calls_made == 0 and calls == []
    assert result.total_input_tokens == 3 and result.total_output_tokens == 5
    assert result.total_cost_usd == pytest.approx(b.provider.total_cost) and result.total_cost_usd > 0
    assert len(b.requests) == 1


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("kind", ["unknown-reason", "failed", "missing-usage", "truncated-function"])
def test_unknown_or_unsupported_terminal_states_remain_errors(native_client, stream, kind):
    b = native_client
    response = _terminal("length")
    if kind == "unknown-reason":
        response["incomplete_details"]["reason"] = "unknown_reason"
    elif kind == "failed":
        response["status"] = "failed"
        response["error"] = {"code": "server_error", "message": "offline failure"}
    elif kind == "missing-usage":
        response["usage"] = None
    else:
        response = _calling()
        response["status"] = "incomplete"
        response["incomplete_details"] = {"reason": "max_output_tokens"}
    b.state["reply"] = lambda request: _reply(request, response, stream)
    with pytest.raises(ResponsesOutputError):
        if stream:
            list(b.provider.turn_stream([Message("user", [TextBlock("terminal")])], [_tool([])], max_retries=0))
        else:
            b.provider.turn([Message("user", [TextBlock("terminal")])], [_tool([])], max_retries=0)
    assert len(b.requests) == 1
    if kind != "missing-usage":
        assert b.provider.total_tokens == 8
