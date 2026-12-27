"""Stateless native function turns for the existing tool-use loop.

The loop owns its original per-turn/run limits. This API does not masquerade
as LLMClient's prepared text/schema admission protocol, nor weaken it.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from typing import TYPE_CHECKING

from core.json.bounded import loads_bounded
from .openai_responses import ResponsesOutputError
from .tool_use.types import (
    Message, ProviderContinuation, StopReason, TextBlock, ToolCall, ToolResult,
    TurnResponse,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from .openai_responses import OpenAIResponsesProvider
    from .tool_use.types import CacheControl, ToolDef

_LIMIT = 8 * 1024 * 1024


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(content) -> str:
    return hashlib.sha256(_json([asdict(block) for block in content]).encode()).hexdigest()


def _route(provider: OpenAIResponsesProvider) -> str:
    # Opaque binding, never a credential in history or diagnostic output.
    return hashlib.sha256(_json({
        "api": "openai.responses", "model": provider.config.model_name,
        "endpoint": str(provider.client.base_url), "key": provider.client.api_key,
        "dispatcher": getattr(provider.client._client, "_raptor_dispatcher_route_namespace", None),
        "effort": provider._responses_effort,
    }).encode()).hexdigest()


def _decode_output(items, names):
    if not isinstance(items, list):
        raise ResponsesOutputError("invalid Responses output items")
    content = []
    seen = set()
    for item in items:
        kind = item.get("type") if isinstance(item, dict) else None
        if kind == "reasoning":
            if (not isinstance(item.get("encrypted_content"), str)
                    or not item["encrypted_content"]):
                raise ResponsesOutputError("reasoning continuation unavailable")
        elif kind == "message":
            if item.get("role") != "assistant" or item.get("status") != "completed":
                raise ResponsesOutputError("unsupported assistant output state")
            for block in item.get("content", []):
                if block.get("type") != "output_text" or type(block.get("text")) is not str:
                    raise ResponsesOutputError("unsupported assistant output content")
                content.append(TextBlock(block["text"]))
        elif kind == "function_call":
            call_id = item.get("call_id")
            if (type(call_id) is not str or not call_id or call_id in seen
                    or item.get("name") not in names
                    or type(item.get("arguments")) is not str
                    or item.get("status") not in (None, "completed")):
                raise ResponsesOutputError("invalid native function call")
            seen.add(call_id)
            invalid = False
            try:
                arguments = loads_bounded(item["arguments"], max_bytes=_LIMIT)
                if not isinstance(arguments, dict):
                    raise ValueError("function arguments must be an object")
            except (ValueError, TypeError):
                arguments, invalid = {}, True
            content.append(ToolCall(call_id, item["name"], arguments, invalid))
        else:
            raise ResponsesOutputError("unsupported Responses native output")
    return content


def _inputs(provider, messages, tools):
    inputs = []
    pending = set()
    seen = set()
    for message in messages:
        if message.role not in ("user", "assistant"):
            raise ValueError("unsupported conversation role")
        continuation = message.provider_continuation
        if continuation is not None:
            if (message.role != "assistant" or continuation.route != _route(provider)
                    or continuation.content_sha256 != _digest(message.content)):
                raise ValueError("native continuation does not match route or content")
            items = loads_bounded(continuation.items_json, max_bytes=_LIMIT)
            historical_names = {block.name for block in message.content if isinstance(block, ToolCall)}
            if _decode_output(items, historical_names) != message.content:
                raise ValueError("native continuation content mismatch")
            inputs.extend(items)
        else:
            for block in message.content:
                if isinstance(block, TextBlock):
                    inputs.append({"role": message.role, "content": block.text})
                elif isinstance(block, ToolCall) and message.role == "assistant":
                    inputs.append({"type": "function_call", "call_id": block.id,
                                   "name": block.name, "arguments": _json(block.input)})
                elif isinstance(block, ToolResult) and message.role == "user":
                    inputs.append({"type": "function_call_output", "call_id": block.tool_use_id,
                                   "output": block.content})
                else:
                    raise ValueError("invalid conversation content for role")
        calls = [b for b in message.content if isinstance(b, ToolCall)]
        results = [b for b in message.content if isinstance(b, ToolResult)]
        if calls:
            if pending or any(b.id in seen or not b.id for b in calls):
                raise ValueError("duplicate or unresolved function call")
            ids = {b.id for b in calls}
            if len(ids) != len(calls):
                raise ValueError("duplicate function call")
            pending.update(ids)
            seen.update(ids)
        if results:
            for result in results:
                if result.tool_use_id not in pending:
                    raise ValueError("unmatched or duplicate function result")
                pending.remove(result.tool_use_id)
        elif pending and not calls:
            raise ValueError("function results missing")
    if pending:
        raise ValueError("function results missing")
    return inputs


def _options(provider: OpenAIResponsesProvider, messages: Sequence[Message], tools: Sequence[ToolDef], *,
         system: str | None = None, max_tokens: int = 4096,
         cache_control: CacheControl | None = None, max_retries: int = 0,
         backoff_factor: float = 2.0, **kwargs):
    """One native turn, with the original ToolUseLoop as retry/budget owner.

    Received reasoning items stay opaque in history; no server-side stored
    response identifiers, retrieval tools or remote references are admitted.
    """
    if kwargs or max_retries != 0:
        raise ValueError("unsupported Responses turn option")
    if type(max_tokens) is not int or max_tokens <= 0:
        raise ValueError("positive output ceiling required")
    if type(system) not in (str, type(None)):
        raise ValueError("system must be text")
    names = [tool.name for tool in tools]
    if len(set(names)) != len(names) or any(type(n) is not str or not n for n in names):
        raise ValueError("unique function names required")
    inputs = _inputs(provider, messages, tools)
    if system:
        inputs.insert(0, {"role": "system", "content": system})
    if not inputs:
        raise ValueError("conversation missing")
    options = dict(model=provider.config.model_name, input=inputs,
                   max_output_tokens=max_tokens, store=False, background=False,
                   include=["reasoning.encrypted_content"])
    options.update(provider._temperature_kwargs(provider.config.temperature))
    if tools:
        options["tools"] = [{"type": "function", "name": t.name, "description": t.description,
                             "parameters": t.input_schema, "strict": False} for t in tools]
    if provider._responses_effort is not None:
        options["reasoning"] = {"effort": provider._responses_effort}
    return options


def _terminal_text(items, *, incomplete):
    """Retain received text, never executable calls, from a terminal turn."""
    content = []
    for item in items:
        if item.get("type") == "reasoning":
            # A terminal turn has no replayable function continuation.
            continue
        if (item.get("type") != "message" or item.get("role") != "assistant"
                or item.get("status") not in (("completed", "incomplete") if incomplete else ("completed",))
                or not isinstance(item.get("content"), list)):
            raise ResponsesOutputError("unsupported terminal Responses output")
        for block in item["content"]:
            if not isinstance(block, dict):
                raise ResponsesOutputError("unsupported terminal Responses content")
            if block.get("type") == "output_text" and type(block.get("text")) is str:
                content.append(TextBlock(block["text"]))
            elif block.get("type") == "refusal" and type(block.get("refusal")) is str:
                continue
            else:
                raise ResponsesOutputError("unsupported terminal Responses content")
    return content


def _finish(provider, response, tools, started):
    usage, cost, _ = provider._received(response, started)
    try:
        if not usage.reported:
            raise ResponsesOutputError("native turn usage unavailable")
        items = [item.model_dump(mode="json", exclude_none=True) for item in response.output]
        encoded = _json(items)
        if len(encoded.encode()) > _LIMIT:
            raise ResponsesOutputError("native continuation exceeds limit")
        terminal = None
        if response.status == "incomplete" and response.error is None:
            reason = getattr(response.incomplete_details, "reason", None)
            if reason == "max_output_tokens":
                terminal = StopReason.MAX_TOKENS
            elif reason == "content_filter":
                terminal = StopReason.REFUSED
        elif response.status == "completed" and response.error is None:
            if any(item.get("type") == "message" and isinstance(item.get("content"), list) and any(
                    isinstance(block, dict) and block.get("type") == "refusal"
                    for block in item["content"]) for item in items):
                terminal = StopReason.REFUSED
        if terminal is not None:
            content = _terminal_text(items, incomplete=response.status == "incomplete")
            return TurnResponse(content, terminal, usage.inputs, usage.outputs, usage.cached,
                                cost_usd=cost, error_message=(
                                    "Responses provider refused the request" if terminal is StopReason.REFUSED else None))
        if response.status != "completed" or response.error is not None:
            raise ResponsesOutputError("native turn incomplete or failed")
        content = _decode_output(items, {tool.name for tool in tools})
        if not content:
            raise ResponsesOutputError("native turn has no result")
        if (usage.reasoning and any(isinstance(block, ToolCall) for block in content)
                and not any(item.get("type") == "reasoning" for item in items)):
            raise ResponsesOutputError("reasoning continuation unavailable")
        continuation = ProviderContinuation(_route(provider), _digest(content), encoded, usage.reasoning)
        stop = StopReason.NEEDS_TOOL_CALL if any(isinstance(b, ToolCall) for b in content) else StopReason.COMPLETE
        return TurnResponse(content, stop, usage.inputs, usage.outputs, usage.cached,
                            cost_usd=cost, provider_continuation=continuation)
    except Exception as error:
        provider._failed(error, usage, cost)
        raise


def turn(provider, messages, tools, **kwargs):
    import time
    from .transcript import fence_unadopted_dispatch
    fence_unadopted_dispatch("Responses native tool turn")
    options = _options(provider, messages, tools, **kwargs)
    started = time.monotonic()
    response = provider.client.responses.create(**options)
    return _finish(provider, response, tools, started)


def turn_stream(provider, messages, tools, **kwargs):
    """Stream native deltas and retain an authoritative validated final turn.

    No retry occurs here. The original loop stops pre-content retry once an
    actual Responses event has arrived, even before text or tool arguments.
    """
    import sys
    import time
    from .transcript import fence_unadopted_dispatch
    fence_unadopted_dispatch("Responses native streaming tool turn")
    from .providers import _attach_billed_usage, _protected_stream_failure
    from .openai_responses import _response_usage
    from .tool_use.types import StreamChunk

    options = _options(provider, messages, tools, **kwargs)
    options["stream"] = True
    started = time.monotonic()
    stream = provider.client.responses.create(**options)
    calls = {}
    call_ids = set()
    text = []
    text_by_item = {}
    native_bytes = 0
    final = response = None
    began = False
    try:
        for event in stream:
            if not began:
                began = True
                yield StreamChunk(type="response_started")
            kind = event.type
            if kind == "response.output_item.added" and event.item.type == "function_call":
                item = event.item
                if (type(event.output_index) is not int or event.output_index < 0
                        or type(item.id) is not str or not item.id
                        or type(item.call_id) is not str or not item.call_id
                        or item.name not in {tool.name for tool in tools}
                        or item.id in calls or item.call_id in call_ids):
                    raise ResponsesOutputError("duplicate streamed function call")
                native_bytes += len(_json([item.id, item.call_id, item.name]).encode())
                if native_bytes > _LIMIT:
                    raise ResponsesOutputError("streamed native data exceeds limit")
                calls[item.id] = {"call_id": item.call_id, "name": item.name, "parts": [],
                                  "ended": False, "output_index": event.output_index}
                call_ids.add(item.call_id)
                yield StreamChunk(type="tool_call_start", tool_call_id=item.call_id, tool_call_name=item.name)
            elif kind == "response.function_call_arguments.delta":
                call = calls.get(event.item_id)
                if call is None or call["ended"] or call["output_index"] != event.output_index:
                    raise ResponsesOutputError("unmatched streamed function arguments")
                call["parts"].append(event.delta)
                native_bytes += len(event.delta.encode())
                if native_bytes > _LIMIT:
                    raise ResponsesOutputError("streamed native data exceeds limit")
                yield StreamChunk(type="tool_call_delta", tool_call_id=call["call_id"], tool_call_input_delta=event.delta)
            elif kind == "response.function_call_arguments.done":
                call = calls.get(event.item_id)
                if (call is None or call["ended"] or call["output_index"] != event.output_index
                        or "".join(call["parts"]) != event.arguments):
                    raise ResponsesOutputError("streamed function arguments mismatch")
                call["ended"] = True
                yield StreamChunk(type="tool_call_end", tool_call_id=call["call_id"])
            elif kind == "response.output_text.delta":
                if (type(event.item_id) is not str or not event.item_id
                        or type(event.output_index) is not int or event.output_index < 0
                        or type(event.content_index) is not int or event.content_index < 0):
                    raise ResponsesOutputError("invalid streamed text identity")
                key = (event.item_id, event.output_index, event.content_index)
                if key not in text_by_item:
                    native_bytes += len(_json(key).encode())
                text_by_item.setdefault(key, []).append(event.delta)
                text.append(event.delta)
                native_bytes += len(event.delta.encode())
                if native_bytes > _LIMIT:
                    raise ResponsesOutputError("streamed native data exceeds limit")
                yield StreamChunk(type="text_delta", text=event.delta)
            elif kind in {"response.completed", "response.incomplete", "response.failed"}:
                response = event.response
                final = _finish(provider, response, tools, started)
                final_calls = [(index, item) for index, item in enumerate(response.output) if item.type == "function_call"]
                final_text = {(item.id, index, block_index): block.text
                              for index, item in enumerate(response.output) if item.type == "message"
                              for block_index, block in enumerate(item.content) if block.type == "output_text"}
                if ({item.id for _, item in final_calls} != set(calls)
                        or any(not calls[item.id]["ended"]
                               or calls[item.id]["output_index"] != index
                               or calls[item.id]["call_id"] != item.call_id
                               or calls[item.id]["name"] != item.name
                               or "".join(calls[item.id]["parts"]) != item.arguments for index, item in final_calls)
                        or {key: "".join(parts) for key, parts in text_by_item.items()} != final_text
                        or "".join(text) != "".join(block.text for block in final.content if isinstance(block, TextBlock))):
                    raise ResponsesOutputError("streamed output does not match final response")
                yield StreamChunk(type="usage", input_tokens=final.input_tokens,
                                  output_tokens=final.output_tokens, cache_read_tokens=final.cache_read_tokens)
                yield StreamChunk(type="done", stop_reason=final.stop_reason, final_response=final)
                return
            elif kind == "error":
                raise ResponsesOutputError("Responses stream error")
        raise ResponsesOutputError("Responses stream ended without final response")
    except Exception as error:
        primary_error = _protected_stream_failure(error)
        selected_error = error if primary_error is None else primary_error
        if final is not None:
            provider._failed(selected_error, _response_usage(response), final.cost_usd or 0.0)
        elif not hasattr(selected_error, "_llm_usage_reported"):
            _attach_billed_usage(selected_error, cost_usd=0.0, tokens_in=0, tokens_out=0, usage_reported=False)
        if primary_error is not None:
            raise primary_error
        raise
    finally:
        primary = sys.exc_info()[0]
        try:
            stream.close()
        except Exception as error:
            if primary is None:
                if final is not None:
                    provider._failed(error, _response_usage(response), final.cost_usd or 0.0)
                raise
