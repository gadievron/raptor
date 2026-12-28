"""Admission quotes for supported, fully buffered text generation requests.

The input bound uses the existing dispatcher assumption that BPE input tokens
consume at least one byte of the complete request. Unsupported server work and
remote input references are refused. An upstream violating its output or usage
contract is outside this accounting bound; a quote is not proof of live billing.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Any

from .budget_errors import LLMCallAdmissionRefused


@dataclass(frozen=True)
class PreparedQuote:
    reservation_usd: float
    reservation_tokens: int


_CHAT_PATHS = frozenset({"/chat/completions", "/v1/chat/completions",
                         "/openai/v1/chat/completions"})
_RESPONSES_PATHS = frozenset({"/responses", "/v1/responses", "/openai/v1/responses"})
_MESSAGE_PATHS = frozenset({"/messages", "/v1/messages", "/anthropic/v1/messages"})
_FIELDS = frozenset({
    "model", "messages", "system", "max_tokens", "max_completion_tokens", "temperature",
    "top_p", "top_k", "stop", "stop_sequences", "tools", "tool_choice", "response_format",
    "parallel_tool_calls", "thinking", "metadata", "output_config", "betas", "stream",
    "seed", "user", "logprobs", "top_logprobs", "n", "reasoning_effort",
})


def _unavailable(reason: str) -> None:
    raise LLMCallAdmissionRefused("prepared request unavailable: " + reason)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _nonfinite_json(_value):
    raise ValueError("non-finite JSON value")


def _finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("non-finite JSON value")
    return result


def _cache_control(value) -> None:
    if (not isinstance(value, dict) or set(value) - {"type", "ttl"}
            or value.get("type") != "ephemeral" or value.get("ttl", "5m") != "5m"):
        _unavailable("unsupported cache policy")


def _text_content(value) -> None:
    if isinstance(value, str):
        return
    if not isinstance(value, list) or not value:
        _unavailable("non-text content")
    for block in value:
        if (not isinstance(block, dict) or set(block) - {"type", "text", "cache_control"}
                or block.get("type") != "text" or not isinstance(block.get("text"), str)):
            _unavailable("non-text content")
        if "cache_control" in block:
            _cache_control(block["cache_control"])


def _local_schema_references(value) -> None:
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            for key, item in current.items():
                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (
                        not isinstance(item, str) or not item.startswith("#")):
                    _unavailable("external schema reference")
                pending.append(item)
        elif isinstance(current, list):
            pending.extend(current)


def _tool_choice(value) -> None:
    if isinstance(value, str) and value in {"auto", "none", "required", "any"}:
        return
    if not isinstance(value, dict):
        _unavailable("unsupported tool choice")
    kind = value.get("type")
    if kind not in ("auto", "none", "any", "tool", "function"):
        _unavailable("unsupported tool choice")
    allowed = {"type", "disable_parallel_tool_use"}
    if kind == "tool":
        allowed.add("name")
    elif kind == "function":
        allowed = {"type", "function"}
    if set(value) - allowed:
        _unavailable("unsupported tool choice")
    if "disable_parallel_tool_use" in value and type(value["disable_parallel_tool_use"]) is not bool:
        _unavailable("unsupported tool choice")
    if kind == "function" and (not isinstance(value.get("function"), dict)
                                or set(value["function"]) != {"name"}
                                or not isinstance(value["function"]["name"], str)):
        _unavailable("unsupported tool choice")
    if kind == "tool" and not isinstance(value.get("name"), str):
        _unavailable("unsupported tool choice")


def _response_format(value) -> None:
    if not isinstance(value, dict):
        _unavailable("unsupported response format")
    kind = value.get("type")
    if kind in ("text", "json_object") and set(value) == {"type"}:
        return
    schema = value.get("json_schema")
    if (kind != "json_schema" or set(value) != {"type", "json_schema"}
            or not isinstance(schema, dict)
            or set(schema) - {"name", "description", "schema", "strict"}
            or not isinstance(schema.get("name"), str)
            or not isinstance(schema.get("schema"), dict)):
        _unavailable("unsupported response format")
    _local_schema_references(schema)


def _output_config(value) -> None:
    if not isinstance(value, dict) or set(value) - {"effort", "format"}:
        _unavailable("unsupported output configuration")
    if "effort" in value and value["effort"] not in ("low", "medium", "high", "max"):
        _unavailable("unsupported output configuration")
    if "format" in value:
        form = value["format"]
        if (not isinstance(form, dict) or set(form) != {"type", "schema"}
                or form.get("type") != "json_schema" or not isinstance(form.get("schema"), dict)):
            _unavailable("unsupported output configuration")
        _local_schema_references(form["schema"])


def _tools(value) -> None:
    if not isinstance(value, list):
        _unavailable("unsupported tools")
    for tool in value:
        if not isinstance(tool, dict):
            _unavailable("unsupported tools")
        kind = tool.get("type", "custom")
        if kind == "function":
            function = tool.get("function")
            if (set(tool) - {"type", "function"} or not isinstance(function, dict)
                    or set(function) - {"name", "description", "parameters", "strict"}
                    or not isinstance(function.get("name"), str)
                    or not isinstance(function.get("parameters"), dict)):
                _unavailable("unsupported function tool")
        elif kind == "custom":
            if (set(tool) - {"type", "name", "description", "input_schema", "cache_control", "strict"}
                    or not isinstance(tool.get("name"), str)
                    or not isinstance(tool.get("input_schema"), dict)):
                _unavailable("unsupported custom tool")
            if "cache_control" in tool:
                _cache_control(tool["cache_control"])
        else:
            _unavailable("server tool")
        _local_schema_references(tool)


def _responses_payload(payload, provider, body_len):
    """Only explicitly selected, stateless buffered Responses text requests."""
    if (getattr(provider, "_responses_api_enabled", False) is not True
            or provider.config.provider != "openai"):
        _unavailable("Responses integration not enabled")
    allowed = {"model", "input", "max_output_tokens", "store", "background", "reasoning", "text", "temperature"}
    if (not isinstance(payload, dict) or set(payload) - allowed
            or payload.get("model") != provider.config.model_name
            or type(payload.get("model")) is not str
            or payload.get("store") is not False
            or payload.get("background") is not False):
        _unavailable("unsupported Responses envelope")
    output = payload.get("max_output_tokens")
    if type(output) is not int or output <= 0:
        _unavailable("Responses output ceiling missing")
    inputs = payload.get("input")
    if not isinstance(inputs, list) or not inputs:
        _unavailable("Responses text input missing")
    for item in inputs:
        if (not isinstance(item, dict) or set(item) != {"role", "content"}
                or item["role"] not in ("system", "developer", "user", "assistant")
                or type(item["content"]) is not str):
            _unavailable("unsupported Responses input")
    if "reasoning" in payload:
        value = payload["reasoning"]
        if (not isinstance(value, dict) or set(value) != {"effort"}
                or value["effort"] not in ("none", "minimal", "low", "medium", "high", "xhigh", "max")):
            _unavailable("unsupported Responses reasoning")
    if "temperature" in payload:
        value = payload["temperature"]
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 2:
            _unavailable("unsupported Responses temperature")
    actual_effort = payload.get("reasoning", {}).get("effort")
    if actual_effort != getattr(provider, "_responses_effort", None):
        _unavailable("Responses reasoning effort mismatch")
    if "text" in payload:
        value = payload["text"]
        if not isinstance(value, dict) or set(value) != {"format"}:
            _unavailable("unsupported Responses format")
        form = value["format"]
        if (not isinstance(form, dict) or set(form) != {"type", "name", "schema", "strict"}
                or form["type"] != "json_schema" or type(form["name"]) is not str
                or not form["name"] or not isinstance(form["schema"], dict)
                or form["strict"] is not True):
            _unavailable("unsupported Responses schema")
        _local_schema_references(form["schema"])
    return payload, body_len, output


def _payload(request, provider) -> tuple[dict[str, Any], int, int]:
    try:
        body = request.content
        path = request.url.path
        method, query, fragment = request.method, request.url.query, request.url.fragment
    except (AttributeError, RuntimeError, TypeError) as error:
        raise LLMCallAdmissionRefused("prepared request unavailable: unbuffered request") from error
    if method != "POST" or path not in _CHAT_PATHS | _MESSAGE_PATHS | _RESPONSES_PATHS or query or fragment:
        _unavailable("unsupported route")
    if path in _RESPONSES_PATHS and getattr(provider, "_responses_api_enabled", False) is not True:
        _unavailable("unsupported route")
    if not isinstance(body, bytes):
        _unavailable("unbuffered request")
    try:
        payload = json.loads(body, object_pairs_hook=_unique_object,
                             parse_constant=_nonfinite_json, parse_float=_finite_float)
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise LLMCallAdmissionRefused("prepared request unavailable: invalid JSON") from error
    if path in _RESPONSES_PATHS:
        return _responses_payload(payload, provider, len(body))
    if not isinstance(payload, dict) or set(payload) - _FIELDS:
        _unavailable("unsupported envelope fields")
    if (not isinstance(payload.get("model"), str)
            or payload["model"] != provider.config.model_name):
        _unavailable("model mismatch")
    if (payload.get("stream") is not None and payload["stream"] is not False
            or type(payload.get("n", 1)) is not int or payload.get("n", 1) != 1):
        _unavailable("streaming or multiple completions")
    keys = ("max_tokens",) if path in _MESSAGE_PATHS else ("max_tokens", "max_completion_tokens")
    ceilings = [payload[key] for key in keys if key in payload]
    if not ceilings or any(type(value) is not int or value <= 0 for value in ceilings):
        _unavailable("output ceiling missing")
    output = max(ceilings)
    if path in _MESSAGE_PATHS and "max_completion_tokens" in payload:
        _unavailable("unsupported messages ceiling")
    if "reasoning_effort" in payload:
        effort = payload["reasoning_effort"]
        if (path not in _CHAT_PATHS or provider.config.provider != "openai"
                or type(effort) is not str
                or effort not in {"none", "minimal", "low", "medium", "high", "xhigh", "max"}
                or effort != getattr(provider.config, "reasoning_effort", None)):
            _unavailable("reasoning effort mismatch")
    if (path in _CHAT_PATHS and provider.config.provider == "openai"
            and getattr(provider.config, "reasoning_effort", None) is not None
            and "reasoning_effort" not in payload):
        _unavailable("reasoning effort missing")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        _unavailable("messages missing")
    for message in messages:
        if (not isinstance(message, dict) or set(message) - {"role", "content", "name"}
                or message.get("role") not in ("user", "assistant", "system", "developer")):
            _unavailable("unsupported message")
        _text_content(message.get("content"))
    if "system" in payload:
        _text_content(payload["system"])
    if "tools" in payload:
        _tools(payload["tools"])
    if "tool_choice" in payload:
        _tool_choice(payload["tool_choice"])
    if "response_format" in payload:
        _response_format(payload["response_format"])
    if "output_config" in payload:
        _output_config(payload["output_config"])
    if "thinking" in payload:
        thinking = payload["thinking"]
        if (not isinstance(thinking, dict) or set(thinking) - {"type", "budget_tokens", "display"}
                or thinking.get("type") not in ("enabled", "disabled", "adaptive")):
            _unavailable("unsupported thinking policy")
        budget = thinking.get("budget_tokens")
        if budget is not None and (type(budget) is not int or budget <= 0 or budget > output):
            _unavailable("thinking exceeds output ceiling")
    return payload, len(body), output


def _is_free_ollama(config) -> bool:
    """Whether *config* is an Ollama server of the operator's own, which never bills.

    Ollama's hosted models and any other address behind this provider name
    can bill. Without a listed price they stay refused.
    """
    from urllib.parse import urlsplit

    from core.config import RaptorConfig

    from .detection import _host_is_local
    if (config.provider.lower() != "ollama" or type(config.cost_per_1k_tokens) is bool
            or config.cost_per_1k_tokens != 0
            or config.model_name.lower().endswith(("-cloud", ":cloud"))):
        return False
    own = RaptorConfig.OLLAMA_HOST

    def host(url):
        return (urlsplit(url if "://" in url else f"//{url}").hostname or "").lower().rstrip(".")

    base = config.api_base or own
    if host(base) == "ollama.com" or host(base).endswith(".ollama.com"):
        return False
    return _host_is_local(base) or host(base) == host(own)


def bills_nothing(config) -> bool:
    """Whether every request to *config* is quoted at zero."""
    from .model_data import resolve_model_costs
    return _is_free_ollama(config) and resolve_model_costs(config.model_name) is None


def quote_prepared_request(request, provider, *, track_cost: bool = True) -> PreparedQuote:
    """Quote existing price arithmetic for a supported actual wire envelope."""
    _, body_len, output = _payload(request, provider)
    if not track_cost:
        return PreparedQuote(0.0, body_len + output)
    from .model_data import resolve_model_costs
    rates = resolve_model_costs(provider.config.model_name)
    fallback = provider.config.cost_per_1k_tokens
    try:
        # For the operator's own Ollama server zero is a price and not a gap.
        # A token limit, if one is set, still bounds it.
        free = _is_free_ollama(provider.config)
        if rates is None and not free and (isinstance(fallback, bool) or not isinstance(fallback, (int, float))
                              or not math.isfinite(fallback) or fallback <= 0):
            _unavailable("model pricing missing")
        components = [provider._calculate_cost_split(body_len, 0),
                      provider._calculate_cost_split(0, 0, cache_write_tokens=body_len),
                      provider._calculate_cost_split(0, output)]
        if any(isinstance(value, bool) or not math.isfinite(value) or value < 0 for value in components):
            _unavailable("model pricing invalid")
        cost = max(components[0], components[1]) + components[2]
        if not math.isfinite(cost):
            _unavailable("model pricing invalid")
    except (ArithmeticError, TypeError, ValueError) as error:
        raise LLMCallAdmissionRefused("prepared request unavailable: model pricing invalid") from error
    return PreparedQuote(float(cost), body_len + output)
