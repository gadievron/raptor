"""Explicit stateless Responses text/schema and native tool/stream provider.

Model configuration opts in; Chat Completions remains the default. Generation
uses original prepared admission; native turns use the original tool-loop
budget contract and retain opaque provider continuation.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import time
import math
from typing import TYPE_CHECKING

from core.json.bounded import loads_bounded

from .budget_errors import LLMCallAdmissionRefused
from .response_validation import SchemaUnknownFieldError, unknown_response_fields
from .providers import (
    LLMResponse, OpenAICompatibleProvider, StructuredResponse,
    _attach_billed_usage, _dict_schema_to_pydantic, _extract_resolved_model,
    _prepared_wire_kwargs, _is_openai_reasoning_model,
)

if TYPE_CHECKING:
    from openai.types.responses import Response
    from .client import LLMClient
    from .config import LLMConfig, ModelConfig

_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"})


class ResponsesOutputError(RuntimeError):
    """A received response cannot supply a completed supported text result."""


class _ResponsesTruncationError(ResponsesOutputError):
    """Known output-limit termination, retaining the existing error family."""

    llm_truncation = True


class ResponsesRefusalError(ResponsesOutputError):
    """A received model refusal must not select another helper route."""


@dataclass(frozen=True)
class _Usage:
    inputs: int = 0
    outputs: int = 0
    reasoning: int = 0
    cached: int = 0
    reported: bool = False

    @property
    def total(self) -> int:
        return self.inputs + self.outputs


def _response_usage(response: Response) -> _Usage:
    usage = response.usage
    if usage is None:
        return _Usage()
    values = (usage.input_tokens, usage.output_tokens, usage.total_tokens)
    if any(type(value) is not int or value < 0 for value in values):
        return _Usage()
    incoming, outgoing, total = values
    reasoning = getattr(usage.output_tokens_details, "reasoning_tokens", 0)
    cached = getattr(usage.input_tokens_details, "cached_tokens", 0)
    if (total != incoming + outgoing or type(reasoning) is not int
            or not 0 <= reasoning <= outgoing or type(cached) is not int
            or not 0 <= cached <= incoming):
        return _Usage()
    return _Usage(incoming, outgoing, reasoning, cached, True)


def _response_text(response: Response) -> str:
    if (response.status == "incomplete" and response.error is None
            and response.incomplete_details is not None
            and response.incomplete_details.reason == "max_output_tokens"):
        raise _ResponsesTruncationError(
            "Response truncated (output token limit reached, Responses max_output_tokens)"
        )
    if (response.status == "incomplete" and response.error is None
            and response.incomplete_details is not None
            and response.incomplete_details.reason == "content_filter"):
        raise ResponsesRefusalError("Responses content_filter blocked output")
    if response.status != "completed":
        raise ResponsesOutputError("Responses output incomplete; no completed result")
    chunks = []
    for item in response.output:
        if item.type == "reasoning":
            continue
        if item.type != "message" or item.role != "assistant" or item.status != "completed":
            raise ResponsesOutputError("Responses output contains unsupported work")
        for block in item.content:
            if block.type == "refusal":
                raise ResponsesRefusalError("Responses model refused request")
            if block.type != "output_text" or type(block.text) is not str:
                raise ResponsesOutputError("Responses output contains unsupported content")
            chunks.append(block.text)
    text = "".join(chunks)
    if not text.strip():
        raise ResponsesOutputError("Responses output has no completed text")
    return text


class OpenAIResponsesProvider(OpenAICompatibleProvider):
    """Explicit non-streaming provider using the original SDK transport.

    ``reasoning_effort`` is optional and model-dependent. No automatic route
    or Chat Completions fallback is selected, including on refusal/failure.
    """

    _responses_api_enabled = True

    def __init__(self, config: ModelConfig, *, reasoning_effort: str | None = None):
        if config.provider != "openai":
            raise ValueError("Responses requires an explicitly selected OpenAI endpoint")
        if reasoning_effort is None:
            reasoning_effort = config.reasoning_effort
        elif config.reasoning_effort is not None and reasoning_effort != config.reasoning_effort:
            raise ValueError("conflicting Responses reasoning effort")
        if reasoning_effort is not None and (type(reasoning_effort) is not str or reasoning_effort not in _EFFORTS):
            raise ValueError("unsupported Responses reasoning effort")
        self._responses_effort = reasoning_effort
        super().__init__(config)

    def supports_tool_use(self) -> bool:
        return True

    def turn(self, *args, **kwargs):
        from .openai_responses_turns import turn
        return turn(self, *args, **kwargs)

    def turn_stream(self, *args, **kwargs):
        from .openai_responses_turns import turn_stream
        return turn_stream(self, *args, **kwargs)

    def _temperature_kwargs(self, temperature):
        if _is_openai_reasoning_model(self.config.model_name):
            return {}
        if (type(temperature) not in (int, float) or not math.isfinite(temperature)
                or not 0 <= temperature <= 2):
            raise ValueError("unsupported Responses temperature")
        return {"temperature": temperature}

    def _request(self, prompt, system_prompt, kwargs, *, text=None):
        if not kwargs.get("_governed_wire_token"):
            raise LLMCallAdmissionRefused("Responses requires an owned prepared attempt")
        allowed = {"_governed_single_attempt", "_governed_wire_token", "timeout_s", "max_tokens"}
        reasoning_model = _is_openai_reasoning_model(self.config.model_name)
        if not reasoning_model:
            allowed.add("temperature")
        if set(kwargs) - allowed:
            raise LLMCallAdmissionRefused("unsupported Responses generation option")
        if type(prompt) is not str or (system_prompt is not None and type(system_prompt) is not str):
            raise TypeError("Responses requires text input")
        ceiling = kwargs.get("max_tokens", self.config.max_tokens)
        if type(ceiling) is not int or ceiling <= 0:
            raise ValueError("positive Responses output ceiling required")
        inputs = []
        if system_prompt:
            inputs.append({"role": "system", "content": system_prompt})
        inputs.append({"role": "user", "content": prompt})
        options = {"model": self.config.model_name, "input": inputs,
                   "max_output_tokens": ceiling, "store": False, "background": False,
                   **_prepared_wire_kwargs(kwargs)}
        if self._responses_effort is not None:
            options["reasoning"] = {"effort": self._responses_effort}
        options.update(self._temperature_kwargs(kwargs.get("temperature", self.config.temperature)))
        if text is not None:
            options["text"] = text
        timeout = kwargs.get("timeout_s")
        if timeout is not None:
            options["timeout"] = timeout
        return self.client.responses.create(**options)

    def _received(self, response, started):
        usage = _response_usage(response)
        duration = time.monotonic() - started
        cost = self._calculate_cost_split(usage.inputs, usage.outputs)
        self.track_usage(usage.total, cost, usage.inputs, usage.outputs, duration,
                         cache_read_tokens=usage.cached)
        return usage, cost, duration

    @staticmethod
    def _failed(error, usage, cost):
        _attach_billed_usage(error, cost_usd=cost, tokens_in=usage.inputs,
                            tokens_out=usage.outputs, tokens_total=usage.total,
                            usage_reported=usage.reported)

    def generate(self, prompt, system_prompt=None, **kwargs) -> LLMResponse:
        started = time.monotonic()
        response = self._request(prompt, system_prompt, kwargs)
        usage, cost, duration = self._received(response, started)
        try:
            text = _response_text(response)
        except Exception as error:
            self._failed(error, usage, cost)
            raise
        return LLMResponse(text, self.config.model_name, "openai", usage.total,
                           cost, "stop", input_tokens=usage.inputs,
                           output_tokens=usage.outputs - usage.reasoning,
                           thinking_tokens=usage.reasoning, duration=duration,
                           cache_read_tokens=usage.cached,
                           resolved_model=_extract_resolved_model(response),
                           usage_reported=usage.reported)

    def generate_structured(self, prompt, schema, system_prompt=None, **kwargs) -> StructuredResponse:
        # Use the installed SDK's own strict-schema conversion, not a second
        # schema implementation. Retain the received response for accounting
        # before local parsing can raise (unlike parse-before-booking).
        from openai.lib._pydantic import to_strict_json_schema

        model = _dict_schema_to_pydantic(schema)
        form = {"format": {"type": "json_schema", "name": "RaptorResponse",
                           "schema": to_strict_json_schema(model), "strict": True}}
        started = time.monotonic()
        response = self._request(prompt, system_prompt, kwargs, text=form)
        usage, cost, duration = self._received(response, started)
        try:
            raw = _response_text(response)
            parsed = loads_bounded(raw, max_bytes=8 * 1024 * 1024)
            if unknown_response_fields(parsed, schema):
                raise SchemaUnknownFieldError("Responses output contains fields outside its schema")
            result = model.model_validate(parsed).model_dump()
        except Exception as error:
            self._failed(error, usage, cost)
            raise
        return StructuredResponse(result, raw, cost, usage.total,
                                  model=self.config.model_name, provider="openai",
                                  duration=duration, input_tokens=usage.inputs,
                                  output_tokens=usage.outputs,
                                  cache_read_tokens=usage.cached,
                                  resolved_model=_extract_resolved_model(response),
                                  usage_reported=usage.reported)


def make_responses_client(config: LLMConfig, *, reasoning_effort: str | None = None) -> LLMClient:
    """Construct an opt-in prepared client through the transcript seam.

    Original authenticated caching and text/schema transcript behavior are
    retained. Fallbacks require explicit OpenAI Responses routes with distinct
    model names; selecting an unconfigured route refuses before cache reads
    or provider creation. Routing policy is fixed at construction.
    The caller owns provider/SDK cleanup, as with existing LLMClient callers.
    """
    from .transcript import _replay_client_construction, build_llm_client

    primary = config.primary_model
    if primary is None or primary.provider != "openai":
        raise ValueError("Responses requires one explicit OpenAI model")
    if (reasoning_effort is not None and primary.reasoning_effort is not None
            and reasoning_effort != primary.reasoning_effort):
        raise ValueError("conflicting Responses reasoning effort")
    selected = replace(primary, openai_api="responses", reasoning_effort=(
        primary.reasoning_effort if reasoning_effort is None else reasoning_effort))
    routes = [selected]
    fallbacks = [replace(route) for route in config.fallback_models]
    if config.enable_fallback:
        names = {selected.model_name}
        for route in fallbacks:
            if not route.enabled:
                continue
            if route.provider != "openai" or route.openai_api != "responses":
                raise ValueError("Responses fallback requires an explicit OpenAI Responses route")
            if route.model_name in names:
                raise ValueError("Responses fallback requires distinct model names")
            names.add(route.model_name)
            routes.append(route)

    client = build_llm_client(replace(
        config, primary_model=replace(selected),
        fallback_models=fallbacks,
        specialized_models=dict(config.specialized_models),
    ))
    if not _replay_client_construction(client):
        client._restrict_responses_routes(tuple(routes))
    client.enable_prepared_admission()
    return client
