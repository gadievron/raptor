"""Original SDK route and cache identity across same-model configurations."""
from dataclasses import replace
import json

import pytest

pytest.importorskip("openai")

from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")
SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]}


def _close_alternates(bundle):
    for provider in bundle.client.providers.values():
        if provider is not bundle.provider:
            provider.client.close()


def test_original_provider_does_not_reuse_same_model_other_endpoint(sdk_clients):
    b = sdk_clients()
    alternate = replace(b.provider.config, api_base="https://alternate.invalid/v1", api_key="other-inert")
    try:
        provider = b.client._get_provider(alternate)
        assert provider is not b.provider
        b.client.generate("Exact selected endpoint", model_config=alternate)
        request, = b.state["requests"]
        assert request.url.host == "alternate.invalid"
        assert request.headers["authorization"] == "Bearer other-inert"
    finally:
        _close_alternates(b)


def test_identical_model_settings_still_share_original_provider(sdk_clients):
    b = sdk_clients()
    assert b.client._get_provider(replace(b.provider.config)) is b.provider
    assert b.state["requests"] == []


@pytest.mark.parametrize("structured", [False, True], ids=["text", "structured"])
def test_original_response_cache_separates_same_model_endpoints(sdk_clients, structured):
    b = sdk_clients(enable_caching=True)
    def respond(payload):
        host = b.state["requests"][-1].url.host
        message = payload["choices"][0]["message"]
        text = json.dumps({"answer": host})
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = text
        else:
            message["content"] = text
        return payload
    b.state["transform"] = respond
    alternate = replace(b.provider.config, api_base="https://alternate.invalid/v1", api_key="other-inert")
    def generate(config):
        if structured:
            return b.client.generate_structured("Same cache input", SCHEMA, model_config=config).result["answer"]
        return json.loads(b.client.generate("Same cache input", model_config=config).content)["answer"]
    try:
        assert generate(b.provider.config) == "scripted.invalid"
        assert generate(alternate) == "alternate.invalid"
        assert len(b.state["requests"]) == 2
        assert generate(alternate) == "alternate.invalid"
        assert len(b.state["requests"]) == 2
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True], ids=["text", "structured"])
def test_original_client_interchanges_explicit_apis_without_cache_collision(sdk_clients, structured):
    from core.llm.tests.test_openai_responses import _response
    b = sdk_clients(enable_caching=True, model_name="gpt-6-sol")
    chat = replace(b.provider.config, reasoning_effort="none")
    responses = replace(chat, openai_api="responses", reasoning_effort="high")
    def respond(payload):
        if b.state["requests"][-1].url.path.endswith("/responses"):
            return _response('{"answer":"responses"}')
        message = payload["choices"][0]["message"]
        content = '{"answer":"chat"}'
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = content
        else:
            message["content"] = content
        return payload
    b.state["transform"] = respond
    def generate(config):
        if structured:
            return b.client.generate_structured("Interchangeable input", SCHEMA, model_config=config).result["answer"]
        return json.loads(b.client.generate("Interchangeable input", model_config=config).content)["answer"]
    try:
        assert generate(chat) == "chat"
        assert generate(responses) == "responses"
        assert generate(chat) == "chat" and generate(responses) == "responses"
        assert len(b.state["requests"]) == 2
        chat_body, response_body = [json.loads(r.content) for r in b.state["requests"]]
        assert chat_body["reasoning_effort"] == "none"
        assert response_body["reasoning"] == {"effort": "high"}
        assert response_body["store"] is False
        assert b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("effort", [None, "high"])
def test_sol_chat_structured_uses_native_schema_not_function_calling(sdk_clients, effort):
    b = sdk_clients(model_name="gpt-6-sol")
    config = replace(b.provider.config, reasoning_effort=effort)
    try:
        result = b.client.generate_structured("Native schema", SCHEMA, model_config=config)
        body = json.loads(b.state["requests"][0].content)
        assert result.result == {"answer": "captured"}
        assert body["response_format"]["type"] == "json_schema"
        assert body["response_format"]["json_schema"]["strict"] is True
        assert "tools" not in body
        assert body.get("reasoning_effort") == effort
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("kwargs", [
    {"openai_api": "invalid"}, {"openai_api": None},
    {"reasoning_effort": False}, {"reasoning_effort": "unbounded"},
    {"provider": "anthropic", "openai_api": "responses"},
    {"provider": "ollama", "reasoning_effort": "high"},
])
def test_invalid_api_settings_are_refused_at_configuration(kwargs):
    from core.llm.config import ConfigError, ModelConfig
    options = {"provider": "openai", "model_name": "gpt-6-sol", **kwargs}
    with pytest.raises(ConfigError):
        ModelConfig(**options)


def test_explicit_config_entry_preserves_api_and_effort(monkeypatch):
    from core.llm import config
    monkeypatch.delenv("RAPTOR_LLM_SOCKET", raising=False)
    entry = {"provider": "openai", "model": "gpt-6-sol", "api_key": "inert",
             "api_base": "https://scripted.invalid/v1", "openai_api": "responses", "reasoning_effort": "high"}
    result = config._model_config_from_entry(entry)
    assert result.openai_api == "responses" and result.reasoning_effort == "high"
    assert result.api_base == entry["api_base"] and result.api_key == "inert"


def test_pinned_model_honors_exact_configured_endpoint_and_api(monkeypatch):
    from core.llm import config
    from core.llm.client import _pinned_llm_config
    rows = [{"provider": "openai", "model": "gpt-6-sol", "api_key": "gateway-inert",
             "api_base": "https://gateway.invalid/v1", "max_output": 37, "timeout": 19,
             "openai_api": "responses", "reasoning_effort": "high"}]
    monkeypatch.setattr(config, "_get_configured_models", lambda: rows)
    monkeypatch.setitem(config._PROVIDER_BUILDERS, "openai", lambda: config.ModelConfig(
        provider="openai", model_name="gpt-4o", api_key="ambient-inert", api_base="https://api.openai.com/v1"))
    actual = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert actual.api_base == rows[0]["api_base"] and actual.api_key == "gateway-inert"
    assert actual.openai_api == "responses" and actual.reasoning_effort == "high"
    assert actual.max_tokens == 37 and actual.timeout == 19


def test_automatic_fast_model_does_not_move_gateway_key_to_public_endpoint():
    from core.llm.config import ModelConfig, _build_fast_model_for
    primary = ModelConfig(provider="openai", model_name="gpt-6-sol", api_key="gateway-inert",
                          api_base="https://gateway.invalid/v1", openai_api="responses")
    actual = _build_fast_model_for(primary)
    assert actual is not None
    assert actual.api_base == primary.api_base
    assert actual.api_key == primary.api_key and actual.openai_api == "responses"


@pytest.mark.parametrize("api,effort", [("chat_completions", None), ("chat_completions", "low"), ("responses", None), ("responses", "low")])
def test_quote_cannot_drop_or_change_selected_reasoning_effort(sdk_clients, api, effort):
    import httpx
    from core.llm.budget_errors import LLMCallAdmissionRefused
    from core.llm.prepared_budget import quote_prepared_request
    b = sdk_clients(model_name="gpt-6-sol")
    selected = replace(b.provider.config, openai_api=api, reasoning_effort="high")
    provider = b.client._get_provider(selected)
    try:
        if api == "responses":
            body = {"model": "gpt-6-sol", "input": [{"role": "user", "content": "Text"}],
                    "max_output_tokens": 16, "store": False, "background": False}
            if effort is not None:
                body["reasoning"] = {"effort": effort}
            path = "responses"
        else:
            body = {"model": "gpt-6-sol", "messages": [{"role": "user", "content": "Text"}], "max_completion_tokens": 16}
            if effort is not None:
                body["reasoning_effort"] = effort
            path = "chat/completions"
        with pytest.raises(LLMCallAdmissionRefused, match="effort"):
            quote_prepared_request(httpx.Request("POST", "https://scripted.invalid/v1/" + path, json=body), provider)
        assert b.state["requests"] == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("effort", [None, "high", "max"])
def test_chat_known_model_refuses_incompatible_native_tools_before_wire(sdk_clients, effort):
    from core.llm.budget_errors import LLMCallAdmissionRefused
    from core.llm.tool_use import Message, TextBlock, ToolDef
    b = sdk_clients(model_name="gpt-6-sol")
    selected = replace(b.provider.config, reasoning_effort=effort)
    provider = b.client._get_provider(selected)
    tool = ToolDef("echo", "Echo", SCHEMA, lambda args: "unused")
    try:
        assert provider.supports_tool_use() is False
        with pytest.raises(LLMCallAdmissionRefused, match="openai_api=responses"):
            provider.turn([Message("user", [TextBlock("Text")])], [tool])
        with pytest.raises(LLMCallAdmissionRefused, match="openai_api=responses"):
            list(provider.turn_stream([Message("user", [TextBlock("Text")])], [tool]))
        assert b.state["requests"] == []
    finally:
        _close_alternates(b)


def test_chat_known_model_allows_native_tools_with_reasoning_disabled(sdk_clients):
    from core.llm.tool_use import Message, TextBlock, ToolDef, ToolCall
    b = sdk_clients(model_name="gpt-6-sol")
    selected = replace(b.provider.config, reasoning_effort="none")
    provider = b.client._get_provider(selected)
    try:
        assert provider.supports_tool_use() is True
        result = provider.turn([Message("user", [TextBlock("Text")])], [ToolDef("echo", "Echo", SCHEMA, lambda args: "unused")])
        assert isinstance(result.content[0], ToolCall)
        assert json.loads(b.state["requests"][0].content)["reasoning_effort"] == "none"
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("structured", [False, True], ids=["text", "structured"])
def test_classic_responses_preserves_sampling_and_override_cache_identity(sdk_clients, structured):
    from core.llm.tests.test_openai_responses import _response
    b = sdk_clients(enable_caching=True, model_name="gpt-4o")
    selected = replace(b.provider.config, openai_api="responses", temperature=0.2)
    def respond(payload):
        body = json.loads(b.state["requests"][-1].content)
        result = _response(json.dumps({"answer": str(body["temperature"])}))
        result["model"] = "gpt-4o"
        return result
    b.state["transform"] = respond
    def generate(**kwargs):
        if structured:
            return b.client.generate_structured("Sampling", SCHEMA, model_config=selected, **kwargs).result["answer"]
        return json.loads(b.client.generate("Sampling", model_config=selected, **kwargs).content)["answer"]
    try:
        assert generate() == "0.2"
        assert generate(temperature=0.5) == "0.5"
        assert generate(temperature=0.5) == "0.5"
        assert len(b.state["requests"]) == 2
        assert all(json.loads(r.content)["max_output_tokens"] == 16 for r in b.state["requests"])
    finally:
        _close_alternates(b)


def test_structured_reasoning_usage_is_interchangeable_and_complete(sdk_clients):
    from core.llm.tests.test_openai_responses import _response
    b = sdk_clients(model_name="gpt-6-sol")
    chat = replace(b.provider.config, reasoning_effort="high")
    native = replace(chat, openai_api="responses")
    def respond(payload):
        if b.state["requests"][-1].url.path.endswith("/responses"):
            return _response()
        payload["usage"] = {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8,
                            "completion_tokens_details": {"reasoning_tokens": 2},
                            "prompt_tokens_details": {"cached_tokens": 1}}
        return payload
    b.state["transform"] = respond
    try:
        left = b.client.generate_structured("Equivalent usage", SCHEMA, model_config=chat)
        right = b.client.generate_structured("Equivalent usage", SCHEMA, model_config=native)
        assert left.result == right.result == {"answer": "captured"}
        assert left.tokens_used == right.tokens_used == 8
        assert left.input_tokens == right.input_tokens == 3
        assert left.output_tokens == right.output_tokens == 5
        assert left.input_tokens + left.output_tokens == left.tokens_used
        assert left.cost == pytest.approx(right.cost)
        assert b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)
