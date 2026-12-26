"""Opus 5.5 uses native JSON output because forced tool use is unsupported."""

import json
from types import SimpleNamespace

import pytest

from core.audit.llm_review import REVIEW_SCHEMA
from core.llm.config import ModelConfig
from core.llm.prepared_admission import WIRE_HEADER
from core.llm.providers import AnthropicProvider, _streamify_messages_create


def _minimal_review_value(schema):
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema["type"]
    if kind == "object":
        return {key: _minimal_review_value(schema["properties"][key])
                for key in schema.get("required", [])}
    if kind == "array":
        return []
    return {"string": "bounded", "integer": 1, "number": 1.0,
            "boolean": False, "null": None}[kind]


@pytest.mark.parametrize("model_name", [
    "claude-opus-5-5",
    "claude-opus-5-5-20261201",
])
def test_opus55_selects_native_json_without_optional_sdks(monkeypatch, model_name):
    provider = AnthropicProvider.__new__(AnthropicProvider)
    provider.config = ModelConfig(provider="anthropic", model_name=model_name)
    calls = []

    def native(prompt, schema, system_prompt=None, **kwargs):
        calls.append((prompt, schema, system_prompt, kwargs))
        return "native-result"

    monkeypatch.setattr(provider, "_generate_structured_native_json", native)
    assert provider.generate_structured(
        "Review", {"verdict": "string"}, "Trusted instructions",
        _governed_wire_token="owned-attempt",
    ) == "native-result"
    assert calls == [(
        "Review", {"verdict": "string"}, "Trusted instructions",
        {"_governed_wire_token": "owned-attempt"},
    )]


@pytest.mark.parametrize("model_name", [
    "anthropic.claude-opus-5-5",
    "us.anthropic.claude-opus-5-5",
    "eu.anthropic.claude-opus-5-5",
    "au.anthropic.claude-opus-5-5",
    "global.anthropic.claude-opus-5-5",
    "anthropic.claude-opus-5-5-20261201",
    "us.anthropic.claude-opus-5-5-20261201-v1:0",
])
def test_bedrock_opus55_ids_select_native_json(monkeypatch, model_name):
    provider = AnthropicProvider.__new__(AnthropicProvider)
    provider.config = ModelConfig(provider="bedrock", model_name=model_name)
    monkeypatch.setattr(
        provider, "_generate_structured_native_json",
        lambda *args, **kwargs: "native-result",
    )
    assert provider.generate_structured("Review", {"verdict": "string"}) == "native-result"


def _provider(monkeypatch):
    pytest.importorskip("anthropic")
    pytest.importorskip("instructor")
    monkeypatch.delenv("RAPTOR_LLM_SOCKET", raising=False)
    return AnthropicProvider(ModelConfig(
        provider="anthropic", model_name="claude-opus-5-5",
        api_key="test-key", max_tokens=4096,
    ))


def _response(text, stop_reason="end_turn"):
    texts = text if isinstance(text, list) else ([] if text is None else [text])
    return SimpleNamespace(
        content=[SimpleNamespace(type="text", text=value) for value in texts],
        stop_reason=stop_reason,
        model="claude-opus-5-5",
        usage=SimpleNamespace(
            input_tokens=100, output_tokens=50,
            cache_read_input_tokens=0, cache_creation_input_tokens=0,
        ),
    )


def test_opus55_uses_native_json_schema_and_preserves_admission(monkeypatch):
    provider = _provider(monkeypatch)
    requests = []

    def create(**request):
        requests.append(request)
        return _response('{"verdict":"validated"}')

    monkeypatch.setattr(provider.client.messages, "create", create)
    result = provider.generate_structured(
        "Review this finding", {"verdict": "string"}, "Trusted instructions",
        _governed_wire_token="owned-attempt",
        temperature=0.2,
    )
    assert result.result == {"verdict": "validated"}
    assert result.cost > 0
    assert provider.total_cost == result.cost
    assert requests[0]["extra_headers"][WIRE_HEADER] == "owned-attempt"
    assert requests[0]["system"][0]["text"] == "Trusted instructions"
    assert requests[0]["output_config"]["format"]["type"] == "json_schema"
    assert "verdict" in requests[0]["output_config"]["format"]["schema"]["properties"]
    assert "tool_choice" not in requests[0]
    assert "temperature" not in requests[0]


def test_opus55_audit_review_keeps_original_contract_with_compact_wire(monkeypatch):
    provider = _provider(monkeypatch)
    requests = []
    wire = _minimal_review_value(REVIEW_SCHEMA)
    wire["__raptor_optional_json"] = json.dumps({
        "spec_deviation": {
            "__raptor_optional_json": json.dumps({"expected": "stated behavior"}),
        },
    })

    def create(**request):
        requests.append(request)
        return _response(json.dumps(wire))

    monkeypatch.setattr(provider.client.messages, "create", create)
    result = provider.generate_structured("Review", REVIEW_SCHEMA)
    sent = requests[0]["output_config"]["format"]["schema"]
    assert set(sent["properties"]) == set(REVIEW_SCHEMA["required"]) | {
        "__raptor_optional_json"}
    assert result.result["spec_deviation"]["expected"] == "stated behavior"
    assert "__raptor_optional_json" not in result.result
    assert provider.total_cost == result.cost > 0


def test_opus55_per_call_stream_uses_sse_and_preserves_billing(monkeypatch):
    provider = _provider(monkeypatch)
    requests = []

    class Stream:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get_final_message(self):
            return _response('{"verdict":"validated"}')

    def stream(**request):
        requests.append(request)
        return Stream()

    def unexpected_create(**request):
        pytest.fail("per-call streaming used non-streaming create")

    monkeypatch.setattr(provider.client.messages, "stream", stream)
    monkeypatch.setattr(provider.client.messages, "create", unexpected_create)
    _streamify_messages_create(provider.client)

    result = provider.generate_structured(
        "Review", {"verdict": "string"}, stream=True,
    )
    assert result.result == {"verdict": "validated"}
    assert result.cost == provider.total_cost > 0
    assert requests[0]["output_config"]["format"]["type"] == "json_schema"
    assert "stream" not in requests[0]


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_opus55_failed_response_is_still_billed(monkeypatch, stop_reason):
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        provider.client.messages, "create",
        lambda **request: _response(None, stop_reason),
    )
    with pytest.raises(RuntimeError, match=stop_reason) as caught:
        provider.generate_structured("Review", {"verdict": "string"})
    assert provider.total_cost > 0
    assert provider.total_tokens == 150
    assert caught.value.billed_cost_usd == provider.total_cost
    assert caught.value.billed_tokens_total == provider.total_tokens
    assert bool(getattr(caught.value, "llm_truncation", False)) == (stop_reason == "max_tokens")


@pytest.mark.parametrize("text", [
    '{"verdict":"unfinished',
    ['{"verdict":"valid"}', '{"verdict":"unfinished'],
])
def test_opus55_invalid_json_is_billed_before_validation(monkeypatch, text):
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        provider.client.messages, "create",
        lambda **request: _response(text),
    )
    with pytest.raises(ValueError, match="Invalid JSON") as caught:
        provider.generate_structured("Review", {"verdict": "string"})
    assert provider.total_cost > 0
    assert provider.total_tokens == 150
    assert caught.value.billed_cost_usd == provider.total_cost
    assert caught.value.billed_tokens_total == provider.total_tokens
    assert provider.call_count == 1


def test_opus55_sdk_returns_truncated_response_before_local_parse(monkeypatch):
    import json

    provider = _provider(monkeypatch)
    import anthropic
    import httpx

    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={
            "id": "msg_test", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": '{"verdict":"unfinished'}],
            "stop_reason": "max_tokens", "stop_sequence": None,
            "usage": {"input_tokens": 100, "output_tokens": 50},
        })

    sdk = anthropic.Anthropic(
        api_key="test-key", base_url="https://local.invalid",
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(respond)),
    )
    monkeypatch.setattr(provider.client.messages, "create", sdk.messages.create)
    try:
        with pytest.raises(RuntimeError, match="max_tokens") as caught:
            provider.generate_structured("Review", {"verdict": "string"})
    finally:
        sdk.close()
    assert caught.value.llm_truncation is True
    assert caught.value.billed_cost_usd == provider.total_cost > 0
    assert caught.value.billed_tokens_total == provider.total_tokens == 150
    assert requests[0]["output_config"]["format"]["type"] == "json_schema"
    assert "tool_choice" not in requests[0]
