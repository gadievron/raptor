"""Opus 5.5 uses native JSON output because forced tool use is unsupported."""

from types import SimpleNamespace

import pytest

from core.llm.config import ModelConfig
from core.llm.prepared_admission import WIRE_HEADER
from core.llm.providers import AnthropicProvider


def test_opus55_selects_native_json_without_optional_sdks(monkeypatch):
    provider = AnthropicProvider.__new__(AnthropicProvider)
    provider.config = ModelConfig(provider="anthropic", model_name="claude-opus-5-5")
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


def _provider(monkeypatch):
    pytest.importorskip("anthropic")
    pytest.importorskip("instructor")
    monkeypatch.delenv("RAPTOR_LLM_SOCKET", raising=False)
    return AnthropicProvider(ModelConfig(
        provider="anthropic", model_name="claude-opus-5-5",
        api_key="test-key", max_tokens=4096,
    ))


def _response(parsed, stop_reason="end_turn"):
    return SimpleNamespace(
        parsed_output=parsed,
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

    def parse(**request):
        requests.append(request)
        return _response(request["output_format"](verdict="validated"))

    monkeypatch.setattr(provider.client.messages, "parse", parse)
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
    assert "tool_choice" not in requests[0]
    assert "temperature" not in requests[0]


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_opus55_failed_response_is_still_billed(monkeypatch, stop_reason):
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        provider.client.messages, "parse",
        lambda **request: _response(None, stop_reason),
    )
    with pytest.raises(RuntimeError, match=stop_reason):
        provider.generate_structured("Review", {"verdict": "string"})
    assert provider.total_cost > 0
    assert provider.total_tokens == 150
