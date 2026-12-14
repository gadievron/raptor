"""Configuration and structured output mode for OpenAI reasoning models."""

import json

import pytest

from core.llm import config as llm_config
from core.llm.config import ModelConfig, _build_fast_model_for, _model_config_from_entry
from core.llm.dispatcher import client as dispatcher_client
from core.llm.model_data import PROVIDER_ENDPOINTS
from core.llm.providers import OpenAICompatibleProvider, _openai_sampling_kwargs


def test_configured_high_effort_uses_json_review_and_default_endpoint(
    monkeypatch, tmp_path
):
    instructor = pytest.importorskip("instructor")
    pytest.importorskip("openai")

    models = tmp_path / "models.json"
    models.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "provider": "openai",
                        "model": "gpt-6-sol",
                        "role": "thinking",
                        "reasoning_effort": "high",
                    }
                ]
            }
        )
    )
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")
    monkeypatch.setattr(llm_config, "_cached_thinking_model", None)
    monkeypatch.setattr(llm_config, "_thinking_model_checked", False)

    selected = llm_config._get_best_thinking_model()
    assert selected is not None
    assert selected.reasoning_effort == "high"
    assert selected.api_base == PROVIDER_ENDPOINTS["openai"]

    provider = OpenAICompatibleProvider(selected)
    assert provider.instructor_client.mode is instructor.Mode.JSON
    assert provider._tool_use_unsupported is True
    assert _openai_sampling_kwargs(
        selected.model_name,
        1000,
        reasoning_effort=selected.reasoning_effort,
    ) == {"max_completion_tokens": 1000, "reasoning_effort": "high"}


def test_custom_openai_base_is_preserved():
    selected = _model_config_from_entry(
        {
            "provider": "openai",
            "model": "gpt-6-sol",
            "api_base": "https://example.invalid/v1",
            "reasoning_effort": "high",
        }
    )
    assert selected.api_base == "https://example.invalid/v1"
    assert selected.reasoning_effort == "high"


def test_default_gpt6_sol_effort_uses_json_mode():
    instructor = pytest.importorskip("instructor")
    pytest.importorskip("openai")

    provider = OpenAICompatibleProvider(
        ModelConfig(
            provider="openai",
            model_name="gpt-6-sol",
            api_key="inert",
        )
    )
    assert provider.instructor_client.mode is instructor.Mode.JSON
    assert provider._tool_use_unsupported is True


def test_fast_openai_model_uses_dispatcher_for_default_endpoint(monkeypatch):
    openai = pytest.importorskip("openai")
    pytest.importorskip("instructor")

    routed_client = openai.OpenAI(api_key="inert")
    calls = []

    def route(*, timeout):
        calls.append(timeout)
        return routed_client

    monkeypatch.setattr(dispatcher_client, "make_openai_client", route)
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/tmp/unused-raptor-test.sock")
    fast = _build_fast_model_for(
        ModelConfig(
            provider="openai",
            model_name="gpt-6-sol",
            api_base=PROVIDER_ENDPOINTS["openai"],
            api_key=None,
        )
    )
    assert fast is not None
    assert fast.api_base == PROVIDER_ENDPOINTS["openai"]

    provider = OpenAICompatibleProvider(fast)
    assert provider.client is routed_client
    assert calls == [fast.timeout]
    routed_client.close()


def test_custom_openai_endpoint_bypasses_dispatcher(monkeypatch):
    pytest.importorskip("openai")
    pytest.importorskip("instructor")

    def unexpected_route(*, timeout):
        raise AssertionError("custom endpoint must use direct SDK")

    monkeypatch.setattr(dispatcher_client, "make_openai_client", unexpected_route)
    monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/tmp/unused-raptor-test.sock")
    provider = OpenAICompatibleProvider(
        ModelConfig(
            provider="openai",
            model_name="gpt-6-sol",
            api_key="inert",
            api_base="https://gateway.example.invalid/v1",
        )
    )
    assert (
        str(provider.client.base_url).rstrip("/")
        == "https://gateway.example.invalid/v1"
    )
    provider.client.close()
