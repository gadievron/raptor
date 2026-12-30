"""A provider that cannot be started is reported with its own reason."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.llm.config import ModelConfig
from core.testing.fake_llm import FakeStructuredProvider, make_test_client

_REASON = "the anthropic package is not installed"
_SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}


@pytest.fixture
def started(monkeypatch) -> list[str]:
    """The models for which a provider was requested; only "spare" starts."""
    models: list[str] = []

    def create(config: ModelConfig):
        models.append(config.model_name)
        if config.model_name != "spare":
            raise RuntimeError(_REASON)
        return FakeStructuredProvider({"verdict": "safe"})

    monkeypatch.setattr("core.llm.client.create_provider", create)
    return models


@pytest.mark.parametrize("structured", [False, True])
def test_the_error_names_the_reason(tmp_path: Path, started, structured) -> None:
    client = make_test_client(tmp_path, enable_caching=False)
    with pytest.raises(RuntimeError, match=_REASON):
        if structured:
            client.generate_structured("question", _SCHEMA)
        else:
            client.generate("question")
    assert started == ["test-primary"]


def test_a_fallback_model_answers_instead(tmp_path: Path, started) -> None:
    client = make_test_client(tmp_path, enable_caching=False)
    client.config.enable_fallback = True
    client.config.fallback_models = [
        ModelConfig(provider="anthropic", model_name="spare", api_key="not-used")]
    answer = client.generate_structured("question", _SCHEMA)
    assert answer.result == {"verdict": "safe"} and answer.model == "spare"
    assert started == ["test-primary", "spare"]


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("provider", ["openai", "anthropic", "gemini", "ollama"])
@pytest.mark.parametrize("address", [
    "http://10.0.0.5:hidden/v1", "http://user:1x/hidden@10.0.0.5/v1",
    "http://user:hidden[@10.0.0.5/v1", "http://user:hid\x01den@10.0.0.5/v1"])
def test_an_invalid_address_is_not_shown(
        tmp_path: Path, caplog, address, provider, structured) -> None:
    client = make_test_client(tmp_path, enable_caching=False)
    client.config.primary_model = ModelConfig(
        provider=provider, model_name="main", api_key="not-used", api_base=address)
    with caplog.at_level("DEBUG"), pytest.raises(RuntimeError) as failure:
        if structured:
            client.generate_structured("question", _SCHEMA)
        else:
            client.generate("question")
    assert "the address in api_base for main is not valid" in str(failure.value)
    cause = failure.value.__cause__
    assert isinstance(cause, ValueError) and cause.__cause__ is None and cause.__context__ is None
    shown = f"{failure.value} {cause} {caplog.text}"
    assert "hid" not in shown and "1x" not in shown


def test_an_invalid_address_from_the_environment_names_its_variable(monkeypatch) -> None:
    from core.llm.providers import create_provider

    monkeypatch.setenv("OPENAI_BASE_URL", "http://10.0.0.5:hidden/v1")
    with pytest.raises(ValueError, match="^the address in OPENAI_BASE_URL for main is not valid$"):
        create_provider(ModelConfig(provider="openai", model_name="main", api_key="not-used"))
