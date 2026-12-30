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
