"""Text/schema transcript adoption retains replay's original provider block."""
import logging

import pytest

from core.llm.config import LLMConfig, ModelConfig
from core.llm.openai_responses import make_responses_client
from core.llm import client as client_module, transcript


def _config():
    return LLMConfig(primary_model=ModelConfig(provider="openai", model_name="gpt-4o", api_key="offline-test"), enable_caching=False, fallback_models=[])


def test_responses_factory_uses_actual_replay_without_provider_creation(monkeypatch, tmp_path):
    path = tmp_path / "transcript.jsonl"
    path.write_text('{"method":"generate","response":{"content":"offline"}}\n')
    session = transcript.TranscriptReplayer(path)
    monkeypatch.setattr(transcript, "active_transcript", lambda: session)
    entered = []
    original = client_module.create_provider
    def observe(config):
        entered.append(True)
        return original(config)
    monkeypatch.setattr(client_module, "create_provider", observe)
    client = make_responses_client(_config())
    assert isinstance(client, transcript.TranscriptLLMClient)
    assert client.transcript_session is session and client.providers == {}
    assert client.config.primary_model.api_key is None
    assert client._responses_route_constraint is None and client._responses_route_cache_namespace is None
    with pytest.raises(transcript.TranscriptError, match="forbidden"):
        client.primary_provider
    assert entered == [] and session.entries[0]["response"]["content"] == "offline"


def test_responses_factory_adopts_actual_recorder_without_eager_dispatch(monkeypatch, tmp_path, caplog):
    session = transcript.TranscriptRecorder(tmp_path / "transcript.jsonl")
    monkeypatch.setattr(transcript, "active_transcript", lambda: session)
    with caplog.at_level(logging.WARNING):
        client = make_responses_client(_config())
    assert isinstance(client, transcript.TranscriptLLMClient) and client.transcript_session is session
    assert "calls will NOT be recorded" not in caplog.text
    assert client.config.primary_model.openai_api == "responses"
    assert client.providers == {} and not session.path.exists()


def test_responses_factory_without_transcript_keeps_lazy_admission(monkeypatch, caplog):
    monkeypatch.setattr(transcript, "active_transcript", lambda: None)
    client = make_responses_client(_config())
    assert client.config.primary_model.openai_api == "responses"
    assert client.providers == {}
    assert client._prepared_admission_enabled is True
    assert "transcript" not in caplog.text.lower()
