"""Experimental Responses clients must never bypass transcript replay."""
import logging

import pytest

from core.llm.config import LLMConfig, ModelConfig
from core.llm.client import LLMClient
from core.llm.openai_responses import make_responses_client
from core.llm import transcript


def _config():
    return LLMConfig(primary_model=ModelConfig(provider="openai", model_name="gpt-4o", api_key="offline-test"), enable_caching=False, fallback_models=[])


def test_responses_factory_refuses_actual_replay_before_client_creation(monkeypatch, tmp_path):
    path = tmp_path / "transcript.jsonl"
    path.write_text('{"method":"generate","response":{"content":"offline"}}\n')
    session = transcript.TranscriptReplayer(path)
    monkeypatch.setattr(transcript, "active_transcript", lambda: session)
    entered = []
    original = LLMClient.__init__
    def observe(self, *args, **kwargs):
        entered.append(True)
        return original(self, *args, **kwargs)
    monkeypatch.setattr(LLMClient, "__init__", observe)
    with pytest.raises(transcript.TranscriptError, match="transcript"):
        make_responses_client(_config())
    assert entered == []
    assert session.entries[0]["response"]["content"] == "offline"


def test_responses_factory_warns_actual_recorder_without_claiming_recording(monkeypatch, tmp_path, caplog):
    session = transcript.TranscriptRecorder(tmp_path / "transcript.jsonl")
    monkeypatch.setattr(transcript, "active_transcript", lambda: session)
    with caplog.at_level(logging.WARNING):
        client = make_responses_client(_config())
    assert "calls will NOT be recorded" in caplog.text
    assert client.config.primary_model.openai_api == "responses"
    assert client.providers == {} and not session.path.exists()


def test_responses_factory_without_transcript_keeps_lazy_admission(monkeypatch, caplog):
    monkeypatch.setattr(transcript, "active_transcript", lambda: None)
    client = make_responses_client(_config())
    assert client.config.primary_model.openai_api == "responses"
    assert client.providers == {}
    assert client._prepared_admission_enabled is True
    assert "transcript" not in caplog.text.lower()
