"""Synthetic constructor controls; no private replay cases are discovered."""

from __future__ import annotations

import contextlib
import os
import socket
import sys
from pathlib import Path
from unittest import mock

import pytest


@pytest.fixture(scope="module")
def replay_eval():
    """Use the public diagnostic helpers through their normal module identity."""
    previous_path = sys.path
    try:
        sys.path = [str(Path(__file__).resolve().parent), *previous_path]
        import replay_eval as module

        expected_source = Path(__file__).with_name("replay_eval.py").resolve()
        if module.__file__ is None or Path(module.__file__).resolve() != expected_source:
            raise ImportError("replay_eval resolved outside the repository")
        if (module.__spec__ is None or module.__spec__.origin is None
                or Path(module.__spec__.origin).resolve() != expected_source):
            raise ImportError("replay_eval has a foreign import origin")
    finally:
        sys.path = previous_path
    return module


@pytest.fixture(autouse=True)
def isolated_constructor_banners():
    import core.llm.client as client_mod
    from core.testing.module_state import isolated_module_state

    # Every constructor can update both process banners. Own the exact
    # incoming values until teardown, including failed test bodies.
    with isolated_module_state(client_mod, {
        "_MODEL_BANNER_SHOWN": False,
        "_TRANSPORT_BANNER_SHOWN": False,
    }):
        yield


def _synthetic_trail(path):
    from core.llm.providers import LLMResponse
    from core.llm.transcript import TranscriptRecorder

    TranscriptRecorder(path).record_generate(
        "synthetic prompt", None, None, {},
        LLMResponse(content="synthetic answer", model="synthetic-model",
                    provider="synthetic", tokens_used=0, cost=0.0,
                    finish_reason="stop"),
    )


def test_cold_replay_construction_never_attempts_inventory_or_transport(
    tmp_path, monkeypatch, replay_eval,
):
    import httpx
    import requests

    import core.llm.client as client_mod
    import core.llm.detection as detection
    import core.llm.egress as egress
    import core.llm.model_resolution as resolution
    import core.llm.transcript as transcript
    from core.llm.config import LLMConfig, ModelConfig
    from core.testing.module_state import isolated_module_state

    home = tmp_path / "home"
    home.mkdir()
    config_path = tmp_path / "models.json"
    config_path.write_text(
        '{"models":[{"provider":"anthropic","model":"synthetic-alias",'
        '"api_key":"synthetic-not-a-credential"}]}', encoding="utf-8",
    )
    config_path.chmod(0o600)
    trail = tmp_path / "synthetic-replay.jsonl"
    _synthetic_trail(trail)
    attempts: list[str] = []

    def deny(label):
        def fail(*args, **kwargs):
            # Retain no request arguments, headers, paths or credentials.
            attempts.append(label)
            raise AssertionError("unexpected " + label)
        return fail

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, {
            "HOME": str(home), "PATH": "",
            "RAPTOR_DIR": str(Path(__file__).resolve().parents[2]),
            "RAPTOR_CONFIG": str(config_path), "RAPTOR_LLM_CACHE": "off",
            "XDG_DATA_HOME": str(tmp_path / "data"),
            "RAPTOR_LLM_TRANSCRIPT": "replay:" + str(trail),
        }, clear=True))
        stack.enter_context(isolated_module_state(detection, {
            "_cached_llm_availability": None,
            "_ollama_checked": False,
            "_cached_ollama_models": None,
            "_SDK_AVAILABILITY": dict.fromkeys(detection._SDK_IMPORTS, False),
        }))
        for name in detection._SDK_IMPORTS:
            if name in vars(detection):
                monkeypatch.delattr(detection, name)
        stack.enter_context(isolated_module_state(resolution, {
            "_INVENTORY": None, "_INVENTORY_PROBED": False,
            "_LOGGED_RESOLUTIONS": set(),
        }, lock=resolution._INVENTORY_LOCK))
        stack.enter_context(isolated_module_state(transcript, {
            "_active": None, "_active_resolved": False,
        }, lock=transcript._active_lock))
        stack.enter_context(mock.patch.object(
            requests.sessions.Session, "request", deny("requests"),
        ))
        stack.enter_context(mock.patch.object(httpx.Client, "send", deny("httpx")))

        async def deny_async(*args, **kwargs):
            attempts.append("httpx_async")
            raise AssertionError("unexpected httpx_async")

        stack.enter_context(mock.patch.object(httpx.AsyncClient, "send", deny_async))
        for name in ("connect", "connect_ex"):
            stack.enter_context(mock.patch.object(socket.socket, name, deny("socket_" + name)))
        stack.enter_context(mock.patch.object(
            socket, "create_connection", deny("socket_create_connection"),
        ))
        stack.enter_context(mock.patch.object(
            socket, "getaddrinfo", deny("socket_getaddrinfo"),
        ))
        stack.enter_context(mock.patch.object(
            client_mod, "create_provider", deny("provider_factory"),
        ))
        stack.enter_context(mock.patch.object(
            egress, "enable_llm_egress_or_degrade", deny("egress_startup"),
        ))

        # Actual parsing/resolution must reach the fail-on-call ledger.
        # Its resolver catches the exception, so an outside ledger is vital.
        detection._config_has_keyed_models()
        assert attempts == ["requests"]
        assert resolution._INVENTORY_PROBED is True
        with resolution._INVENTORY_LOCK:
            resolution._INVENTORY = None
            resolution._INVENTORY_PROBED = False
            resolution._LOGGED_RESOLUTIONS = set()
        detection._cached_llm_availability = None
        detection._ollama_checked = False
        detection._cached_ollama_models = None
        attempts.clear()

        with replay_eval._hermetic_loop_env(tmp_path, trail):
            client = transcript.build_llm_client(
                LLMConfig(primary_model=None, fallback_models=[]),
            )
            assert type(client) is transcript.TranscriptLLMClient
            assert isinstance(client.transcript_session, transcript.TranscriptReplayer)
            assert client.config.primary_model.provider == "replay"
            assert client.generate("synthetic prompt").content == "synthetic answer"
            with pytest.raises(transcript.TranscriptReplayMiss):
                client.generate("unrecorded synthetic prompt")
            with pytest.raises(transcript.TranscriptError, match="provider dispatch is forbidden"):
                client._get_provider(ModelConfig(provider="synthetic", model_name="synthetic"))
            assert client.providers == {}
            assert client.total_cost == 0
            assert client.config.fallback_models == []
            assert client.config.specialized_models == {}
            assert client.config.enable_fallback is False
            assert client.config.enable_caching is False
            assert client.config.scorecard_enabled is False
            assert attempts == []


@pytest.mark.parametrize("configured", [False, True])
def test_direct_replay_constructor_normalizes_routing_without_discovery(
    tmp_path, monkeypatch, configured,
):
    import core.llm.detection as detection
    import core.llm.egress as egress
    from core.llm.config import LLMConfig, ModelConfig
    from core.llm.transcript import TranscriptLLMClient, TranscriptReplayer

    trail = tmp_path / "synthetic-replay.jsonl"
    _synthetic_trail(trail)
    attempts: list[str] = []

    def deny(*args, **kwargs):
        attempts.append("startup")
        raise AssertionError("replay attempted live initialization")

    monkeypatch.setattr(detection, "detect_llm_availability", deny)
    monkeypatch.setattr(egress, "enable_llm_egress_or_degrade", deny)
    config = None
    if configured:
        live = ModelConfig(provider="anthropic", model_name="synthetic-live-model",
                           api_key="synthetic-not-a-credential")
        config = LLMConfig(primary_model=live, fallback_models=[live],
                           specialized_models={"synthetic": live},
                           enable_caching=True, enable_fallback=True)
    client = TranscriptLLMClient(config, session=TranscriptReplayer(trail))
    assert client.config.primary_model.provider == "replay"
    assert client.config.fallback_models == []
    assert client.config.specialized_models == {}
    assert client.config.enable_caching is False
    assert client.config.enable_fallback is False
    assert attempts == []


@pytest.mark.parametrize("client_kind", ["record", "plain-marker"])
def test_record_and_plain_marker_clients_keep_normal_startup_hooks(
    tmp_path, monkeypatch, client_kind,
):
    import core.llm.detection as detection
    import core.llm.egress as egress
    from core.llm.client import LLMClient
    from core.llm.config import LLMConfig, ModelConfig
    from core.llm.transcript import TranscriptLLMClient, TranscriptRecorder

    calls: list[str] = []

    def proxy(config):
        calls.append("egress")

    def availability():
        calls.append("availability")
        return detection.LLMAvailability(False, False, False)

    monkeypatch.setattr(egress, "enable_llm_egress_or_degrade", proxy)
    monkeypatch.setattr(detection, "detect_llm_availability", availability)
    config = LLMConfig(primary_model=ModelConfig(provider="synthetic", model_name="synthetic"),
                       fallback_models=[], enable_caching=False, scorecard_enabled=False)
    if client_kind == "record":
        client = TranscriptLLMClient(config, session=TranscriptRecorder(tmp_path / "record.jsonl"))
    else:
        class PlainMarkerClient(LLMClient):
            _transcript_seam_construction = True

        client = PlainMarkerClient(config)
    assert client.config is config
    assert calls == ["egress", "availability"]
