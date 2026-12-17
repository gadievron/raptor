"""Tests for ``LLMClient(pinned_model=…)`` — caller-pinned model mode.

When a caller signals it will override the model on every ``generate()``
call (via ``model_config=``), the previous code path resolved + advertised
the operator's default ``primary_model`` anyway.  The log read
``Primary model: gemini-2.5-pro`` even when every call would actually hit
Anthropic, plus the upstream thinking-model auto-resolution path fired
its own misleading ``Auto-selected thinking model: gemini…`` line.

Pinned mode short-circuits both: ``_pinned_llm_config`` selects the exact
configured model or calls its provider's builder (so the resolver's fall-through to
"whatever provider IS configured" can't substitute a different provider
for the pinned one), the fallback chain is empty, and the banner reflects
what's actually going to fire.
"""

from __future__ import annotations

import json
import logging
from contextlib import ExitStack
from types import ModuleType
from unittest.mock import MagicMock, patch

import pytest

import core.llm.client as _client_mod
from core.llm.client import LLMClient, _pinned_llm_config
from core.llm.model_brokers.tests.broker_fixtures import register_test_brokers
from core.testing.module_bindings import patch_module_attribute

_discovery_imports = ModuleType("discovery_fixture_imports")


@pytest.fixture(autouse=True)
def _owned_discovery_imports(monkeypatch):
    import core.llm.config as owner
    import core.llm.detection as detection
    from core.testing.llm_state import scoped_claudecode_discovery

    with scoped_claudecode_discovery(owner, detection) as imports:
        try:
            monkeypatch.setitem(globals(), "_discovery_imports", imports)
            yield
        finally:
            monkeypatch.undo()



@pytest.fixture(autouse=True)
def _reset_banner_flag(monkeypatch):
    """Pin fresh banner latches and restore the caller's values."""
    for name in (
        "_MODEL_BANNER_SHOWN", "_TRANSPORT_BANNER_SHOWN",
        "_UNCAPPED_BANNER_SHOWN", "_DEFAULT_CEILING_LOG_SHOWN",
    ):
        monkeypatch.setattr(_client_mod, name, False)


class _RaptorLogCapture:
    """Capture records sent to the ``raptor`` logger.

    RAPTOR's :class:`RaptorLogger` sets ``propagate=False`` on the
    ``raptor`` logger, so pytest's ``caplog`` (which hooks the root
    logger) never sees these records — attaching a handler directly
    is the workaround used throughout ``core/llm/tests/``.
    """

    def __enter__(self):
        self.records: list = []
        with ExitStack() as cleanup:
            self._h = logging.Handler()
            cleanup.callback(self._h.close)
            self._h.handle = lambda r: (self.records.append(r), True)[1]
            self._lg = logging.getLogger("raptor")
            cleanup.callback(self._lg.removeHandler, self._h)
            self._lg.addHandler(self._h)
            self._cleanup = cleanup.pop_all()
            return self

    def __exit__(self, *exc):
        return self._cleanup.__exit__(*exc)

    def messages(self) -> list:
        return [r.getMessage() for r in self.records]


def test_pinned_llm_config_anthropic_inference_from_claude_prefix(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-fake-key")
    cfg = _pinned_llm_config("claude-opus-4-8")
    assert cfg.primary_model.provider == "anthropic"
    assert cfg.primary_model.model_name == "claude-opus-4-8"
    assert cfg.primary_model.role == "code"
    assert cfg.fallback_models == []


def test_pinned_llm_config_explicit_provider_slash_model(monkeypatch):
    """``provider/model`` syntax strips the prefix and is authoritative."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-fake-key")
    cfg = _pinned_llm_config("anthropic/claude-sonnet-4-6")
    assert cfg.primary_model.provider == "anthropic"
    assert cfg.primary_model.model_name == "claude-sonnet-4-6"


def test_pinned_model_preserves_exact_reasoning_settings(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-6-sol",
        "reasoning_effort": "high", "timeout": 480,
    }]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")

    cfg = _pinned_llm_config("openai/gpt-6-sol")
    selected = cfg.primary_model
    assert selected.model_name == "gpt-6-sol"
    assert selected.reasoning_effort == "high"
    assert selected.timeout == 480
    assert selected.api_base == "https://api.openai.com/v1"
    assert cfg.fallback_models == []


def test_pinned_model_reuses_same_endpoint_provider_key(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-5.5", "api_key": "shared-key"},
        {"provider": "openai", "model": "gpt-6-sol", "reasoning_effort": "high"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.api_key == "shared-key"
    assert selected.reasoning_effort == "high"


def test_pinned_model_normalizes_peer_endpoint(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-5.5",
         "api_base": "https://api.openai.com/v1/", "api_key": "shared-key"},
        {"provider": "openai", "model": "gpt-6-sol"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.api_key == "shared-key"


def test_pinned_model_skips_bad_peers_and_reuses_explicit_provider_key(
    monkeypatch, tmp_path,
):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "custom", "model": "custom/model", "api_key": "other-key"},
        {"provider": "openai", "model": "gpt-5.5",
         "api_base": 123, "api_key": "bad-endpoint-key"},
        {"provider": "openai", "model": None, "api_key": "shared-key"},
        {"provider": "openai", "model": "gpt-6-sol"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    original = _client_mod._model_config_from_entry

    def native_only(entry):
        if entry.get("provider") == "custom":
            raise RuntimeError("unrelated broker registry failure")
        return original(entry)

    monkeypatch.setattr(_client_mod, "_model_config_from_entry", native_only)
    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.api_key == "shared-key"


def test_pinned_model_skips_invalid_selected_endpoint(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-6-sol", "api_base": 123},
        {"provider": "openai", "model": "gpt-6-sol", "timeout": 480},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.timeout == 480


def test_pinned_model_resolves_peer_ollama_host(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "ollama", "model": "llama3.1:8b",
         "api_key": "shared-key"},
        {"provider": "ollama", "model": "llama3.2:8b"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11435")

    selected = _pinned_llm_config("ollama/llama3.2:8b").primary_model
    assert selected.api_key == "shared-key"
    assert selected.api_base == "http://127.0.0.1:11435/v1"


@pytest.mark.parametrize("worker", [False, True])
def test_pinned_broker_peer_uses_default_endpoint_without_restoring_worker_key(
    monkeypatch, tmp_path, worker,
):
    register_test_brokers(monkeypatch)
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "examplebroker", "model": "peer-model",
         "api_key": "shared-key"},
        {"provider": "examplebroker", "model": "selected-model"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.delenv("EXAMPLEBROKER_API_KEY", raising=False)
    if worker:
        monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/tmp/unused-raptor-test.sock")
    else:
        monkeypatch.delenv("RAPTOR_LLM_SOCKET", raising=False)

    selected = _pinned_llm_config("examplebroker/selected-model").primary_model
    assert selected.api_base == "https://api.example.invalid/v1"
    assert selected.api_key == (None if worker else "shared-key")


def test_pinned_model_does_not_share_key_with_other_endpoint(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-5.5", "api_key": "public-key"},
        {"provider": "openai", "model": "gpt-6-sol",
         "api_base": "https://gateway.example.invalid/v1"},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.api_key is None
    assert selected.api_base == "https://gateway.example.invalid/v1"


def test_pinned_model_infers_provider_for_exact_entry(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"model": "gpt-6-sol", "reasoning_effort": "high", "timeout": 480},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.provider == "openai"
    assert selected.reasoning_effort == "high"
    assert selected.timeout == 480


def test_pinned_model_skips_malformed_exact_entry(monkeypatch, tmp_path):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-6-sol", "max_output": "bad"},
        {"provider": "openai", "model": "gpt-6-sol", "timeout": 480},
    ]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")

    selected = _pinned_llm_config("openai/gpt-6-sol").primary_model
    assert selected.timeout == 480
    assert isinstance(selected.max_tokens, int)


def test_pinned_llm_config_inference_table(monkeypatch):
    """Bare-name inference: claude*→anthropic, gpt*→openai, *gemini*→gemini,
    everything else→anthropic (conservative default)."""
    # Make every provider's env-key probe succeed so the builder doesn't
    # influence the resolved provider.
    for v in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(v, "test-fake-key")
    cases = [
        ("claude-opus-4-8",        "anthropic"),
        ("claude-haiku-4-5",       "anthropic"),
        ("gpt-4o-mini",            "openai"),
        ("gemini-2.5-pro",         "gemini"),
        ("anthropic/claude-opus",  "anthropic"),
        ("openai/gpt-5",           "openai"),
    ]
    for name, expected in cases:
        cfg = _pinned_llm_config(name)
        assert cfg.primary_model.provider == expected, name


def test_pinned_llm_config_no_credentials_returns_bare_config():
    """When the inferred provider has no env credentials, returns a bare
    uncredentialed ModelConfig with the pinned name (does NOT fall through
    to a different provider — that lenient behaviour is what caused the
    misleading gemini banner the fix is removing)."""
    cfg = _pinned_llm_config("anthropic/claude-opus-4-8")  # explicit pin, no key
    assert cfg.primary_model.provider == "anthropic"
    assert cfg.primary_model.model_name == "claude-opus-4-8"
    assert cfg.fallback_models == []


def test_pinned_llm_config_provider_name_uses_provider_builder(monkeypatch):
    """A pin that names a PROVIDER ("claudecode") uses that provider
    builder's config verbatim — including its own model_name — instead
    of falling through provider inference to a keyless anthropic config
    that dies with an SDK auth error at call time."""
    monkeypatch.setenv("RAPTOR_CC_MODEL", "claude-opus-4-7")
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which',
        lambda name: "/usr/bin/claude" if name == "claude" else None,
    )
    cfg = _pinned_llm_config("claudecode")
    assert cfg.primary_model.provider == "claudecode"
    assert cfg.primary_model.model_name == "claude-opus-4-7"
    assert cfg.fallback_models == []


def test_pinned_llm_config_provider_name_unavailable_raises(monkeypatch):
    """Provider-name pin whose backend is absent fails loudly at
    construction instead of synthesising a config for the wrong provider."""
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda name: None)
    with pytest.raises(ValueError, match="claudecode"):
        _pinned_llm_config("claudecode")


@patch("core.llm.detection.detect_llm_availability")
def test_llmclient_pinned_banner_suppresses_default_primary(mock_detect, monkeypatch):
    """With ``pinned_model``, banner reports the pin instead of the
    operator's auto-resolved primary, and skips the misleading "Primary
    model:" / "Fallback models:" lines."""
    mock_detect.return_value = MagicMock(
        external_llm=True, claude_code=False, llm_available=True,
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-fake-key")
    with _RaptorLogCapture() as cap:
        LLMClient(pinned_model="claude-opus-4-8")
    msgs = cap.messages()
    assert any("Pinned model: claude-opus-4-8" in m for m in msgs), msgs
    assert not any(m.startswith("Primary model:") for m in msgs), msgs
    assert not any(m.startswith("Fallback models:") for m in msgs), msgs


@patch("core.llm.detection.detect_llm_availability")
def test_llmclient_default_banner_unchanged(mock_detect, monkeypatch):
    """Without ``pinned_model``, banner behaviour is unchanged — the fix is
    additive (no regression for callers that don't opt in)."""
    mock_detect.return_value = MagicMock(
        external_llm=True, claude_code=False, llm_available=True,
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-fake-key")
    with _RaptorLogCapture() as cap:
        LLMClient()
    msgs = cap.messages()
    assert (any(m.startswith("Primary model:") for m in msgs)
            or any("no primary model" in m for m in msgs)), msgs


class TestPinnedMaxTokensCap:
    """The pinned model's own published output cap must win over the
    base config's value — ``max(base, pinned)`` sent the base model's
    larger limit to a smaller-cap pinned model, a non-retryable 400 on
    every call."""

    @staticmethod
    def _install_base(monkeypatch, max_tokens: int):
        import core.llm.config as cfg_mod
        from core.llm.config import ModelConfig
        base = ModelConfig(
            provider="anthropic", model_name="claude-base-model",
            api_key="test-fake-key", max_tokens=max_tokens,
        )
        monkeypatch.setitem(
            cfg_mod._PROVIDER_BUILDERS, "anthropic", lambda: base,
        )

    @staticmethod
    def _install_limits(monkeypatch, table: dict):
        import core.llm.model_data as model_data
        monkeypatch.setattr(
            model_data, "resolve_model_limits",
            lambda name: table.get(name),
        )

    def test_smaller_cap_pinned_model_gets_its_own_cap(self, monkeypatch):
        self._install_base(monkeypatch, max_tokens=64000)
        self._install_limits(monkeypatch, {
            "claude-small-test": {"max_output": 8192, "max_context": 200000},
        })
        cfg = _pinned_llm_config("anthropic/claude-small-test")
        assert cfg.primary_model.max_tokens == 8192

    def test_larger_cap_pinned_model_not_clamped_by_base(self, monkeypatch):
        """Other direction: the original max() intent — a base config
        sized for a small default model must not clamp a pinned model
        with a larger published cap."""
        self._install_base(monkeypatch, max_tokens=4096)
        self._install_limits(monkeypatch, {
            "claude-big-test": {"max_output": 32000, "max_context": 200000},
        })
        cfg = _pinned_llm_config("anthropic/claude-big-test")
        assert cfg.primary_model.max_tokens == 32000

    def test_unknown_model_keeps_base_value(self, monkeypatch):
        """No published limits: the base's operator-sized value beats
        the blind 4096 floor (pre-fix behaviour preserved)."""
        self._install_base(monkeypatch, max_tokens=64000)
        self._install_limits(monkeypatch, {})
        cfg = _pinned_llm_config("anthropic/claude-unknown-test")
        assert cfg.primary_model.max_tokens == 64000


def test_pinned_llm_config_tolerates_non_dict_config_entries(monkeypatch):
    """_read_config_models deliberately passes non-dict entries
    through; a stray string/number in the operator's models.json must
    degrade to a skip (like every sibling consumer), not an
    AttributeError from every LLMClient(pinned_model=...)."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    entries = [
        "garbage-string-entry",
        42,
        {"provider": "anthropic", "model": "claude-opus-4-8",
         "api_key": "test-fake-key"},
    ]
    monkeypatch.setattr(
        "core.llm.config._get_configured_models", lambda: list(entries),
    )
    # Shorthand resolution walks configured model names; credential
    # discovery walks provider entries — both paths must skip the
    # non-dict entries and land on the real one.
    cfg = _pinned_llm_config("claude-opus-4-8")
    assert cfg.primary_model is not None
    assert cfg.primary_model.provider == "anthropic"
    assert cfg.primary_model.api_key == "test-fake-key"
