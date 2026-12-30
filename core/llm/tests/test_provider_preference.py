"""Tests for explicit provider preference and the Claude Code
fallthrough in :func:`core.llm.config._get_default_primary_model`,
plus the :attr:`LLMClient.primary_provider` accessor.

The substrate's autodetection order has historically been Anthropic-
first by convention. Consumers (e.g. cve-diff) that *rely* on that
preference should express it explicitly via ``prefer=`` rather than
depend on coincidence — otherwise their behaviour silently regresses
if the default order is ever re-tuned. This file pins the resolution
contract.
"""

from __future__ import annotations

import pytest

from core.llm.config import (
    LLMConfig,
    ModelConfig,
    _get_default_primary_model,
)


from types import ModuleType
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


# ---------------------------------------------------------------------------
# Test fixtures — strip env so each test sees a clean slate
# ---------------------------------------------------------------------------


@pytest.fixture
def clean_env(monkeypatch):
    """Strip every LLM-related env var so each test starts from an
    empty environment. Tests opt in to specific keys via setenv.

    Beyond the four classic provider keys, strip the Bedrock-era
    family: ``_build_bedrock_config`` returns a config from
    ``AWS_BEARER_TOKEN_BEDROCK`` alone (and ``bedrock`` sits in
    ``_DEFAULT_PROVIDER_ORDER``), so an ambient bearer token on a
    Bedrock-configured host flipped the nothing-available and
    claudecode-fallthrough assertions. Same scrub family as the
    dispatcher conftest (core/llm/dispatcher/tests/conftest.py),
    plus the dispatcher-route socket and the claudecode model pin.
    """
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
                "MISTRAL_API_KEY",
                # Bedrock family (dispatcher-conftest precedent)
                "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
                "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK",
                "AWS_ENDPOINT_URL_BEDROCK", "CLAUDE_CODE_USE_BEDROCK",
                # Dispatcher route + claudecode model resolution pins
                "RAPTOR_LLM_SOCKET", "RAPTOR_CC_MODEL",
                "RAPTOR_CC_PIN_MODEL"):
        monkeypatch.delenv(var, raising=False)
    # An entry of an ambient models.json can be the main model too.
    monkeypatch.setattr("core.llm.config._get_configured_models", list)
    yield monkeypatch


@pytest.fixture
def no_thinking_model(monkeypatch):
    """Disable the operator's thinking-model lookup so tests that
    care about env-var fallthrough aren't surprised by a config-file
    setup on the developer's machine."""
    monkeypatch.setattr(
        "core.llm.config._get_best_thinking_model",
        lambda: None,
    )


@pytest.fixture
def no_claudecode(monkeypatch):
    """Pretend ``claude`` isn't on PATH so the ultimate fallback
    is None rather than ClaudeCodeLLMProvider."""
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda _bin: None)


@pytest.fixture
def no_ollama(monkeypatch):
    """Pretend Ollama isn't running."""
    monkeypatch.setattr(
        "core.llm.config._get_available_ollama_models",
        list,
    )


# ---------------------------------------------------------------------------
# Default order — Anthropic > OpenAI > Gemini > Mistral > Ollama > CC
# ---------------------------------------------------------------------------


def test_default_order_picks_anthropic_when_only_anthropic_key(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    clean_env.setenv("ANTHROPIC_API_KEY", "test-key")
    config = _get_default_primary_model()
    assert config is not None
    assert config.provider == "anthropic"


def test_default_order_picks_openai_when_no_anthropic(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    clean_env.setenv("OPENAI_API_KEY", "test-key")
    config = _get_default_primary_model()
    assert config is not None
    assert config.provider == "openai"


def test_default_order_picks_anthropic_over_openai_when_both(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """Convention: Anthropic first when both are available. This is
    what consumers like cve-diff *coincidentally* depend on today —
    explicit ``prefer="anthropic"`` is the architecturally correct
    way to express it (covered below)."""
    clean_env.setenv("ANTHROPIC_API_KEY", "a-key")
    clean_env.setenv("OPENAI_API_KEY", "o-key")
    config = _get_default_primary_model()
    assert config.provider == "anthropic"


def test_default_returns_none_when_nothing_available(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """Pre-Phase-2 behaviour preserved: ``None`` when no provider
    is reachable."""
    config = _get_default_primary_model()
    assert config is None


# ---------------------------------------------------------------------------
# Claude Code fallthrough — works without any API key
# ---------------------------------------------------------------------------


def test_claudecode_fallthrough_when_no_external_llm(
    clean_env, no_thinking_model, no_ollama, monkeypatch,
) -> None:
    """The keyless case: no API keys, no Ollama, but ``claude`` on
    PATH. The resolver falls through to ClaudeCodeLLMProvider so
    tool-using consumers can still operate."""
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda b: "/usr/bin/claude" if b == "claude" else None)
    config = _get_default_primary_model()
    assert config is not None
    assert config.provider == "claudecode"
    assert config.api_key is None       # no key needed for CC subprocess


def test_claudecode_only_used_as_last_resort(
    clean_env, no_thinking_model, no_ollama, monkeypatch,
) -> None:
    """When *any* API key is set, the resolver picks the API path
    over Claude Code — CC is slower (subprocess + JSON-protocol
    synthesis for tool-use) so it's the absolute last resort."""
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda b: "/usr/bin/claude" if b == "claude" else None)
    clean_env.setenv("MISTRAL_API_KEY", "test-key")
    config = _get_default_primary_model()
    assert config.provider == "mistral"        # not "claudecode"


# ---------------------------------------------------------------------------
# Explicit preference — consumer-driven
# ---------------------------------------------------------------------------


def test_prefer_anthropic_when_anthropic_available(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """``prefer="anthropic"`` returns Anthropic when its env var is
    set — straightforward case."""
    clean_env.setenv("ANTHROPIC_API_KEY", "a-key")
    clean_env.setenv("OPENAI_API_KEY", "o-key")
    config = _get_default_primary_model(prefer="anthropic")
    assert config.provider == "anthropic"


def test_prefer_overrides_default_order(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """When operator has Anthropic+Mistral keys both set,
    ``prefer="mistral"`` picks Mistral — explicit preference beats
    the Anthropic-first default order."""
    clean_env.setenv("ANTHROPIC_API_KEY", "a-key")
    clean_env.setenv("MISTRAL_API_KEY", "m-key")
    config = _get_default_primary_model(prefer="mistral")
    assert config.provider == "mistral"


def test_prefer_falls_through_when_preferred_unavailable(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """Preference is lenient — when the preferred provider isn't
    reachable, the resolver falls through to the default order. This
    is "I prefer X but give me something that works" semantics."""
    clean_env.setenv("OPENAI_API_KEY", "o-key")    # no Anthropic
    config = _get_default_primary_model(prefer="anthropic")
    assert config.provider == "openai"


def test_prefer_list_tries_each_in_order(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """Multi-provider preference: try each in order; first available
    wins."""
    clean_env.setenv("MISTRAL_API_KEY", "m-key")     # only mistral
    config = _get_default_primary_model(
        prefer=["anthropic", "openai", "mistral"]
    )
    assert config.provider == "mistral"


def test_unknown_preferred_provider_silently_skipped(
    clean_env, no_thinking_model, no_claudecode, no_ollama, monkeypatch,
) -> None:
    """A preferred provider name that doesn't match any builder
    (typo, deprecated provider) logs a warning but falls through
    to the rest — better than failing an entire run for a typo.

    Cluster 728 strengthens the assertion: pre-fix the test only
    checked the fallback succeeded (`config.provider == "openai"`),
    not that the WARNING was actually logged. A regression that
    silently dropped the unknown name without warning would still
    pass — the operator wouldn't see "you typed `nonexistent`,
    we ignored it and used openai" and might continue thinking
    their preference was honoured.

    Wrap `logger.warning` directly to capture calls — the
    framework "raptor" logger has `propagate=False` and a
    pre-attached console handler bound to the original stderr
    fd, which defeats both caplog (no propagation) and capsys
    (handler bypasses pytest's stderr swap). The wrap is the
    one channel that always works.
    """
    import core.llm.config as _config_mod
    captured_warnings: list[str] = []
    real_warning = _config_mod.logger.warning

    def _capture(message, *args, **kwargs):
        captured_warnings.append(str(message))
        return real_warning(message, *args, **kwargs)

    monkeypatch.setattr(_config_mod.logger, "warning", _capture)

    clean_env.setenv("OPENAI_API_KEY", "o-key")
    config = _get_default_primary_model(
        prefer=["nonexistent", "openai"]
    )
    assert config.provider == "openai"
    matching = [m for m in captured_warnings if "nonexistent" in m]
    assert matching, (
        f"expected a logger.warning mentioning 'nonexistent'; "
        f"got: {captured_warnings!r}"
    )


def test_prefer_falls_through_to_claudecode(
    clean_env, no_thinking_model, no_ollama, monkeypatch,
) -> None:
    """Keyless preference: cve-diff says ``prefer="anthropic"``,
    operator has nothing set up, ``claude`` is on PATH → CC subprocess.
    The complete fallback chain ends here."""
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda b: "/usr/bin/claude" if b == "claude" else None)
    config = _get_default_primary_model(prefer="anthropic")
    assert config.provider == "claudecode"


# ---------------------------------------------------------------------------
# Operator thinking-model interaction with prefer
# ---------------------------------------------------------------------------


def test_thinking_model_beats_env_var_default(
    clean_env, no_claudecode, no_ollama, monkeypatch,
) -> None:
    """Operator's explicit thinking-model config beats env-var
    default-order. If operator has Gemini in models.json AND has
    OPENAI_API_KEY env var, default-order returns Gemini (the
    explicit choice) not OpenAI (just an env var)."""
    fake_thinking = ModelConfig(
        provider="gemini",
        model_name="gemini-2.5-pro",
        api_key="fake",
        api_base="https://generativelanguage.googleapis.com/v1beta/openai",
    )
    monkeypatch.setattr(
        "core.llm.config._get_best_thinking_model",
        lambda: fake_thinking,
    )
    clean_env.setenv("OPENAI_API_KEY", "o-key")
    config = _get_default_primary_model()
    assert config.provider == "gemini"


def test_prefer_env_var_beats_operator_thinking_model(
    clean_env, no_claudecode, no_ollama, monkeypatch,
) -> None:
    """When consumer says prefer="anthropic" and Anthropic IS
    available via env var, that beats the operator's thinking model
    — the consumer's explicit signal is the strongest signal."""
    fake_thinking = ModelConfig(
        provider="gemini",
        model_name="gemini-2.5-pro",
        api_key="fake",
        api_base="https://generativelanguage.googleapis.com/v1beta/openai",
    )
    monkeypatch.setattr(
        "core.llm.config._get_best_thinking_model",
        lambda: fake_thinking,
    )
    clean_env.setenv("ANTHROPIC_API_KEY", "a-key")
    config = _get_default_primary_model(prefer="anthropic")
    assert config.provider == "anthropic"


def test_prefer_filters_thinking_model_too(
    clean_env, no_claudecode, no_ollama, monkeypatch,
) -> None:
    """Consumer prefers Anthropic; operator has Gemini configured as
    their thinking-model file. With strict-prefer (matching the
    docstring's promise), the cached Gemini thinking model is
    skipped because its provider doesn't match the preference. Falls
    through to step 3 (default-order autodetect) rather than handing
    back a Gemini config that defeats the consumer's prefer arg.
    Pre-fix the cached thinking model was returned unconditionally
    even when a `prefer` filter was set, silently overriding the
    consumer's explicit choice."""
    fake_thinking = ModelConfig(
        provider="gemini",
        model_name="gemini-2.5-pro",
        api_key="fake",
        api_base="https://generativelanguage.googleapis.com/v1beta/openai",
    )
    monkeypatch.setattr(
        "core.llm.config._get_best_thinking_model",
        lambda: fake_thinking,
    )
    # No env vars set, no claudecode, no ollama → step 3 finds nothing
    # either. None means "couldn't honour prefer AND no fallback found".
    config = _get_default_primary_model(prefer="anthropic")
    assert config is None


# ---------------------------------------------------------------------------
# LLMClient.primary_provider — public accessor for tool-use consumers
# ---------------------------------------------------------------------------


def test_llmclient_primary_provider_returns_provider_instance(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """The accessor surfaces the provider for the configured
    primary_model. Cached: same instance returned across calls."""
    pytest.importorskip("anthropic")
    clean_env.setenv("ANTHROPIC_API_KEY", "test-key")
    from core.llm.client import LLMClient
    from core.llm.providers import LLMProvider
    cfg = LLMConfig(primary_model=_get_default_primary_model())
    client = LLMClient(cfg)

    p1 = client.primary_provider
    p2 = client.primary_provider
    assert isinstance(p1, LLMProvider)
    assert p1 is p2          # cached


def test_llmclient_primary_provider_raises_without_primary_model() -> None:
    """When no primary_model is configured, the accessor raises a
    clear error rather than returning None silently. Callers should
    have used ``get_client()`` (which returns ``None``) instead of
    constructing LLMClient directly."""
    from core.llm.client import LLMClient
    cfg = LLMConfig.__new__(LLMConfig)             # bypass autodetect
    cfg.primary_model = None
    cfg.fallback_models = []
    cfg.specialized_models = {}
    cfg.enable_fallback = True
    cfg.max_retries = 3
    cfg.retry_delay = 2.0
    cfg.retry_delay_remote = 5.0
    cfg.enable_caching = False
    from pathlib import Path
    cfg.cache_dir = Path(".")
    cfg.enable_cost_tracking = False
    cfg.max_cost_per_scan = 10.0
    cfg.scorecard_enabled = False  # avoid latent class-default pollution if a future code path consults scorecard
    client = LLMClient.__new__(LLMClient)
    client.config = cfg
    client.providers = {}
    import threading
    from collections import OrderedDict
    client._key_locks = OrderedDict()
    client._key_locks_guard = threading.Lock()
    client._key_locks_cap = 4096

    with pytest.raises(RuntimeError, match="primary_model"):
        _ = client.primary_provider


# ---------------------------------------------------------------------------
# get_client(prefer=...) — the public entrypoint cve-diff uses
# ---------------------------------------------------------------------------


def test_get_client_with_prefer_kwarg(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    pytest.importorskip("anthropic")
    clean_env.setenv("ANTHROPIC_API_KEY", "a-key")
    clean_env.setenv("MISTRAL_API_KEY", "m-key")

    from packages.llm_analysis import get_client
    client = get_client(prefer="mistral")
    assert client is not None
    assert client.config.primary_model.provider == "mistral"


def test_get_client_returns_none_when_no_provider(
    clean_env, no_thinking_model, no_claudecode, no_ollama,
) -> None:
    """No keys, no thinking model, no claude binary → ``None``.
    Callers can then surface a clear "configure an LLM" error to
    the operator."""
    from packages.llm_analysis import get_client
    assert get_client() is None
    assert get_client(prefer="anthropic") is None
