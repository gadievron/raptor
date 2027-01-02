"""
LLM Configuration — types, config file reading, model selection.

Types: ModelConfig, LLMConfig
Config file: ~/.config/raptor/models.json
Model selection: best thinking model, primary model, fallback models

Static model data (costs, limits, endpoints) lives in model_data.py.
Availability detection (SDK flags, Ollama, Claude Code) lives in detection.py.
"""

import contextlib
import math
import os
import threading as _threading
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Optional

from core.logging import get_logger
from core.paths import raptor_dir
from core.startup import air_gap

from .detection import (
    _sdk_available,
    _get_available_ollama_models,
    _config_has_local_server,
    _read_config_models,
    _validate_ollama_url,
    bedrock_sigv4_intent,
    detect_llm_availability,
    has_auxiliary_role,
    main_model_entries,
)


def __getattr__(name):
    if name == "OPENAI_SDK_AVAILABLE":
        return _sdk_available(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | {"OPENAI_SDK_AVAILABLE"})


from .litellm_migration import require_migrated

# Re-export from submodules for backward compatibility
from .model_data import (
    MODEL_LIMITS,
    PROVIDER_DEFAULT_MODELS,
    PROVIDER_ENDPOINTS,
    PROVIDER_ENV_KEYS,
    PROVIDER_FAST_MODELS,
    avg_cost_per_1k,
)

from core.llm.model_brokers import model_broker, read_broker_key

logger = get_logger()


# ---------------------------------------------------------------------------
# Default token budgets when MODEL_LIMITS doesn't carry an entry for a
# specific model. Centralised so a model bump only needs one edit, not
# the four-to-six call-sites that previously each spelled out the
# integers inline:
#
#   - ``_build_anthropic_config``        : Anthropic frontier (1M context, 32k output)
#   - ``_build_openai_config``           : OpenAI frontier (1M context, 32k output)
#   - ``_build_ollama_config`` cold path : conservative local model defaults
#   - ``_get_configured_models`` ``max_tokens=64000`` user-supplied model entries
#
# Operators can override per-model via models.json; these are the
# floors used when MODEL_LIMITS / models.json don't carry a value.
_DEFAULT_MAX_CONTEXT_FRONTIER: int = 1_000_000   # current frontier (Sonnet/Opus 4.x, GPT-4.x)
_DEFAULT_MAX_CONTEXT_LOCAL: int = 32_000          # local-quant Ollama default
_DEFAULT_MAX_OUTPUT_FRONTIER: int = 32_000        # frontier output cap
_DEFAULT_MAX_OUTPUT_USER_CONFIGURED: int = 64_000  # models.json-supplied model output cap
_DEFAULT_MAX_OUTPUT_LOCAL: int = 4_096            # local quant safe default


# ---------------------------------------------------------------------------
# Config file reading
# ---------------------------------------------------------------------------

def _get_configured_models() -> list[dict]:
    """
    Get all models from RAPTOR config file.

    Returns list of model configurations with keys:
        provider, model, api_key (optional), role (optional),
        max_context (optional), max_output (optional)

    Config path resolution:
    1. RAPTOR_CONFIG environment variable
    2. ~/.config/raptor/models.json

    The JSON file supports // line comments (stripped before parsing).
    Uses _read_config_models() from detection.py for shared parsing logic.

    Raises:
        core.llm.models_config_perm.WorldReadableModelsConfigError:
            the config file is group/other-readable AND carries inline
            API keys (and the override env is not set) — the shared
            fail-closed permission gate, identical to the dispatcher
            seeder's. The message names the ``chmod 600`` remedy.
    """
    return _read_config_models()


# ---------------------------------------------------------------------------
# Model selection
# ---------------------------------------------------------------------------

_cached_thinking_model: Optional['ModelConfig'] = None
_thinking_model_checked: bool = False
_thinking_model_lock = _threading.Lock()


def _get_best_thinking_model() -> Optional['ModelConfig']:
    """
    Automatically select the best thinking/reasoning model from config.
    Cached per-process.

    Priority:
    1. Most capable models (Opus > gpt-5.4-pro > o3)
    2. Strong models (gpt-5.2 > o4-mini > Mistral Large)
    3. Fallback (Sonnet > Gemini Pro > Gemini Flash)

    Returns ModelConfig for best available thinking model, or None if none found.
    """
    # Cache successful resolutions only. Pre-fix `_thinking_model_checked`
    # was set to True even when the result was None, so a process that
    # probed once before the operator created `~/.config/raptor/models.json`
    # would never see the new config in the same session — every
    # subsequent call short-circuited to the cached None. Recomputing
    # the lookup when the cached value is None is cheap (single JSON
    # file read; the consumer's surrounding code is already doing
    # network LLM calls), so the trade-off is clear: tiny re-probe cost
    # vs. silent-stale-config bug.
    global _cached_thinking_model, _thinking_model_checked
    if _thinking_model_checked and _cached_thinking_model is not None:
        return _cached_thinking_model

    with _thinking_model_lock:
        if _thinking_model_checked and _cached_thinking_model is not None:
            return _cached_thinking_model

        models = _get_configured_models()
        if not models:
            return None

        # Define priority order for thinking models (best first)
        thinking_model_patterns = [
            # Tier 1: Most capable models
            ("anthropic", "claude-fable-5-1", 130),
            ("anthropic", "claude-opus-5-5", 120),
            ("anthropic", "claude-opus-4-6", 110),
            ("anthropic", "claude-sonnet-5-5", 105),
            ("openai", "gpt-6-astra", 115),
            ("openai", "gpt-6.1-sol", 103),
            ("openai", "gpt-6-sol", 102),
            ("openai", "gpt-5.4-pro", 100),
            ("openai", "gpt-5.4", 95),
            ("openai", "o3", 90),

            # Tier 2: Strong models
            ("openai", "gpt-5.2", 80),
            ("mistral", "mistral-large-latest", 75),

            # Tier 3: Latest capable models (fallback)
            ("anthropic", "claude-sonnet-4-6", 70),
            ("gemini", "gemini-4-argon", 69),
            ("gemini", "gemini-3.1-pro-preview", 68),
            ("gemini", "gemini-2.5-pro", 65),
            ("gemini", "gemini-3.8-flash", 60),
            ("gemini", "gemini-3.6-flash", 58),
            ("gemini", "gemini-2.5-flash", 55),
        ]

        # Find best matching model
        best_model = None
        best_score = -1

        for model_entry in main_model_entries(models):
            if not isinstance(model_entry, dict):
                logger.debug("Skipping malformed model entry (not a dict): %s", type(model_entry))
                continue

            try:
                entry_provider = model_entry.get('provider', '')
                if entry_provider is None:
                    entry_provider = ''

                entry_model = model_entry.get('model', '')
                if entry_model is None:
                    entry_model = ''
                # Default to best known model for provider if not specified
                if not entry_model and entry_provider:
                    entry_model = PROVIDER_DEFAULT_MODELS.get(entry_provider, '')

                entry_role = model_entry.get('role', '')
                if entry_role is None:
                    entry_role = ''

                # Pattern ids are undated; compare the entry's undated
                # form so a dated/alias-rewritten configured id (e.g.
                # a Sonnet pinned to a snapshot date) still matches its
                # own tier instead of falling through to a pricier
                # pattern. The configured (dated) id stays the wire
                # name on the resulting ModelConfig.
                from core.llm.model_data import _strip_dated_alias
                entry_model_undated = _strip_dated_alias(entry_model)

                # Score this model
                for pattern_provider, pattern_model, base_score in thinking_model_patterns:
                    if entry_provider == pattern_provider and entry_model_undated == pattern_model:
                        # Boost score if explicitly tagged as reasoning/thinking
                        effective_score = base_score
                        if entry_role in ('thinking', 'reasoning'):
                            effective_score += 10

                        if effective_score > best_score:
                            best_score = effective_score

                            # Resolve API key: entry-level, then env var
                            api_key = model_entry.get('api_key')
                            if not api_key:
                                api_key = _key_without_entry_key(model_entry, entry_provider)

                            # Determine cost/limits via the canonical
                            # resolver chain — the same one
                            # _model_config_from_entry uses (dated,
                            # prefixed, and combined id forms all
                            # resolve their catalog row).
                            from core.llm.model_data import (
                                resolve_model_limits,
                            )
                            cost_per_1k = avg_cost_per_1k(entry_model)

                            # Determine max_tokens and max_context from config or limits
                            limits = resolve_model_limits(entry_model) or {}
                            max_tokens = model_entry.get(
                                'max_output',
                                limits.get('max_output', _DEFAULT_MAX_OUTPUT_USER_CONFIGURED),
                            )
                            max_context = model_entry.get(
                                'max_context',
                                limits.get('max_context', _DEFAULT_MAX_CONTEXT_LOCAL),
                            )

                            # Set api_base for non-Anthropic providers. For
                            # ``ollama`` specifically, prefer the operator-
                            # configured ``RaptorConfig.OLLAMA_HOST`` over
                            # the ``localhost:11434`` default; otherwise an
                            # operator running a remote Ollama server gets a
                            # ``Connection refused`` against their loopback
                            # interface even though the rest of the codebase
                            # (``_build_ollama_config`` /
                            # ``_ollama_check_url``) correctly honours the
                            # configured host. Explicit ``api_base`` in
                            # ``model_entry`` wins over both — handled below
                            # via the ``Optional overrides from config``
                            # path.
                            if entry_provider == "ollama":
                                from core.config import RaptorConfig
                                ollama_base = _validate_ollama_url(
                                    RaptorConfig.OLLAMA_HOST,
                                )
                                api_base = f"{ollama_base.rstrip('/')}/v1"
                            else:
                                api_base = PROVIDER_ENDPOINTS.get(entry_provider)  # type: ignore[assignment]

                            # Optional overrides from config
                            api_base = model_entry.get('api_base') or api_base  # type: ignore[assignment]
                            timeout = model_entry.get('timeout', 120)

                            best_model = ModelConfig(
                                provider=entry_provider,
                                model_name=entry_model,
                                api_key=api_key,
                                api_base=api_base,
                                max_tokens=max_tokens,
                                max_context=max_context,
                                timeout=timeout,
                                temperature=0.7,
                                cost_per_1k_tokens=cost_per_1k,
                                role=entry_role or None,
                                openai_api=model_entry.get("openai_api", "chat_completions"),
                                reasoning_effort=model_entry.get("reasoning_effort"),
                            )
                        break

            except Exception as e:  # noqa: BLE001 — malformed entries skipped
                logger.debug("Error processing model entry %s: %s", model_entry.get('model', 'unknown'), e)
                continue

        if best_model:
            logger.debug("Auto-selected thinking model: %s/%s (score: %s)", best_model.provider, best_model.model_name, best_score)

        _cached_thinking_model = best_model
        _thinking_model_checked = best_model is not None
        return best_model


# ---------------------------------------------------------------------------
# Per-provider config builders.
# ---------------------------------------------------------------------------
#
# Each builder returns a ``ModelConfig`` if the provider is usable in the
# current environment, otherwise ``None``. ``_get_default_primary_model``
# iterates these in order; ``prefer=...`` re-orders the iteration so a
# consumer can express its own preference (e.g., cve-diff prefers
# Anthropic for cache-control savings) without depending on the default
# autodetect order — which would silently regress consumer behaviour if
# the default were ever re-tuned for other reasons.


def _build_anthropic_config() -> Optional['ModelConfig']:
    if not os.getenv("ANTHROPIC_API_KEY"):
        return None
    default_model = PROVIDER_DEFAULT_MODELS["anthropic"]
    limits = MODEL_LIMITS.get(default_model, {})
    return ModelConfig(
        provider="anthropic",
        model_name=default_model,
        api_key=os.getenv("ANTHROPIC_API_KEY"),
        max_tokens=limits.get("max_output", _DEFAULT_MAX_OUTPUT_FRONTIER),
        max_context=limits.get("max_context", _DEFAULT_MAX_CONTEXT_FRONTIER),
        temperature=0.7,
        cost_per_1k_tokens=avg_cost_per_1k(default_model),
    )


def _build_openai_compat_config(provider_name: str) -> Optional['ModelConfig']:
    """Generic builder for OpenAI / Gemini / Mistral — same shape, different env var + endpoint."""
    env_var_map = {"openai": "OPENAI_API_KEY", "gemini": "GEMINI_API_KEY", "mistral": "MISTRAL_API_KEY"}
    api_key = os.getenv(env_var_map[provider_name])
    if not api_key:
        return None
    # All three providers route through OpenAICompatibleProvider
    # downstream — without the openai SDK installed, that path
    # crashes at provider construction. Skip the builder up-front so
    # the resolver falls through to the next candidate (Ollama,
    # ClaudeCode) instead of detecting a usable API key, advertising
    # the model to the operator, then crashing the next LLM call.
    if not _sdk_available("OPENAI_SDK_AVAILABLE"):
        logger.debug(
            "Skipping %s config: %s key present but openai SDK not "
            "installed (pip install openai)",
            provider_name, env_var_map[provider_name],
        )
        return None
    default_model = PROVIDER_DEFAULT_MODELS[provider_name]
    limits = MODEL_LIMITS.get(default_model, {})
    avg_cost = avg_cost_per_1k(default_model)
    return ModelConfig(
        provider=provider_name,
        model_name=default_model,
        api_key=api_key,
        api_base=PROVIDER_ENDPOINTS[provider_name],
        # OpenAI-family providers (OpenAI, Mistral, Cohere) — historical
        # default tuned for GPT-4.x-class models. Frontier defaults
        # would over-allocate for older models still routed through this
        # builder; the per-model ``MODEL_LIMITS`` entry takes precedence
        # when present so the fallback only kicks in for unfamiliar
        # models.
        max_tokens=limits.get("max_output", 8192),
        max_context=limits.get("max_context", 128_000),
        temperature=0.7,
        cost_per_1k_tokens=avg_cost,
    )


def _build_ollama_config() -> Optional['ModelConfig']:
    from core.config import RaptorConfig
    ollama_models = _get_available_ollama_models()
    if not ollama_models:
        return None
    preferred = ['mistral', 'qwen', 'codellama', 'llama', 'gemma', 'deepseek-coder', 'deepseek']
    selected_model = ollama_models[0]
    found = False
    for pref in preferred:
        for model in ollama_models:
            if pref in model.lower():
                selected_model = model
                found = True
                break
        if found:
            break
    ollama_base = _validate_ollama_url(RaptorConfig.OLLAMA_HOST)
    # Look up the actual limits when known. Pre-fix the log claimed
    # "using defaults (max_context=32000, max_output=4096)" but the
    # construction only passed `max_tokens=4096` and let max_context
    # fall through to ModelConfig's class default — known models
    # never benefited from MODEL_LIMITS and got the same defaults
    # as unknown ones. Now: known → use the registered limits;
    # unknown → keep the historical 32000/4096 defaults but log it.
    limits = MODEL_LIMITS.get(selected_model)
    if limits is None:
        logger.info(
            "Model '%s' not in MODEL_LIMITS — using defaults (max_context=%s, max_output=%s). Override in models.json if needed.", selected_model, _DEFAULT_MAX_CONTEXT_LOCAL, _DEFAULT_MAX_OUTPUT_LOCAL
        )
        max_output = _DEFAULT_MAX_OUTPUT_LOCAL
        max_context = _DEFAULT_MAX_CONTEXT_LOCAL
    else:
        max_output = limits.get("max_output", _DEFAULT_MAX_OUTPUT_LOCAL)
        max_context = limits.get("max_context", _DEFAULT_MAX_CONTEXT_LOCAL)
    return ModelConfig(
        provider="ollama",
        model_name=selected_model,
        api_base=f"{ollama_base}/v1",
        max_tokens=max_output,
        max_context=max_context,
        temperature=0.7,
        cost_per_1k_tokens=0.0,
    )


# Sentinel model name for the claudecode fallback: "inherit whatever
# model the operator's `claude` CLI session is configured to use".
# ClaudeCodeLLMProvider omits `--model` when it sees this, so the
# subprocess resolves its model exactly like an interactive session
# (settings.json, ANTHROPIC_MODEL, Bedrock/Vertex model mapping).
# Hardcoding a name here breaks installs whose backend doesn't serve
# that ID — e.g. a Bedrock-backed CLI with no mapping for the bare
# Anthropic name hangs/fails on every call. Operators who want a
# specific model on the claudecode provider set it in models.json.
CLAUDECODE_SESSION_MODEL = "session-default"


def _resolve_claudecode_model() -> str:
    """Model name for the claudecode fallback config.

    Resolution order:

    1. ``RAPTOR_CC_MODEL`` — explicit operator pin, passed to
       ``claude -p --model`` verbatim.
    2. The cached pre-flight probe result (``cc_probe``): the
       backend-resolved identity of the CLI session's own default
       (e.g. a Bedrock id). Pinning it makes the transport
       deterministic — a mid-run settings.json edit can no longer
       silently switch models — gives the scorecard a real name, and
       lets ``rpm_for``/``derive_max_workers`` resolve actual
       capacity limits (the ``session-default`` sentinel resolves to
       0 RPM, which serialised every review loop to one worker).
       Safe on alternate backends because the id came from THIS
       backend's own result envelope, not a hardcoded Anthropic
       name. Cache-only — never runs a live probe here.
       ``RAPTOR_CC_PIN_MODEL=0`` opts out.
    3. The ``session-default`` sentinel (probe cache cold or pinning
       disabled): ``--model`` is omitted and the subprocess resolves
       its model like an interactive session.
    """
    import os
    explicit = os.environ.get("RAPTOR_CC_MODEL", "").strip()
    if explicit:
        return explicit
    if os.environ.get("RAPTOR_CC_PIN_MODEL", "1") != "0":
        # cached_cc_session_model handles cache-read errors itself;
        # only residual filesystem races (which() / stat paths) are a
        # legitimate reason to fall through to the sentinel.
        with contextlib.suppress(OSError):
            from core.llm.cc_probe import cached_cc_session_model
            cached = cached_cc_session_model()
            if cached:
                return cached
    return CLAUDECODE_SESSION_MODEL


def _build_claudecode_config() -> Optional['ModelConfig']:
    """Last-resort fallback: ``claude`` CLI on PATH, no API key needed.
    Slower (subprocess + ``--json-schema`` structured output for
    tool-use) but works for users who only have Claude Code installed.

    ``timeout=600`` is calibrated from real-CC runs: simple turns are
    5-15s, ``--json-schema`` against a rich tool catalog 60-180s, and
    audit-sized structured reviews (large system prompt + context
    slice) measured 170s+ on Bedrock-backed CLIs — the previous 300s
    ceiling killed the heaviest re-review calls after they had already
    billed. Cloud APIs default to 120s in ``ModelConfig`` (well-tuned
    for them); CC's subprocess + structured-output overhead needs more.
    """
    import shutil
    from core.llm.cc_adapter import no_claude
    if no_claude() or not shutil.which("claude"):
        return None
    model_name = _resolve_claudecode_model()
    if model_name != CLAUDECODE_SESSION_MODEL:
        # Real identity known — use ITS limits (normalised through
        # the same alias/Bedrock-prefix stripping as rpm_for).
        # Unknown ids (an operator's RAPTOR_CC_MODEL alias) keep the
        # flagship-proxy defaults rather than raising.
        from core.llm.model_data import context_window_for, max_output_for
        try:
            max_tokens = max_output_for(model_name)
        except KeyError:
            max_tokens = 32000
        try:
            max_context = context_window_for(model_name)
        except KeyError:
            max_context = 1000000
    else:
        # Capacity limits are unknowable without asking the CLI which
        # model it will use; assume the current Anthropic flagship's
        # as a proxy.
        limits = MODEL_LIMITS.get(PROVIDER_DEFAULT_MODELS["anthropic"], {})
        max_tokens = limits.get("max_output", 32000)
        max_context = limits.get("max_context", 1000000)
    return ModelConfig(
        provider="claudecode",
        model_name=model_name,
        api_key=None,
        max_tokens=max_tokens,
        max_context=max_context,
        temperature=0.7,
        timeout=600,
        cost_per_1k_tokens=0.0,
    )


def _cc_bedrock_topology() -> tuple[str | None, str | None]:
    """``(surface, model)`` observed from a Claude Code install that is
    itself on Bedrock — the backfill source for minimal Bedrock config
    (an entry or env opt-in that omits the surface or model).  A CC
    session working against Bedrock is live proof of a valid
    (surface, model, region, entitlement) combination, so it is the
    best available default when the operator left a field blank.

    ``(None, None)`` when CC is not on Bedrock: in that case CC's
    model id is direct-API-shaped and must never leak into a Bedrock
    request.  Backfill never *selects* the provider — that stays an
    explicit statement (config entry / RAPTOR_BEDROCK_* / bearer).

    The model comes from the cc-probe cache when warm (the
    backend-resolved identity — authoritative over env, and its cache
    signature covers the CC env AND ~/.claude/settings.json mtime),
    else from the ``ANTHROPIC_MODEL`` env pin.  Cache-only: this never
    spawns a probe call.
    """
    if not os.getenv("CLAUDE_CODE_USE_BEDROCK"):
        return None, None
    surface = "mantle" if os.getenv("CLAUDE_CODE_USE_MANTLE") else "runtime"
    model: str | None = None
    try:
        from core.llm.cc_probe import cached_cc_session_model
        model = cached_cc_session_model()
    except Exception as e:  # noqa: BLE001 — backfill is best-effort
        logger.debug("cc-probe cache read failed: %s", e)
    model = model or os.getenv("ANTHROPIC_MODEL") or None
    return surface, model


def _build_bedrock_config() -> Optional['ModelConfig']:
    """Builder for AWS Bedrock — fires on an explicit opt-in signal:
    ``AWS_BEARER_TOKEN_BEDROCK`` (bearer auth), or one of the
    RAPTOR-specific env vars ``RAPTOR_BEDROCK_MODEL`` /
    ``RAPTOR_BEDROCK_PROFILE`` (SigV4 auth — the dispatcher signs with
    the resolved AWS credential chain; ``api_key`` stays ``None`` by
    design).  Ambient AWS credentials alone (AWS_PROFILE, credentials
    file) never fire this builder — selection is always an explicit
    statement.  Returns a bare Bedrock model id; Bedrock Mantle (the
    dispatcher's upstream) routes by hostname
    (``bedrock-mantle.<region>.api.aws``), not by model-id prefix — so
    model IDs are bare (``anthropic.claude-haiku-4-5``) regardless of
    region.

    Without this, ``has_bedrock=True`` in detection.py would report
    "LLM available" but ``_get_default_primary_model()`` would fall
    through to the next provider, leaving operators with a detection-
    selection mismatch (PR #696 review point 2).

    Credential-isolation contract: when running under the dispatcher
    (the supported deployment), ``CredentialStore.__init__`` has
    ALREADY read-and-popped ``AWS_BEARER_TOKEN_BEDROCK`` from env by
    the time any worker constructs ``LLMConfig()``.  This builder
    then sees ``os.getenv(...)`` return ``None`` and returns ``None``;
    ``has_dispatcher_route`` carries detection and the dispatcher
    injects auth at the request level from the parent-held bearer.
    The api_key field below is populated ONLY in the direct (non-
    dispatcher) startup path — when CredentialStore hasn't run.  In
    that path the bearer ends up in the parent's in-process LLMConfig
    but workers spawned from that parent inherit an env without the
    bearer (CredentialStore popped it when the dispatcher was later
    initialized) so credential isolation is preserved across the
    process boundary regardless.
    """
    bearer = os.getenv("AWS_BEARER_TOKEN_BEDROCK")
    sigv4_selected = bool(
        os.getenv("RAPTOR_BEDROCK_MODEL")
        or os.getenv("RAPTOR_BEDROCK_PROFILE")
    )
    if not bearer and not sigv4_selected:
        return None
    # Surface: explicit env wins; else inherit from a Bedrock-backed
    # Claude Code install (its surface is proven working); else
    # mantle.  Per-model overrides live in models.json (handled by
    # ``_model_config_from_entry``).  Unrecognised values fall back to
    # mantle with a quiet log — we don't hard-fail here because the
    # builder runs at import time and a noisy traceback would block
    # startup over a typo.
    cc_surface, cc_model = _cc_bedrock_topology()
    bedrock_api = (
        os.getenv("RAPTOR_BEDROCK_API") or cc_surface or "mantle"
    ).lower()
    if bedrock_api not in ("mantle", "runtime"):
        bedrock_api = "mantle"
    # Model: the operator's pinned id wins; else inherit CC's model,
    # but only same-surface (bare vs prefixed id shapes are
    # surface-specific — a cross-surface inherit would produce opaque
    # 4xxs); else the same bare default Anthropic chooses.
    # Config-file entries override all of these (they resolve via
    # ``_model_config_from_entry``, not here).
    from core.security.llm_family import bare_model_id
    pinned_model = os.getenv("RAPTOR_BEDROCK_MODEL")
    if pinned_model:
        model_name = pinned_model
        bare_default = bare_model_id(pinned_model)
    elif cc_model and cc_surface == bedrock_api:
        model_name = cc_model
        bare_default = bare_model_id(cc_model)
    else:
        bare_default = PROVIDER_DEFAULT_MODELS.get("anthropic", "")
        if not bare_default:
            return None
        model_name = f"anthropic.{bare_default}"
    # Surface-keyed id normalization, same contract as
    # ``_model_config_from_entry``: Mantle takes bare ids only;
    # runtime ids pass verbatim with a region-compatibility warning.
    from core.llm.bedrock_prefixes import (
        mantle_model_id,
        prefix_region_mismatch,
    )
    if bedrock_api == "mantle":
        model_name = mantle_model_id(model_name)
    else:
        check_region = (os.getenv("RAPTOR_BEDROCK_REGION")
                        or os.getenv("AWS_REGION")
                        or os.getenv("AWS_DEFAULT_REGION") or "")
        mismatch = prefix_region_mismatch(model_name, check_region)
        if mismatch:
            logger.warning("bedrock: %s", mismatch)
    limits = MODEL_LIMITS.get(bare_default, {})
    cost_per_1k = avg_cost_per_1k(bare_default)
    return ModelConfig(
        provider="bedrock",
        model_name=model_name,
        # Bearer token IS the auth when present; carried in api_key so
        # downstream providers can pick it up via the dispatcher.  In
        # SigV4 mode this stays None — the dispatcher resolves the AWS
        # credential chain and signs per request.
        api_key=bearer,
        # Worker-leg request timeout. Must cover a full non-streaming
        # frontier generation and match the dispatcher's forwarding-leg
        # ceiling (``_UPSTREAM_DEFAULT_TIMEOUT_S = 600`` — its contract
        # note says the upstream leg must be AT LEAST the largest
        # worker-side timeout, which pins the worker side at <= 600).
        # At the 120s dataclass default every Bedrock generation longer
        # than 120s died inside the SDK's silent internal retries: the
        # worker abandons the request at 120s and re-sends, while the
        # dispatcher's upstream leg keeps each abandoned generation
        # running to completion — billed upstream, booked nowhere, and
        # surfacing only as dispatcher BrokenPipeError audit rows when
        # the write-back hits the closed worker socket (observed live:
        # 200-360s audit calls, 3x duplicated). Call classes that want
        # a tighter wall still get it per request via ``timeout_s``.
        timeout=600,
        max_tokens=limits.get("max_output", _DEFAULT_MAX_OUTPUT_FRONTIER),
        max_context=limits.get("max_context", _DEFAULT_MAX_CONTEXT_FRONTIER),
        temperature=0.7,
        cost_per_1k_tokens=cost_per_1k,
        bedrock_api=bedrock_api,
        aws_profile=os.getenv("RAPTOR_BEDROCK_PROFILE") or None,
        aws_region=os.getenv("RAPTOR_BEDROCK_REGION") or None,
    )


def _build_claudecode_resumable_config() -> Optional['ModelConfig']:
    """CC with session persistence — ``--resume`` reuses the session
    across subprocess calls for near-zero input cost on turn 2+."""
    base = _build_claudecode_config()
    if base is None:
        return None
    from dataclasses import replace
    return replace(base, provider="claudecode-resumable")


_PROVIDER_BUILDERS = {
    "anthropic":  _build_anthropic_config,
    "openai":     lambda: _build_openai_compat_config("openai"),
    "gemini":     lambda: _build_openai_compat_config("gemini"),
    "mistral":    lambda: _build_openai_compat_config("mistral"),
    "bedrock":    _build_bedrock_config,
    "ollama":     _build_ollama_config,
    "claudecode": _build_claudecode_config,
    "claudecode-resumable": _build_claudecode_resumable_config,
}

# Providers whose availability detection itself performs a network
# probe (Ollama: HTTP GET ``/api/tags``). ``offline=True`` resolution
# skips exactly this set. A new autodetect provider whose builder
# touches the network MUST be listed here, or it reintroduces a
# socket into offline callers (the startup banner).
_NETWORK_PROBING_PROVIDERS = frozenset({"ollama"})

# Default order. Anthropic first (cache-control + task-budget beta —
# the only provider where those matter natively).  Bedrock surfaces
# after the direct cloud providers — operators who opt-in to Bedrock
# explicitly via ``AWS_BEARER_TOKEN_BEDROCK`` will hit it before the
# autodetect falls through to Ollama / Claude Code.  Ollama before
# claudecode because Ollama is a deliberate operator setup; CC is the
# absolute last resort.
_DEFAULT_PROVIDER_ORDER = (
    "anthropic", "openai", "gemini", "mistral", "bedrock",
    "ollama", "claudecode",
)


# Operator's explicit primary model. Set by CLIs that expose --model
# so every downstream ``LLMConfig()`` no-arg construction honours the
# operator's directive. Without this, ``_get_default_primary_model()``
# would silently prefer a models.json-configured "thinking model"
# (typically Gemini) over the ANTHROPIC_API_KEY env-var route the
# operator's --model resolves through — breaking the "if I pass
# --model, use it" contract on every sub-consumer inside the run.
#
# Contract: process-wide. Once set, every subsequent LLMConfig() /
# ``get_client()`` / ``_get_default_primary_model()`` call returns
# this model as the primary. Set once at operator-facing CLI entry;
# never mutated mid-run.
_operator_primary_override: Optional['ModelConfig'] = None


def set_operator_primary_override(model: Optional['ModelConfig']) -> None:
    """Pin the process-wide primary to ``model``, or ``None`` to clear.

    Called by operator-facing CLIs after they resolve the operator's
    ``--model`` flag, so no downstream consumer accidentally falls
    through to a models.json-configured "thinking model" (which is
    the shape of the pre-fix regression that inflated per-iteration
    cost ~20× on tool-loop runs).
    """
    global _operator_primary_override
    _operator_primary_override = model


def _config_bedrock_primary() -> Optional['ModelConfig']:
    """First config-file Bedrock entry eligible to serve as the
    default model for API work.

    Bedrock is the one provider whose entries the thinking-model
    scorer can never match (its pattern table is keyed to direct
    cloud providers) and whose env builder ignores the config file —
    without this hook a role-less Bedrock entry could never become
    the auto-selected primary.  Scoped to Bedrock deliberately so no
    other provider's selection semantics change.

    Eligible = resolves to provider "bedrock", carries no role (the
    "default for API work" convention) or an analysis/code role, and
    can authenticate (bearer or SigV4 signal).  Entries with an
    auxiliary role (fallback / consensus / judge / aggregate) are
    auxiliaries by declaration and never become primary here.
    """
    from core.security.llm_family import provider_of as _provider_of
    for entry in _get_configured_models():
        if not isinstance(entry, dict):
            continue
        provider = entry.get("provider", "")
        if not provider and entry.get("model"):
            provider = _provider_of(entry.get("model", "")) or ""
        if provider != "bedrock":
            continue
        if (entry.get("role") or None) not in (None, "analysis", "code"):
            continue
        mc = _model_config_from_entry(entry)
        if _entry_auth_resolvable(mc):
            return mc
    return None


def _config_ollama_primary() -> Optional['ModelConfig']:
    """First config-file Ollama entry eligible to serve as the default
    (primary) model.

    Ollama is in the same blind spot as Bedrock: the thinking-model
    scorer's pattern table (``_get_best_thinking_model``) is keyed to
    direct cloud providers and never matches a local model, and the
    env builder (``_build_ollama_config``) ignores the config file —
    it probes ``/api/tags`` and returns the first available model.
    Without this hook a role-less Ollama entry in ``models.json`` could
    never become the auto-selected primary; the run silently fell
    through to raw autodetect, ignoring the operator's declared choice.
    Scoped to Ollama deliberately, mirroring ``_config_bedrock_primary``
    so no other provider's selection semantics change.

    Eligible = provider "ollama" in any case, without an auxiliary role.  An
    unknown role does not exclude it: the code would go to a cloud provider
    instead.  Entries with an auxiliary role (fallback /
    consensus / judge / aggregate) are auxiliaries by declaration and never
    become primary here.  Built via ``_model_config_from_entry`` so the
    entry's ``api_base`` (from ``OLLAMA_HOST``), ``max_context`` and
    ``max_output`` are preserved — unlike ``_build_ollama_config``'s
    autodetect defaults.
    """
    for entry in _get_configured_models():
        if not isinstance(entry, dict):
            continue
        if str(entry.get("provider") or "").lower() != "ollama" or has_auxiliary_role(entry):
            continue
        mc = _model_config_from_entry({**entry, "provider": "ollama"})
        if _entry_auth_resolvable(mc):
            return mc
    return None


def _config_claudecode_primary() -> Optional['ModelConfig']:
    """First config-file Claude Code CLI entry eligible to serve as the
    default (primary) model.

    Same blind spot as ``_config_ollama_primary``: the thinking-model
    scorer never matches a ``claudecode`` entry, so a declared
    ``{"provider": "claudecode"}`` primary would otherwise lose to
    autodetected Ollama in Step 3. Eligibility mirrors the Ollama hook:
    no role, or an analysis/code role; auxiliary roles (including the
    documented ``fallback`` safety-net entry) never become primary.
    """
    for entry in _get_configured_models():
        if not isinstance(entry, dict):
            continue
        if entry.get("provider", "") not in ("claudecode", "claudecode-resumable"):
            continue
        if (entry.get("role") or None) not in (None, "analysis", "code"):
            continue
        mc = _model_config_from_entry(entry)
        if _entry_auth_resolvable(mc):
            return mc
    return None


def _key_without_entry_key(entry: dict, provider: str) -> str | None:
    """The key for a models.json entry that has none of its own.

    A key in the environment belongs to the provider's own address. A local
    server gets a placeholder instead, which the SDK needs.
    """
    from .egress import NO_KEY, names_local_server

    if provider not in ("bedrock", "claudecode", "claudecode-resumable") \
            and names_local_server(entry):
        return NO_KEY
    env_key = PROVIDER_ENV_KEYS.get(provider)
    return os.getenv(env_key) if env_key else None


def _config_local_primary(prefer: set[str] | None) -> Optional['ModelConfig']:
    """The first models.json entry for a local server that may be the main model.

    It needs no key. If its SDK is missing, the first request says so; the
    code goes to no other provider instead.
    """
    from .egress import names_local_server

    for entry in _get_configured_models():
        if not names_local_server(entry) or has_auxiliary_role(entry):
            continue
        mc = _model_config_from_entry(entry)
        if prefer is None or mc.provider in prefer:
            return mc
    return None


def _get_default_primary_model(
    prefer: list[str] | None = None,
    *,
    offline: bool = False,
) -> Optional['ModelConfig']:
    """
    Get default primary model based on available providers.

    Resolution order:
    0. **Operator override** (``set_operator_primary_override``).
       When an operator-facing CLI has resolved ``--model`` and
       pinned it, honour that directive across every downstream
       consumer, unconditionally. Beats every other step; ``prefer``
       is ignored (operator's explicit choice trumps consumer hint).
    1. **Preferred providers via env var** (when ``prefer`` set).
       Try each named provider in order; skip silently if absent.
    2. **Operator's thinking-model config** (``~/.config/raptor/models.json``).
       Honoured even when ``prefer`` is set — picks up
       provider+key combinations that don't fit the env-var
       convention (e.g. Gemini via Vertex auth). When ``prefer`` is
       set, only return it if its provider matches the preference.
       2b: a config-file Bedrock entry without an auxiliary role —
       the thinking-model scorer can't match Bedrock ids, so those
       entries get their own step (see ``_config_bedrock_primary``).
       2c/2d: likewise a role-less Ollama or Claude Code entry
       (``_config_ollama_primary`` / ``_config_claudecode_primary``).
       2e: an entry for another local server (``_config_local_primary``).
    3. **Default-order autodetect** via env var: Anthropic > OpenAI
       > Gemini > Mistral > Ollama > Claude Code (subprocess,
       absolute last resort).

    ``prefer`` is lenient: unknown / unavailable preferred providers
    are silently skipped. A consumer expresses preference via this
    arg to avoid depending on the default-order convention staying
    Anthropic-first — e.g. cve-diff prefers Anthropic for
    ``cache_control`` + task-budget savings, and that linkage should
    be explicit in code rather than coincidence with the default.

    ``offline`` (keyword-only): skip providers whose availability
    detection requires a network round-trip — the
    ``_NETWORK_PROBING_PROVIDERS`` set (currently only Ollama, whose
    builder probes ``/api/tags`` over HTTP).  Env-var and
    config-file detection (Anthropic/OpenAI/Gemini/Mistral keys,
    Bedrock bearer/SigV4 signals, models.json entries, the
    Claude Code PATH check) all still run, so an offline caller
    (the startup banner) resolves the same primary as a real run
    except when that primary could only ever be a live Ollama
    endpoint.
    """
    require_migrated()
    if _operator_primary_override is not None:
        return _operator_primary_override
    if isinstance(prefer, str):
        prefer = [prefer]
    prefer_set = set(prefer) if prefer else None

    # Step 1: preferred providers via env var (consumer's explicit
    # signal — try them before any other detection).
    if prefer:
        for name in prefer:
            if offline and name in _NETWORK_PROBING_PROVIDERS:
                continue
            builder = _PROVIDER_BUILDERS.get(name)
            if builder is None:
                logger.warning(
                    f"_get_default_primary_model: unknown preferred "
                    f"provider {name!r} — skipping"
                )
                continue
            config = builder()
            if config is not None:
                return config

    # Step 2: operator's thinking-model config (file-based; covers
    # non-env-var setups like Gemini via Vertex). The operator's
    # explicit choice beats env-var defaults — if they configured
    # Gemini in ``~/.config/raptor/models.json``, respect that even
    # when OPENAI_API_KEY happens to be set as an env var.
    #
    # When `prefer` is set, the cached thinking model is only honoured
    # if its provider matches the preference list — otherwise we'd
    # return e.g. an OpenAI thinking model to a consumer that
    # explicitly preferred Anthropic, defeating the prefer arg's
    # entire purpose. The docstring above promises this; pre-fix the
    # check was missing and the cached-thinking-model path silently
    # ignored `prefer`.
    thinking_model = _get_best_thinking_model()
    if (thinking_model
            and _entry_auth_resolvable(thinking_model)
            and (prefer_set is None or thinking_model.provider in prefer_set)):
        if not getattr(_get_default_primary_model, "_logged", False):
            logger.info(
                "Using automatic thinking model: %s/%s", thinking_model.provider, thinking_model.model_name
            )
            _get_default_primary_model._logged = True  # type: ignore[attr-defined]
        return thinking_model

    # Brokers are opt-in: an explicit configured model can become primary,
    # but adding a catalog row or exporting a key never changes defaults.
    for entry in _get_configured_models():
        if not isinstance(entry, dict) or entry.get("role"):
            continue
        provider_name = entry.get("provider")
        if not isinstance(provider_name, str) or not provider_name:
            continue  # native inference handles provider-less entries below
        broker = model_broker(provider_name)
        if (broker and broker.protocol == "openai" and entry.get("model")
                and (prefer_set is None or broker.name in prefer_set)):
            configured = _model_config_from_entry(entry)
            if _entry_auth_resolvable(configured):
                return configured

    # Step 2b: a config-file Bedrock entry with no auxiliary role is
    # the operator's declared default for API work — the thinking-model
    # scorer above can never match it (see ``_config_bedrock_primary``).
    bedrock_primary = _config_bedrock_primary()
    if (bedrock_primary is not None
            and (prefer_set is None or "bedrock" in prefer_set)):
        if not getattr(_get_default_primary_model, "_bedrock_logged", False):
            logger.info(
                "Using configured Bedrock model: %s (%s)", bedrock_primary.model_name, bedrock_primary.bedrock_api
            )
            _get_default_primary_model._bedrock_logged = True  # type: ignore[attr-defined]
        return bedrock_primary

    # Step 2c: a config-file Ollama entry with no auxiliary role.
    # Mirrors Step 2b (Bedrock): the thinking-model scorer in Step 2
    # only knows cloud models, so a configured local model could never
    # become primary and the run silently fell through to raw
    # /api/tags autodetect (Step 3), ignoring the operator's file.
    # ``offline`` skips this just like Steps 1/3 skip Ollama (it is the
    # sole member of _NETWORK_PROBING_PROVIDERS).
    if not (offline and "ollama" in _NETWORK_PROBING_PROVIDERS):
        ollama_primary = _config_ollama_primary()
        if (ollama_primary is not None
                and (prefer_set is None or "ollama" in prefer_set)):
            if not getattr(_get_default_primary_model, "_ollama_logged", False):
                logger.info(
                    "Using configured Ollama model: %s", ollama_primary.model_name
                )
                _get_default_primary_model._ollama_logged = True  # type: ignore[attr-defined]
            return ollama_primary

    # Step 2d: a config-file Claude Code entry with no auxiliary role.
    # Same reasoning as 2b/2c — the operator's declared primary must
    # beat Step 3's autodetect (which would otherwise pick a reachable
    # Ollama ahead of the Claude Code transport).
    cc_primary = _config_claudecode_primary()
    if (cc_primary is not None
            and (prefer_set is None or cc_primary.provider in prefer_set)):
        if not getattr(_get_default_primary_model, "_cc_logged", False):
            logger.info(
                "Using configured Claude Code model: %s", cc_primary.model_name
            )
            _get_default_primary_model._cc_logged = True  # type: ignore[attr-defined]
        return cc_primary

    # Step 2e: any other local server that the file names. A key in the
    # environment alone must not move the code to a cloud provider.
    # Offline, step 2c was skipped; an Ollama entry still comes first.
    declared_ollama = _config_ollama_primary() if offline else None
    if prefer_set is not None and "ollama" not in prefer_set:
        declared_ollama = None
    local_primary = _config_local_primary(prefer_set)
    if local_primary is not None and declared_ollama is None:
        if not offline and not getattr(_get_default_primary_model, "_local_logged", False):
            logger.info(
                "Main model: %s/%s, the first local server in models.json. "
                "A key in the environment does not change that.",
                local_primary.provider, local_primary.model_name)
            _get_default_primary_model._local_logged = True  # type: ignore[attr-defined]
        return local_primary

    # Step 3: default-order autodetect via env vars. Skip providers
    # already tried in step 1.
    for name in _DEFAULT_PROVIDER_ORDER:
        if offline and name in _NETWORK_PROBING_PROVIDERS:
            continue
        if prefer_set is not None and name in prefer_set:
            continue
        builder = _PROVIDER_BUILDERS[name]
        config = builder()
        if config is not None:
            return declared_ollama or config

    return None


def _model_config_from_entry(entry: dict) -> 'ModelConfig':
    """Build a ModelConfig from a config file entry.

    API key resolution: inline api_key → provider env var.
    Other config fields (timeout, max_context, max_output, api_base)
    are honoured.
    Bedrock entries additionally honour ``bedrock_api`` (surface),
    ``aws_profile`` (signing profile name) and ``region``; a minimal
    ``{"provider": "bedrock"}`` entry backfills surface and model from
    a Bedrock-backed Claude Code install (see
    :func:`_cc_bedrock_topology`).

    When the entry omits ``provider`` but specifies a model id whose
    shape implies a routing provider (Bedrock-prefixed Claude / Meta
    / Mistral / Cohere), the provider is derived via :func:`provider_of`
    so config-file entries like
    ``{"model": "us.anthropic.claude-opus-4-7"}`` route via Bedrock
    automatically without the operator having to spell out
    ``"provider": "bedrock"``.
    """
    from core.security.llm_family import provider_of as _provider_of
    provider = entry.get("provider", "")
    model_name = entry.get("model", "")
    if not provider and model_name:
        derived = _provider_of(model_name)
        if derived:
            provider = derived
    from .egress import names_local_server
    local = names_local_server(entry)
    if not provider and local:
        provider = "openai"  # Its interface is the usual one of a local server.
    if not model_name and provider:
        # Some servers take any name; the others say that they do not know it.
        model_name = PROVIDER_DEFAULT_MODELS.get(provider, "default" if local else "")
    if not model_name and provider in ("claudecode", "claudecode-resumable"):
        # CLI transport: same backend-resolved / sentinel model the env
        # builder would pick — a bare {"provider": "claudecode"} entry
        # is valid config.
        model_name = _resolve_claudecode_model()

    # Bedrock: resolve the surface first (the model backfill below is
    # surface-keyed), then backfill a missing model.  Surface ladder:
    # entry field → RAPTOR_BEDROCK_API env → a Bedrock-backed Claude
    # Code install's surface → mantle.  Unrecognised values snap to
    # mantle, same defensive shape as ``_build_bedrock_config``.
    if provider == "bedrock":
        cc_surface, cc_model = _cc_bedrock_topology()
        bedrock_api = (
            entry.get("bedrock_api")
            or os.getenv("RAPTOR_BEDROCK_API")
            or cc_surface
            or "mantle"
        ).lower()
        if bedrock_api not in ("mantle", "runtime"):
            bedrock_api = "mantle"
        if not model_name:
            # Minimal entry ({"provider": "bedrock"}): inherit the
            # model a working CC install resolved — but only
            # same-surface (bare vs prefixed id shapes are
            # surface-specific); else the bare Anthropic default.
            if cc_model and cc_surface == bedrock_api:
                model_name = cc_model
            else:
                if cc_model and cc_surface != bedrock_api:
                    logger.warning(
                        "bedrock config entry pins surface %r but the "
                        "Claude Code install uses %r — not inheriting "
                        "its model id (surface-specific shape); set "
                        "'model' explicitly in the entry",
                        bedrock_api, cc_surface,
                    )
                bare_default = PROVIDER_DEFAULT_MODELS.get("anthropic", "")
                if bare_default:
                    model_name = f"anthropic.{bare_default}"
    else:
        bedrock_api = "mantle"

    broker = model_broker(provider)
    api_key = entry.get("api_key")
    if not api_key:
        api_key = _key_without_entry_key(entry, provider)
    if not api_key and broker:
        api_key = read_broker_key(broker)
    # Bedrock-routed entries pick up the bearer (when present) the
    # same way other providers pick up their env-var key — gives
    # operators a single way to express "use this Bedrock model"
    # in config without also setting an explicit provider field.
    if not api_key and provider == "bedrock":
        api_key = os.getenv("AWS_BEARER_TOKEN_BEDROCK")

    # The canonical resolver chain (exact → dated → bedrock-prefix →
    # both), not a hand-rolled probe ladder: a dated AND prefixed id
    # (``us.anthropic.claude-x-20260101``) misses every single-strip
    # probe and silently runs with the generic fallback limits — an 8K
    # output ceiling and 32K context on a 128K/1M catalog model, the
    # truncation failure mode _resolve_model_entry's docstring records.
    from core.llm.model_data import resolve_model_limits
    limits = resolve_model_limits(model_name) or {}
    # Local Ollama models are genuinely free on catalog miss; every
    # other provider prices a miss at the shared fallback rate.
    if provider == "ollama":
        cost_per_1k = avg_cost_per_1k(model_name, default_per_1k=0.0)
    else:
        cost_per_1k = avg_cost_per_1k(model_name)

    # Honour the operator-configured remote Ollama host (see
    # ``_get_configured_models`` for the same fix in the cold-start
    # path); ``PROVIDER_ENDPOINTS["ollama"]`` is a localhost default
    # that's wrong for any operator running Ollama on a separate
    # machine. Validator surface mirrors ``_build_ollama_config`` so
    # an OLLAMA_HOST without a scheme fails the same way here.
    if entry.get("api_base"):
        # Explicit api_base in the entry wins — an operator pointing a
        # provider at a gateway / self-hosted endpoint must not have
        # their key sent to the public endpoint instead.
        api_base = entry["api_base"]
    elif provider == "ollama":
        from core.config import RaptorConfig
        ollama_base = _validate_ollama_url(RaptorConfig.OLLAMA_HOST)
        api_base = f"{ollama_base.rstrip('/')}/v1"
    else:
        api_base = PROVIDER_ENDPOINTS.get(provider) or (broker.api_base if broker else None)
    # Bedrock-only: per-model signing profile and region (both
    # non-secret names — the signer resolves the actual credential).
    # Region ladder: entry field → RAPTOR_BEDROCK_REGION env; ``None``
    # leaves ambient resolution (env region, then the signing
    # profile's configured region) to the dispatcher.
    if provider == "bedrock":
        aws_profile = entry.get("aws_profile") or None
        aws_region = (
            entry.get("region")
            or os.getenv("RAPTOR_BEDROCK_REGION")
            or None
        )
        # Surface-keyed id normalization: Mantle takes ONLY bare
        # ``<provider>.<model>`` ids (lossless fixes applied
        # automatically); runtime ids pass verbatim (prefixed ids,
        # versioned ids and ARNs are all legal there) with a loud
        # warning when the geographic prefix contradicts the region.
        if model_name:
            from core.llm.bedrock_prefixes import (
                mantle_model_id,
                prefix_region_mismatch,
            )
            if bedrock_api == "mantle":
                normalized = mantle_model_id(model_name)
                if normalized != model_name:
                    logger.info(
                        "bedrock: normalized model id %r -> %r for the "
                        "mantle surface (bare ids only)",
                        model_name, normalized,
                    )
                    model_name = normalized
            else:
                check_region = aws_region or os.getenv("AWS_REGION") \
                    or os.getenv("AWS_DEFAULT_REGION") or ""
                mismatch = prefix_region_mismatch(model_name, check_region)
                if mismatch:
                    logger.warning("bedrock: %s", mismatch)
    else:
        aws_profile = None
        aws_region = None

    # ClaudeCode CLI transport: the generic 120s / 8192-token defaults
    # below are calibrated for cloud APIs; the CC subprocess (plus
    # --json-schema structured output) measured 170s+ on heavy
    # structured reviews and serves flagship-class limits — use the
    # same 600s / flagship-proxy calibration as _build_claudecode_config
    # so a models.json claudecode entry doesn't silently run with a
    # fraction of the env-built config's budget. Explicit entry fields
    # still win via entry.get(...) in the construction.
    if provider in ("claudecode", "claudecode-resumable"):
        default_timeout = 600
        if not limits:
            # Sentinel / unknown ids: current Anthropic flagship as a
            # capacity proxy, mirroring the env builder.
            limits = MODEL_LIMITS.get(
                PROVIDER_DEFAULT_MODELS.get("anthropic", ""), {})
        default_max_output = limits.get("max_output", 32000)
        default_max_context = limits.get("max_context", 1000000)
    else:
        default_timeout = 120
        default_max_output = limits.get("max_output", 8192)
        default_max_context = limits.get(
            "max_context", _DEFAULT_MAX_CONTEXT_LOCAL)
    return ModelConfig(
        provider=provider,
        model_name=model_name,
        api_key=None if broker and os.getenv("RAPTOR_LLM_SOCKET") else api_key,
        api_base=api_base,
        max_tokens=entry.get("max_output", default_max_output),
        max_context=entry.get("max_context", default_max_context),
        timeout=entry.get("timeout", default_timeout),
        temperature=0.7,
        cost_per_1k_tokens=cost_per_1k,
        role=entry.get("role") or None,
        bedrock_api=bedrock_api,
        aws_profile=aws_profile,
        aws_region=aws_region,
        openai_api=entry.get("openai_api", "chat_completions"),
        reasoning_effort=entry.get("reasoning_effort"),
    )


def _build_fast_model_for(primary: 'ModelConfig') -> Optional['ModelConfig']:
    """Construct a same-provider fast/cheap-tier ModelConfig given the
    operator's primary. Returns ``None`` when the primary's provider
    has no fast-model mapping (Ollama, Claude Code), or if the primary is
    a local server, which has only the models it was given — then we
    leave ``specialized_models`` alone and the operator can configure
    explicitly.

    Reuses the primary's API key and api_base because the fast model
    sits on the same provider endpoint and authenticates with the
    same credential. Pulls cost / context limits from the model_data
    catalog so the same lookup tables drive both flagship and fast
    tiers — a future model addition only needs catalog entries, not
    plumbing changes here.
    """
    from .egress import is_local_model

    fast_name = PROVIDER_FAST_MODELS.get(primary.provider)
    if not fast_name or is_local_model(primary):
        return None

    limits = MODEL_LIMITS.get(fast_name, {})
    # Fast-tier names come from PROVIDER_FAST_MODELS (always catalogued);
    # a miss here means the catalog row was removed — treat as free
    # rather than inventing a price for a hardwired fast tier.
    cost_per_1k = avg_cost_per_1k(fast_name, default_per_1k=0.0)

    # A credential belongs to the selected endpoint. Automatic tier
    # selection must not send a custom gateway's key to a public default.
    api_base = primary.api_base or PROVIDER_ENDPOINTS.get(primary.provider)
    return ModelConfig(
        provider=primary.provider,
        model_name=fast_name,
        api_key=primary.api_key,
        api_base=api_base,
        openai_api=primary.openai_api,
        # Fast-tier work (verdicts, classification) is short-output by
        # design — no need to inherit the primary's max_tokens, which
        # may be sized for code-generation. Use the catalog default,
        # which is already provider-appropriate for the small model.
        max_tokens=limits.get("max_output", _DEFAULT_MAX_OUTPUT_LOCAL),
        max_context=limits.get("max_context", _DEFAULT_MAX_CONTEXT_LOCAL),
        timeout=primary.timeout,
        # Lower temperature than the primary's default — the workloads
        # routed here (yes/no, classify) don't benefit from sampling
        # variance and are more deterministic at lower temperature.
        temperature=0.0,
        cost_per_1k_tokens=cost_per_1k,
    )


def _openai_uses_dispatcher(mc: 'ModelConfig') -> bool:
    """Whether this OpenAI configuration takes the public dispatcher route.

    An implicit endpoint preserves legacy dispatcher routing. An explicit
    public endpoint uses it only when keyless; custom gateways stay direct.
    Token availability is checked separately during model selection and by
    the authenticated client at construction.
    """
    return bool(
        os.getenv("RAPTOR_LLM_SOCKET")
        and mc.provider == "openai"
        and (not mc.api_base
             or (not mc.api_key
                 and isinstance(mc.api_base, str)
                 and mc.api_base.rstrip("/") == PROVIDER_ENDPOINTS["openai"]))
    )


def _entry_auth_resolvable(mc: 'ModelConfig') -> bool:
    """True when a config-file entry can authenticate at call time.

    Most providers need ``api_key`` (inline or env-resolved).  Bedrock
    is the exception: in SigV4 mode ``api_key`` is ``None`` by design —
    the dispatcher resolves the AWS credential chain (profile / SSO /
    IMDS / static keys) and signs per request — so the entry counts
    when the environment carries either the bearer token or any SigV4
    credential signal.
    """
    # The dispatcher consumes these provider keys before the worker is
    # spawned. A worker with the socket and token FD can authenticate
    # through that route even though its environment has no API key.
    if (mc.provider in ("anthropic", "openai", "gemini")
            and os.getenv("RAPTOR_LLM_SOCKET")
            and os.getenv("RAPTOR_LLM_TOKEN_FD")
            and (mc.provider != "openai" or _openai_uses_dispatcher(mc))):
        return True
    if model_broker(mc.provider) and os.getenv("RAPTOR_LLM_SOCKET"):
        return True  # parent owns the broker credential
    if mc.api_key:
        return True
    if mc.provider == "bedrock":
        return bool(
            os.getenv("AWS_BEARER_TOKEN_BEDROCK")
        ) or bedrock_sigv4_intent()
    if mc.provider in ("claudecode", "claudecode-resumable"):
        # CLI transport authenticates through the installed ``claude``
        # binary's own session — no key to carry.  Lets an operator
        # declare CC as an explicit safety net behind an API primary
        # ({"provider": "claudecode", "role": "fallback"}).
        import shutil
        from core.llm.cc_adapter import no_claude
        return not no_claude() and shutil.which("claude") is not None
    if mc.provider == "ollama":
        # Local loopback / self-hosted inference server — no credential
        # to carry.  The endpoint itself (``OLLAMA_HOST``) is the only
        # thing needed and it always resolves (localhost default or an
        # operator-configured host), so a configured Ollama entry is
        # always auth-resolvable.  Without this, a role-less Ollama
        # primary entry was dropped by ``_config_ollama_primary`` and
        # every configured Ollama fallback was filtered out of
        # ``_get_default_fallback_models`` (both gate on this helper).
        return True
    return False


def why_not_claude_code(main: Optional['ModelConfig']) -> str:
    """Why Claude Code may not take over work from *main*, else an empty string.

    A local main model permits it only by a models.json entry for Claude Code
    with the role ``fallback``.
    """
    from .detection import _CLI_TRANSPORT_PROVIDERS
    from .egress import is_local_main_model

    if main is None or not is_local_main_model(main) or any(
            entry.get("provider") in _CLI_TRANSPORT_PROVIDERS
            and str(entry.get("role") or "").strip().lower() == "fallback"
            for entry in get_configured_models() if isinstance(entry, dict)):
        return ""
    return (f"RAPTOR did not move to Claude Code because the main model "
            f"{main.provider}/{main.model_name} is local. To permit that, models.json "
            'needs this entry: {"provider": "claudecode", "role": "fallback"}')


def _get_default_fallback_models() -> list['ModelConfig']:
    """
    Get default fallback models based on primary model tier.

    Reads config file first — entries with role="fallback" (or entries
    that aren't the primary model) become fallbacks. API keys resolve
    from config inline, then env var.

    For providers not covered by the config file, falls back to env var
    detection (original behaviour).

    Returns ALL available models; ``egress.may_take_over`` says which of them
    may stand in for the main model.
    """
    from core.config import RaptorConfig

    availability = detect_llm_availability()
    if not availability.external_llm:
        return []

    fallbacks = []
    config_providers = set()  # Track which providers the config covers

    # --- Config file entries first ---
    primary = _get_default_primary_model()
    primary_key = (primary.provider, primary.model_name) if primary else None

    for entry in _get_configured_models():
        if not isinstance(entry, dict):
            continue
        mc = _model_config_from_entry(entry)

        # Skip the primary model — compared on the NORMALIZED identity
        # (post provider-derivation / model backfill / Bedrock id
        # normalization). Comparing the raw entry tuple missed all
        # three transforms and re-added the primary as its own
        # fallback (e.g. a provider-less Bedrock-shaped model id, or a
        # bare claudecode entry whose model the resolver backfills).
        if primary_key and (mc.provider, mc.model_name) == primary_key:
            continue

        if _entry_auth_resolvable(mc):
            fallbacks.append(mc)
            config_providers.add(mc.provider)

    # --- Env var fallback for providers not in config ---
    def _is_primary(provider, model):
        return primary_key and (provider, model) == primary_key

    if "anthropic" not in config_providers and os.getenv("ANTHROPIC_API_KEY"):
        for model_name in ["claude-opus-4-6", "claude-sonnet-4-6"]:
            if _is_primary("anthropic", model_name):
                continue
            limits = MODEL_LIMITS.get(model_name, {})
            fallbacks.append(ModelConfig(
                provider="anthropic",
                model_name=model_name,
                api_key=os.getenv("ANTHROPIC_API_KEY"),
                max_tokens=limits.get("max_output", 32000),
                max_context=limits.get("max_context", 1000000),
                temperature=0.7,
                cost_per_1k_tokens=avg_cost_per_1k(model_name),
            ))

    if "openai" not in config_providers and os.getenv("OPENAI_API_KEY"):
        for model_name in ["gpt-5.4", "gpt-5.2"]:
            if _is_primary("openai", model_name):
                continue
            limits = MODEL_LIMITS.get(model_name, {})
            fallbacks.append(ModelConfig(
                provider="openai",
                model_name=model_name,
                api_key=os.getenv("OPENAI_API_KEY"),
                api_base=PROVIDER_ENDPOINTS["openai"],
                max_tokens=limits.get("max_output", 16384),
                max_context=limits.get("max_context", 128000),
                temperature=0.7,
                cost_per_1k_tokens=avg_cost_per_1k(model_name),
            ))

    if "gemini" not in config_providers and os.getenv("GEMINI_API_KEY"):
        for model_name in ["gemini-2.5-pro", "gemini-2.5-flash"]:
            if _is_primary("gemini", model_name):
                continue
            limits = MODEL_LIMITS.get(model_name, {})
            fallbacks.append(ModelConfig(
                provider="gemini",
                model_name=model_name,
                api_key=os.getenv("GEMINI_API_KEY"),
                api_base=PROVIDER_ENDPOINTS["gemini"],
                max_tokens=limits.get("max_output", 8192),
                max_context=limits.get("max_context", 1000000),
                temperature=0.7,
                cost_per_1k_tokens=avg_cost_per_1k(model_name),
            ))

    if (
        "mistral" not in config_providers
        and os.getenv("MISTRAL_API_KEY")
        and not _is_primary("mistral", "mistral-large-latest")
    ):
        fallbacks.append(ModelConfig(
                provider="mistral",
                model_name="mistral-large-latest",
                api_key=os.getenv("MISTRAL_API_KEY"),
                api_base=PROVIDER_ENDPOINTS["mistral"],
                max_tokens=8192,
                max_context=128000,
                temperature=0.7,
                cost_per_1k_tokens=avg_cost_per_1k("mistral-large-latest"),
            ))

    # Add local models. With a local server in the file, the user has said
    # which one to use: another that happens to run does not stand in for it.
    ollama_models = [] if _config_has_local_server() else _get_available_ollama_models()
    if ollama_models:
        ollama_base = _validate_ollama_url(RaptorConfig.OLLAMA_HOST)
        fallbacks.extend(ModelConfig(
                provider="ollama",
                model_name=model,
                api_base=f"{ollama_base}/v1",
                max_tokens=4096,
                temperature=0.7,
                cost_per_1k_tokens=0.0,
            ) for model in ollama_models[:3])

    return fallbacks


# ---------------------------------------------------------------------------
# Model role resolution
# ---------------------------------------------------------------------------

VALID_ROLES = {"analysis", "code", "consensus", "exploit", "fallback", "judge", "aggregate"}


def get_configured_models() -> list[dict]:
    """Return all model entries from the operator's config file."""
    return _get_configured_models()


def model_config_from_entry(entry: dict) -> 'ModelConfig':
    """Build a ModelConfig from a config-file entry dict."""
    return _model_config_from_entry(entry)


def resolve_model_roles(
    primary_model: Optional['ModelConfig'] = None,
    fallback_models: list['ModelConfig'] | None = None,
) -> dict[str, Any]:
    """Resolve model roles from configured models.

    If no roles are specified, applies defaults:
    - First model → analysis + code
    - Additional models → fallback

    Returns:
        {analysis_model: ModelConfig, code_model: ModelConfig,
         exploit_model: ModelConfig, consensus_models: [ModelConfig],
         judge_models: [ModelConfig], aggregate_models: [ModelConfig],
         fallback_models: [ModelConfig]}

    Raises:
        ConfigError on invalid role configurations.
    """
    # All three branches below return the same 6-key shape so callers
    # can iterate the dict without per-branch missing-key handling.
    # Pre-fix the empty-config branch missed `analysis_models` and
    # `judge_models`, and the no-roles default branch missed
    # `analysis_models` — consumers calling
    # `roles["analysis_models"]` crashed with KeyError if the empty
    # or no-roles branch produced the dict.
    if primary_model is None and not fallback_models:
        return {
            "analysis_model": None,
            "analysis_models": [],
            "code_model": None,
            "exploit_model": None,
            "consensus_models": [],
            "judge_models": [],
            "aggregate_models": [],
            "fallback_models": [],
        }

    all_models = []
    if primary_model:
        all_models.append(primary_model)
    if fallback_models:
        all_models.extend(fallback_models)

    # Check if any model has a role set
    has_roles = any(m.role for m in all_models)

    if not has_roles:
        # Default: first model = analysis + code, rest = fallback
        first = all_models[0] if all_models else None
        return {
            "analysis_model": first,
            "analysis_models": [first] if first is not None else [],
            "code_model": first,
            "exploit_model": first,
            "consensus_models": [],
            "judge_models": [],
            "aggregate_models": [],
            "fallback_models": all_models[1:] if len(all_models) > 1 else [],
        }

    # Validate roles
    _validate_model_roles(all_models)

    # Resolve by role
    analysis = [m for m in all_models if m.role == "analysis"]
    code = [m for m in all_models if m.role == "code"]
    exploit = [m for m in all_models if m.role == "exploit"]
    consensus = [m for m in all_models if m.role == "consensus"]
    judge = [m for m in all_models if m.role == "judge"]
    aggregate = [m for m in all_models if m.role == "aggregate"]
    fallbacks = [m for m in all_models if m.role == "fallback" or m.role is None]

    analysis_model = analysis[0] if analysis else (all_models[0] if all_models else None)
    code_model = code[0] if code else analysis_model
    exploit_model = exploit[0] if exploit else code_model

    return {
        "analysis_model": analysis_model,
        "analysis_models": analysis or ([all_models[0]] if all_models else []),
        "code_model": code_model,
        "exploit_model": exploit_model,
        "consensus_models": consensus,
        "judge_models": judge,
        "aggregate_models": aggregate,
        "fallback_models": fallbacks,
    }


def _validate_model_roles(models: list['ModelConfig']) -> None:
    """Validate model role configuration. Raises ConfigError on invalid combos."""
    roles = [m.role for m in models if m.role]

    # Check for invalid role names
    for m in models:
        if m.role and m.role not in VALID_ROLES:
            msg = (
                f"Invalid role '{m.role}' for model {m.model_name}. "
                f"Valid roles: {', '.join(sorted(VALID_ROLES))}"
            )
            raise ConfigError(msg)

    analysis_count = roles.count("analysis")
    code_count = roles.count("code")
    # A role-less entry is an implicit analysis model: the resolution in
    # ``resolve_model_roles`` seats ``all_models[0]`` as the
    # analysis_model when no entry carries an explicit "analysis" role.
    # So "has an analysis model" is satisfied by EITHER an explicit
    # analysis role OR any role-less entry — the auxiliary-role guards
    # below (judge/consensus/aggregate/code "without an analysis model")
    # must honour that, otherwise a role-less primary plus a judge/
    # consensus/etc. entry is wrongly rejected even though it resolves
    # to a perfectly valid lineup.
    has_roleless = any(not m.role for m in models)
    has_analysis = analysis_count > 0 or has_roleless
    has_consensus = "consensus" in roles
    has_code = code_count > 0
    # ``only_fallback`` likewise defers to a role-less entry: a role-less
    # primary plus one role:fallback entry is a working configuration,
    # not "all models are fallback".
    only_fallback = (
        bool(roles)
        and all(r == "fallback" for r in roles)
        and not has_roleless
    )

    has_judge = "judge" in roles
    has_aggregate = "aggregate" in roles

    if has_consensus and not has_analysis:
        msg = "Consensus models configured without an analysis model"
        raise ConfigError(msg)

    if has_judge and not has_analysis:
        msg = "Judge models configured without an analysis model"
        raise ConfigError(msg)

    if has_aggregate and not has_analysis:
        msg = "Aggregate model configured without an analysis model"
        raise ConfigError(msg)

    if has_code and not has_analysis:
        msg = "Code model configured without an analysis model"
        raise ConfigError(msg)

    if roles.count("aggregate") > 1:
        msg = "Multiple models with role 'aggregate'. Only one aggregate model is supported"
        raise ConfigError(msg)

    # Multiple analysis models is valid (multi-model mode)

    if code_count > 1:
        msg = "Multiple models with role 'code'. Only one code model is supported"
        raise ConfigError(msg)

    has_exploit = "exploit" in roles
    exploit_count = roles.count("exploit")
    if exploit_count > 1:
        msg = "Multiple models with role 'exploit'. Only one exploit model is supported"
        raise ConfigError(msg)

    if has_exploit and not has_analysis:
        msg = "Exploit model configured without an analysis model"
        raise ConfigError(msg)

    if only_fallback:
        msg = (
            "All models are configured as fallback with no analysis model. "
            "Set role to 'analysis' on at least one model."
        )
        raise ConfigError(msg)

    # Check for same model with two *incompatible* roles.
    # analysis+consensus is the conflict (use consensus role instead).
    # Same model for consensus+judge is fine — distinct tasks.
    _CONFLICTING_PAIRS = {frozenset({"analysis", "consensus"})}
    seen: dict[tuple[str, str], set[str]] = {}
    for m in models:
        if m.role:
            key = (m.provider, m.model_name)
            seen.setdefault(key, set()).add(m.role)
    for key, model_roles in seen.items():
        for pair in _CONFLICTING_PAIRS:
            if pair <= model_roles:
                msg = (
                    f"Model {key[1]} ({key[0]}) has conflicting roles: "
                    f"{sorted(pair)}"
                )
                raise ConfigError(msg)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

class ConfigError(Exception):
    """Configuration validation error."""


@dataclass
class ModelConfig:
    """Configuration for a specific model."""
    provider: str  # "anthropic", "openai", "mistral", "ollama", "gemini"
    model_name: str  # "claude-opus-4-6", "gpt-5.2", "llama3:70b", etc.
    api_key: str | None = None
    api_base: str | None = None  # For non-Anthropic providers
    max_tokens: int = 4096
    max_context: int = 32000
    temperature: float = 0.7
    timeout: float = 120
    cost_per_1k_tokens: float = 0.0  # Fallback rate — used only when model not in MODEL_COSTS
    enabled: bool = True
    role: str | None = None  # "analysis", "code", "consensus", "fallback", "judge", "aggregate"
    # Bedrock-only: which Bedrock surface to route this model through.
    # ``"mantle"`` (default) → ``bedrock-mantle.<region>.api.aws/anthropic/
    # v1/messages`` (native Anthropic Messages API, bare model IDs, full
    # feature support).  ``"runtime"`` → legacy InvokeModel at
    # ``bedrock-runtime.<region>.amazonaws.com/model/<id>/invoke``
    # (required for models not on Mantle or for cross-region inference
    # profile IDs).  Ignored for non-Bedrock providers.  Set globally via
    # ``RAPTOR_BEDROCK_API`` or per-model via the ``bedrock_api`` field
    # in ``models.json``.
    bedrock_api: str = "mantle"
    # Bedrock-only: pin the AWS profile that signs this model's
    # requests (a profile NAME — non-secret; the credential itself is
    # resolved by the dispatcher's signer at request time).  ``None``
    # → ambient resolution (RAPTOR_BEDROCK_PROFILE / AWS_PROFILE /
    # credential chain).  Set per-model via ``aws_profile`` in
    # ``models.json``.
    aws_profile: str | None = None
    # Bedrock-only: region used for BOTH the endpoint hostname and the
    # SigV4 signing scope — one value, they must agree.  ``None`` →
    # ambient resolution (AWS_REGION / AWS_DEFAULT_REGION, then the
    # signing profile's configured region).  Set per-model via
    # ``region`` in ``models.json`` or globally via
    # ``RAPTOR_BEDROCK_REGION``.
    aws_region: str | None = None
    # OpenAI API selection is explicit; existing configurations retain Chat.
    openai_api: str = "chat_completions"
    reasoning_effort: str | None = None

    def __post_init__(self) -> None:
        if self.openai_api not in ("chat_completions", "responses"):
            raise ConfigError("openai_api must be chat_completions or responses")
        if self.provider != "openai" and (self.openai_api != "chat_completions" or self.reasoning_effort is not None):
            raise ConfigError("OpenAI API settings require the openai provider")
        if self.reasoning_effort is not None and (
            type(self.reasoning_effort) is not str or self.reasoning_effort not in
            {"none", "minimal", "low", "medium", "high", "xhigh", "max"}
        ):
            raise ConfigError("unsupported OpenAI reasoning effort")

    def __repr__(self) -> str:
        """Dataclass-shaped repr with API keys and endpoint credentials masked.

        Belt-and-braces behind per-call-site redaction: ModelConfig
        instances travel through debug logs, error messages and
        exception args, and the auto-generated dataclass repr printed
        ``api_key`` verbatim — one stray ``%r``/f-string of a config
        object leaked the credential. Masking at the repr chokepoint
        also redacts endpoint userinfo and known secret URL parameters.
        The stored transport fields stay unchanged. ``str()`` falls through
        to this too (dataclasses define no separate ``__str__``).
        """
        parts = []
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name == "api_key" and value:
                value = "***"
            elif f.name == "api_base" and isinstance(value, str):
                from core.security.redaction import redact_url_field
                value = redact_url_field(value)
            parts.append(f"{f.name}={value!r}")
        return f"{self.__class__.__name__}({', '.join(parts)})"


def _shared_prefix_len(a: str, b: str) -> int:
    """Length of the common case-insensitive prefix of two model names —
    the specificity score for credential reuse (longer = closer relative)."""
    a, b = a.lower(), b.lower()
    n = 0
    for ca, cb in zip(a, b, strict=False):
        if ca != cb:
            break
        n += 1
    return n


DEFAULT_CACHE_MAX_ENTRIES = 10_000


def _default_cache_ttl() -> float | None:
    """Default LLM-cache TTL: 24h, env-overridable.

    ``RAPTOR_LLM_CACHE_TTL_S`` accepts a number of seconds, or
    ``none`` / ``off`` / ``0`` (or any non-positive value) to disable
    expiry entirely. A garbled value falls back to the 24h default —
    unlike audit-data deletion, cache expiry only costs a re-query, so
    defaulting on a bad value is safe.
    """
    raw = os.environ.get("RAPTOR_LLM_CACHE_TTL_S", "").strip().lower()
    if not raw:
        return 86_400.0
    if raw in ("none", "off"):
        return None
    try:
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError("non-finite cache TTL")
    except ValueError:
        return 86_400.0
    return val if val > 0 else None


def _default_cache_dir() -> Path:
    """Anchor the response cache to the RAPTOR install (RAPTOR_DIR),
    not the process cwd.  The old relative ``Path("out/llm_cache")``
    resolved against whatever directory the process happened to start
    in — a bare-shell invocation from a scanned repo dropped the cache
    into the target tree and missed the real cache on every call.
    Unset RAPTOR_DIR is a configuration error (KeyError) — the
    launcher always exports it, and tests pin it via the repo-root
    conftest.
    """
    return raptor_dir() / "out" / "llm_cache"


def _default_scorecard_path() -> Path:
    """Default scorecard sidecar path — shared resolver.

    Delegates to :func:`core.llm.scorecard.paths.default_scorecard_path`
    (RAPTOR_SCORECARD_PATH override → RAPTOR_DIR-anchored, KeyError
    when RAPTOR_DIR is unset). Imported lazily so constructing an
    LLMConfig does not pull the scorecard package at module-import time.
    """
    from core.llm.scorecard.paths import default_scorecard_path

    return default_scorecard_path()


def _default_enable_caching() -> bool:
    """Default LLM response caching: on, env-overridable.

    ``RAPTOR_LLM_CACHE`` set to ``off`` / ``none`` / ``0`` / ``false``
    / ``no`` disables the response cache for every LLMConfig
    constructed in (or inherited by) the process — no reads, no
    writes.  The refire lane needs this: a cached completion replays
    verbatim for any unchanged prompt, so a rerun meant to measure a
    fix's effect (calibration prompts, gate changes) silently grades
    frozen prior output wherever the prompt didn't change.  Any other
    value (or unset) keeps caching on.
    """
    raw = os.environ.get("RAPTOR_LLM_CACHE", "").strip().lower()
    return raw not in ("off", "none", "0", "false", "no")


@dataclass
class LLMConfig:
    """Main LLM configuration for RAPTOR."""

    # Primary model (fastest/most capable). None when no provider is available.
    primary_model: ModelConfig | None = field(default_factory=_get_default_primary_model)

    # Fallback models (in priority order)
    fallback_models: list[ModelConfig] = field(default_factory=_get_default_fallback_models)

    # Analysis-specific models (for different task types)
    specialized_models: dict[str, ModelConfig] = field(default_factory=dict)

    # Global settings
    enable_fallback: bool = True
    max_retries: int = 3
    retry_delay: float = 2.0
    retry_delay_remote: float = 5.0
    enable_caching: bool = field(default_factory=_default_enable_caching)
    cache_dir: Path = field(default_factory=_default_cache_dir)
    # Drop cache entries older than this on read. Default 24h: repeat
    # queries within a working day stay free and deterministic, while a
    # verdict from last month's model behaviour doesn't silently steer
    # today's analysis (the cache key pins the model NAME, so this
    # guards same-name drift — alias re-points, provider-side updates —
    # not model switches, which miss naturally). Entries without a
    # timestamp predate the TTL field and are honoured rather than
    # mass-evicted on upgrade. Override via RAPTOR_LLM_CACHE_TTL_S:
    # seconds, or "none"/"off"/0 to never expire.
    cache_ttl_seconds: float | None = field(default_factory=_default_cache_ttl)
    # Cap cache size by number of entries. After each successful save
    # the oldest files (by mtime) are evicted until at or under this
    # cap. None or 0 = no eviction (cache grows unboundedly — the pre-cap
    # default; out/llm_cache accumulated for the life of the install).
    # The directory-walk per save is O(N); the 10k default sits at the
    # documented comfort limit of that walk, beyond which a real cache
    # backend would be more appropriate. Invalid limits use the bounded
    # default instead of crashing cache writes or deleting every entry.
    cache_max_entries: int | None = DEFAULT_CACHE_MAX_ENTRIES
    enable_cost_tracking: bool = True
    max_cost_per_scan: float = 10.0  # USD
    # Non-dollar resource governor. The dollar cap above is inert for
    # local/free models (cost reconciles to $0) and for audit runs that
    # default max_cost_per_scan to inf — so a looping or runaway local
    # run has no backstop. These caps gate at the same provider
    # chokepoint as the dollar budget but independently of
    # ``enable_cost_tracking`` (a free run may turn cost tracking off).
    # ``None`` means that dimension is unlimited (the default, so
    # existing behaviour is unchanged until an operator opts in).
    max_seconds_per_scan: float | None = None   # wall-clock deadline
    max_calls_per_scan: int | None = None       # total provider calls
    max_tokens_per_scan: int | None = None      # aggregate tokens
    # Model scorecard (core/llm/scorecard) — track per-model
    # reliability across decision classes and use measured miss-rate
    # to gate fast-tier short-circuit decisions. None or False
    # means consumers run their full path without scorecard
    # consultation. RAPTOR_SCORECARD_PATH overrides the default so
    # tests and sandboxed runs can isolate the on-disk reliability
    # data (read at construction time, per config instance). The
    # default is RAPTOR_DIR-anchored (see
    # core.llm.scorecard.paths.default_scorecard_path) for the same
    # reason as ``_default_cache_dir`` above: a cwd-relative ledger
    # fragments reliability history per-cwd and lands inside the
    # scanned repo on bare-shell runs.
    scorecard_path: Path = field(default_factory=_default_scorecard_path)
    scorecard_enabled: bool = True
    # When False, do not retain disagreement-sample reasoning text.
    # Defense-in-depth privacy switch for operators on shared
    # infrastructure where the LLM's reasoning summary may quote
    # source code under analysis.
    scorecard_retain_samples: bool = True
    # Probability (0-1) that a call to a trusted (short-circuiting)
    # cell still runs full ANALYSE so fresh ground-truth comparison
    # data keeps flowing in — drift detection via random sampling.
    # Default 5%: catches drift within ~20-60 trusted calls while
    # preserving most of the savings (~95% short-circuit retained).
    # Set 0.0 to disable (trusted = forever-trusted until manual
    # reset); set higher to validate more aggressively.
    scorecard_shadow_rate: float = 0.05

    # Freshness half-life (days) for age-weighting scorecard reliability counts at
    # verdict time. Recent observations dominate stale ones, so a model that
    # regressed behind a floating alias (notably Gemini, which exposes no
    # version signal) surfaces instead of being averaged against its own past.
    # ``None`` (default) DISABLES weighting — counts are summed unweighted,
    # identical to the pre-freshness behaviour. Enabling lowers the effective
    # sample size, so confirm the cold-start impact with the offline measurement
    # before turning it on by default. See the design memo.
    scorecard_freshness_half_life_days: float | None = None

    def __post_init__(self) -> None:
        """Seed ``specialized_models`` with same-provider fast-tier
        defaults for routing-light task types (binary verdicts,
        classification). Operator-set entries are preserved — we only
        fill slots the operator hasn't claimed.

        Skips silently when:
          * no primary model is available (no provider to map from);
          * the primary's provider has no entry in
            ``PROVIDER_FAST_MODELS`` (Ollama, Claude Code) — those
            providers don't have a meaningful "smaller, cheaper"
            sibling within the family that we can pick automatically.
        """
        from .task_types import FAST_TIER_TASKS

        if air_gap.is_on():
            from .egress import leaves_this_computer
            kept = [model for model in self.fallback_models if not leaves_this_computer(model)]
            if len(kept) != len(self.fallback_models):
                logger.warning("Air gap mode: %d model(s) on other computers left out.",
                               len(self.fallback_models) - len(kept))
            self.fallback_models = kept
            self.specialized_models = {task: model for task, model in self.specialized_models.items()
                                       if not leaves_this_computer(model)}
        if self.primary_model is None:
            return
        fast_config = _build_fast_model_for(self.primary_model)
        if fast_config is None:
            return
        for task in FAST_TIER_TASKS:
            self.specialized_models.setdefault(task, fast_config)

    def _configured_models(self) -> list[ModelConfig]:
        """Every model the operator has configured: primary + fallbacks +
        specialized."""
        models: list[ModelConfig] = []
        if self.primary_model is not None:
            models.append(self.primary_model)
        models.extend(self.fallback_models or [])
        models.extend((self.specialized_models or {}).values())
        return models

    def config_for_model(self, model_id: str) -> ModelConfig:
        """Build a ModelConfig for an arbitrary ``model_id``, reusing the
        most specific credential already configured.

        Resolution, most specific first:
          1. an exact configured entry for ``model_id`` — returned as-is, so
             its per-model settings (temperature, base, role) are preserved;
          2. shorthand expansion — a bare token like ``"haiku"`` / ``"opus"``
             is looked up as a hyphen-separated segment of some configured
             model's bare name. When exactly one configured model matches,
             its full entry is returned as if that name had been passed.
             Ambiguous (>1 match) raises with the candidate list; missing
             (0 matches) falls through to (3);
          3. otherwise, among configured models of the same provider that
             carry a credential, the one whose name shares the longest prefix
             with ``model_id`` — a configured ``claude-opus-4-6`` lends its
             key to ``claude-opus-4-8`` ahead of a ``claude-haiku-*`` entry;
             its api_key / api_base are borrowed onto a config for ``model_id``;
          4. otherwise a bare config (api_key=None) so the SDK / dispatcher /
             provider env var supplies the credential at call time.
        """
        from core.llm.model_data import (
            _strip_dated_alias,
            resolve_model_limits,
        )
        from core.security.llm_family import (
            bare_model_id,
            provider_of,
            resolve_model_shorthand,
            routing_model_id,
            unknown_model_message,
        )

        candidates = self._configured_models()
        bare = bare_model_id(model_id)
        for mc in candidates:
            if mc.model_name in (model_id, bare):
                return mc
            if _strip_dated_alias(mc.model_name) == bare:
                return mc
            # Bare-to-bare: a ``bedrock/anthropic.claude-x`` override
            # must resolve to the configured ``anthropic.claude-x``
            # entry (its wire-form name and credentials), not fall
            # through to a synthesized config.
            if bare_model_id(mc.model_name) == bare:
                return mc

        # Shorthand expansion: when the operator passes a bare tier token
        # like ``"haiku"`` / ``"opus"`` / ``"sonnet"``, match it against the
        # hyphen-separated segments of each configured model's bare name.
        # Only when exactly one configured model matches — ambiguous or
        # missing input falls through to provider_of and the loud-failure
        # path below. Zero-match shorthand is left for provider_of to
        # surface the standard error; multi-match raises inside
        # resolve_model_shorthand with the candidate list so the operator
        # can pick.
        seen_bare: set[str] = set()
        deduped_names: list[str] = []
        for mc in candidates:
            key = _strip_dated_alias(mc.model_name)
            if key not in seen_bare:
                seen_bare.add(key)
                deduped_names.append(mc.model_name)
        resolved = resolve_model_shorthand(model_id, deduped_names)
        if resolved is not None:
            for mc in candidates:
                if mc.model_name == resolved:
                    logger.info(
                        "Resolved shorthand '%s' -> '%s' from configured models", model_id, mc.model_name
                    )
                    return mc

        if model_id in _PROVIDER_BUILDERS:
            mc = _PROVIDER_BUILDERS[model_id]()  # type: ignore[assignment]
            if mc is not None:
                return mc

        provider = provider_of(model_id)
        if not provider:
            # Fail loudly rather than synthesizing a keyless, provider-less
            # config that fails opaquely downstream — an explicit override
            # with an unrecognizable name is almost always a typo / nickname.
            raise ValueError(unknown_model_message(model_id))
        # Auth-resolvable, not api_key-bearing: a SigV4 Bedrock entry
        # carries api_key=None by design (the dispatcher signs per
        # request), yet its surface/profile/region are exactly what an
        # override of a sibling Bedrock model needs to borrow.
        same_provider = [
            mc for mc in candidates
            if mc.provider == provider and _entry_auth_resolvable(mc)
        ]
        if same_provider:
            target = bare_model_id(model_id)
            best = max(
                same_provider,
                key=lambda mc: _shared_prefix_len(
                    target, bare_model_id(mc.model_name)
                ),
            )
            # Canonical resolver chain — covers dated/prefixed forms
            # the two-step probe missed.
            limits = resolve_model_limits(bare) or {}
            return ModelConfig(
                provider=provider,
                # Wire-form name: Bedrock ids need the vendor-dotted
                # segment; a fully-bared name is not a valid model id.
                model_name=routing_model_id(model_id),
                api_key=best.api_key,
                api_base=best.api_base,
                max_tokens=limits.get("max_output", best.max_tokens),
                max_context=limits.get("max_context", best.max_context),
                # Bedrock routing fields ride along (defaults for other
                # providers): dropping them sent a borrowed-credential
                # override to the wrong surface / ambient region.
                bedrock_api=best.bedrock_api,
                aws_profile=best.aws_profile,
                aws_region=best.aws_region,
                openai_api=best.openai_api,
                reasoning_effort=best.reasoning_effort,
            )
        return ModelConfig(provider=provider, model_name=routing_model_id(model_id))

    def to_file(self, config_path: Path) -> None:
        """Save a MINIMAL snapshot of this configuration to JSON.

        **What this writes:** the primary model's provider+model_name
        and the `enable_fallback` flag. NOTHING ELSE.

        **What this does NOT write:**
          * api_key / api_base — credentials should not be persisted to
            on-disk config; round-trip via env vars / CLI flags.
          * max_tokens / max_context / temperature / etc. — these are
            looked up from the model registry by name at load time
            so the persisted file stays small and stable across model
            registry updates.
          * fallback_models / specialized_models — multi-model setups
            should be authored in `~/.config/raptor/models.json`
            (the canonical operator config), not in a CLI-emitted
            snapshot.
          * Budget / retry / cache settings — defaults from
            `LLMConfig` are intentionally re-applied each run so
            operator changes take effect.

        This file is intended for the CLI's "save current run config"
        feature only. Callers that need full round-trip serialisation
        should construct config explicitly from the operator's
        `~/.config/raptor/models.json` rather than via this method.

        Mode 0o600 so the file isn't world-readable even though it
        deliberately omits credentials — defence in depth against
        future field additions.
        """
        from core.json import save_json
        primary = None
        if self.primary_model:
            primary = {
                "provider": self.primary_model.provider,
                "model_name": self.primary_model.model_name,
            }
        save_json(config_path, {
            "primary_model": primary,
            "fallback_enabled": self.enable_fallback,
        }, mode=0o600)

    def get_model_for_task(self, task_type: str) -> ModelConfig | None:
        """Get the model registered for `task_type`, falling back to
        ``primary_model``. Returns None if neither is configured.

        The signature was previously typed `-> ModelConfig` despite
        the `return self.primary_model` falling through to a field
        that is `Optional[ModelConfig]` — a typing lie that caused
        downstream callers to skip None-guards and crash with
        AttributeError on `None.max_context` / `None.provider` /
        etc. Caller `LLMClient.generate` now also guards (batch 080),
        but the signature should match reality so type-checkers
        catch new callers that miss the guard.
        """
        if task_type in self.specialized_models:
            model = self.specialized_models[task_type]
            if model.enabled:
                return model
        return self.primary_model



# Preserve the former detection-flag re-export for explicit wildcard imports.
__all__ = [name for name in globals() if not name.startswith("_")] + ["OPENAI_SDK_AVAILABLE"]
