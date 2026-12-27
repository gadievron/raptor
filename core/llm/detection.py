"""
LLM availability detection.

Answers the question "what's available?" — SDK presence, API keys,
Ollama reachability, Claude Code, config file migration.

Single source of truth: all callers should use detect_llm_availability()
instead of ad-hoc env var or PATH checks.
"""

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from core.config import RaptorConfig
from core.llm.models_config_perm import (
    WorldReadableModelsConfigError,
    loose_mode_bits,
    refuse_exposed_inline_keys,
)
from core.logging import get_logger
from core.source.streams import preserving_stream_error

logger = get_logger()

# Validate SDK imports when a provider needs them, rather than importing
# every optional SDK just to read configuration or resolve an offline banner.
# Importing the real module (not find_spec) still catches broken installs.
_SDK_IMPORTS = {
    "OPENAI_SDK_AVAILABLE": "openai",
    "ANTHROPIC_SDK_AVAILABLE": "anthropic",
    "GENAI_SDK_AVAILABLE": "google.genai",
    # Bedrock signing requires botocore, not boto3.
    "BOTOCORE_SDK_AVAILABLE": "botocore",
}
_SDK_AVAILABILITY: dict[str, bool] = {}


def _sdk_available(name):
    # Preserve explicit availability overrides used by callers and tests.
    if name in globals():
        return globals()[name]
    if name not in _SDK_AVAILABILITY:
        import importlib
        try:
            importlib.import_module(_SDK_IMPORTS[name])
        except ImportError as error:
            logger.debug("%s SDK probe failed: %s", _SDK_IMPORTS[name], error)
            _SDK_AVAILABILITY[name] = False
        else:
            _SDK_AVAILABILITY[name] = True
    return _SDK_AVAILABILITY[name]


def __getattr__(name):
    if name in _SDK_IMPORTS:
        return _sdk_available(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals()) | set(_SDK_IMPORTS))


@dataclass
class LLMAvailability:
    """Result of LLM availability detection.

    Single source of truth — no caller should check env vars,
    PATH, or Ollama endpoints directly.
    """
    external_llm: bool  # An LLM reachable via SDK (cloud keys, Ollama, config file)
    claude_code: bool   # Claude Code is available (running inside it, or installed on PATH)
    llm_available: bool  # Someone will do the reasoning work (external_llm or claude_code)


def _validate_ollama_url(url: str) -> str:
    """Validate and normalise an Ollama URL.

    Ollama's own canonical ``OLLAMA_HOST`` is a schemeless ``host:port``
    (e.g. ``127.0.0.1:11434``), so a missing scheme is the common,
    *valid* case rather than an error — we default it to ``http://``.
    An empty value is still rejected so a genuinely unset/blank config
    surfaces loudly instead of becoming ``http:///api/tags``.
    """
    url = url.strip().rstrip('/')
    if not url:
        msg = "Ollama URL is empty (set OLLAMA_HOST)"
        raise ValueError(msg)
    if not url.startswith(('http://', 'https://')):
        url = f"http://{url}"
    return url


def _host_is_local(raw: str) -> bool:
    """True if *raw* (a URL or bare ``host[:port]``) resolves to the
    local machine.

    Uses ``urlparse`` so ``localhost.attacker.example`` and
    ``127.0.0.1.evil`` are not mis-classified as local (which would
    disclose a remote OLLAMA host in logs).

    Covers the full 127.0.0.0/8 loopback range, IPv6 ``::1``, and
    ``0.0.0.0`` (INADDR_ANY — Ollama's default bind on some installs).
    """
    from ipaddress import ip_address
    from urllib.parse import urlparse

    candidate = raw if "://" in raw else f"//{raw}"
    try:
        host = (urlparse(candidate).hostname or "").lower()
    except ValueError:
        # A malformed value (e.g. an unbalanced IPv6 bracket in
        # OLLAMA_HOST) must never raise — callers invoke this inside
        # exception handlers — and must classify as NOT local so the
        # value gets redacted rather than disclosed. The raw-value
        # fallback below still recognises a plainly-loopback literal.
        host = ""
    if host in ("localhost", "0.0.0.0"):
        return True
    # Try the parsed hostname first, then fall back to the raw value
    # stripped of brackets (handles bare "::1" which urlparse can't parse).
    for attempt in (host, raw.strip().strip("[]")):
        if not attempt:
            continue
        try:
            return ip_address(attempt).is_loopback
        except ValueError:
            continue
    return False


def _redact_remote_host(text: str, url: str) -> str:
    """Strip *url*'s host (and ``host:port``) from *text* before logging.

    Connection errors from requests/urllib3 embed the target host in
    their message (``HTTPConnectionPool(host='...', port=...)``), so
    redacting the display name alone still leaked a remote OLLAMA
    host through the interpolated exception text.
    """
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
    except ValueError:
        return text
    for token in (parts.netloc, parts.hostname):
        if token:
            text = text.replace(token, "[REMOTE-OLLAMA]")
    return text


_cached_ollama_models: list[str] | None = None
_cached_ollama_capabilities: dict[
    tuple[str, str], frozenset[str] | None,
] = {}
_ollama_capability_probing_disabled: set[str] = set()
_ollama_checked: bool = False

_OLLAMA_CAPABILITY_PROBE_BUDGET_S = 2.0

# Encoder-only architectures reported by Ollama versions without
# capability metadata.
_OLLAMA_EMBEDDING_FAMILIES = frozenset({
    "bert", "nomic-bert", "xlm-roberta", "roberta",
})


def _is_ollama_embedding_model(model: dict) -> bool:
    """Fallback for Ollama versions without capability metadata.

    Matches ``embed`` in the name or an encoder-only family. Capability
    metadata is authoritative whenever the server provides it.
    """
    if "embed" in str(model.get("name", "")).lower():
        return True
    details = model.get("details")
    if not isinstance(details, dict):
        return False
    families = details.get("families") or []
    if not isinstance(families, list):
        families = []
    names = {str(f).lower() for f in [details.get("family"), *families] if f}
    return bool(names & _OLLAMA_EMBEDDING_FAMILIES)


def _ollama_capabilities(value: object) -> frozenset[str] | None:
    """Normalise an Ollama capability list, or return None if absent."""
    if not isinstance(value, list) or not all(
        isinstance(capability, str) for capability in value
    ):
        return None
    return frozenset(capability.lower() for capability in value)


def _show_ollama_capabilities(
    ollama_url: str, model_name: str, timeout: float,
) -> tuple[frozenset[str] | None, bool]:
    """Return model capabilities and whether later show probes should stop."""
    from core.llm.egress import loopback_safe_post

    try:
        response = loopback_safe_post(
            f"{ollama_url}/api/show",
            json={"model": model_name},
            timeout=timeout,
        )  # nosemgrep: sinks.raptor.web.ssrf.dynamic-url
    except Exception as e:  # noqa: BLE001
        err_display = str(e)
        if not _host_is_local(RaptorConfig.OLLAMA_HOST):
            err_display = _redact_remote_host(err_display, ollama_url)
        logger.debug(
            "Could not inspect Ollama model %s capabilities: %s",
            model_name,
            err_display,
        )
        return None, True

    if response.status_code != 200:
        return None, False
    try:
        data = response.json()
        if not isinstance(data, dict):
            return None, False
    except Exception as e:  # noqa: BLE001
        err_display = str(e)
        if not _host_is_local(RaptorConfig.OLLAMA_HOST):
            err_display = _redact_remote_host(err_display, ollama_url)
        logger.debug(
            "Could not inspect Ollama model %s capabilities: %s",
            model_name,
            err_display,
        )
        return None, False

    if "capabilities" not in data:
        return None, True
    capabilities = _ollama_capabilities(data["capabilities"])
    return capabilities, False


def _ollama_model_supports_completion(
    model: dict, ollama_url: str, probe_deadline: float,
) -> bool:
    """Return whether an Ollama model can serve completion requests.

    Capability metadata from /api/tags or /api/show is authoritative.
    Servers that expose neither retain the name/family heuristic as a
    compatibility fallback. All show requests share one time budget;
    a transport failure or legacy response disables later show probes
    for that server during this process.
    """
    model_name = str(model["name"])
    cache_key = (ollama_url, model_name)
    capabilities = _ollama_capabilities(model.get("capabilities"))
    if capabilities is not None:
        _cached_ollama_capabilities[cache_key] = capabilities
    elif cache_key in _cached_ollama_capabilities:
        capabilities = _cached_ollama_capabilities[cache_key]
    elif ollama_url in _ollama_capability_probing_disabled:
        capabilities = None
    else:
        remaining = probe_deadline - monotonic()
        if remaining <= 0:
            _ollama_capability_probing_disabled.add(ollama_url)
            capabilities = None
        else:
            capabilities, stop_probing = _show_ollama_capabilities(
                ollama_url,
                model_name,
                min(_OLLAMA_CAPABILITY_PROBE_BUDGET_S, remaining),
            )
            if stop_probing:
                _ollama_capability_probing_disabled.add(ollama_url)
        _cached_ollama_capabilities[cache_key] = capabilities

    if capabilities is not None:
        return "completion" in capabilities
    return not _is_ollama_embedding_model(model)


def _get_available_ollama_models() -> list[str]:
    """Get list of available Ollama chat models (embedding-only models
    excluded). Cached per-process to avoid repeated HTTP checks."""
    global _cached_ollama_models, _ollama_checked
    if _ollama_checked:
        return _cached_ollama_models or []

    # Validate URL OUTSIDE the broad except below. A malformed
    # OLLAMA_HOST (no scheme, etc.) used to be swallowed as "could not
    # connect" and cached as `[]` — the operator saw "no Ollama
    # running" with no hint that the URL itself was the problem, and
    # the bad cache poisoned every later call in the same process.
    # Surface the configuration error directly so the operator can fix
    # the env var. Per-call cost is negligible (string check).
    ollama_url = _validate_ollama_url(RaptorConfig.OLLAMA_HOST)

    try:
        # ``ollama_url`` is validated via ``_validate_ollama_url``
        # (line 82); operator-config-supplied + scheme-locked.
        # loopback_safe_get: bypasses proxy env for loopback URLs —
        # on mandatory-proxy hosts a plain requests.get routed
        # localhost:11434 through the corporate proxy and Ollama was
        # misdetected as absent.
        from core.llm.egress import loopback_safe_get
        response = loopback_safe_get(f"{ollama_url}/api/tags", timeout=2)  # nosemgrep: sinks.raptor.web.ssrf.dynamic-url
        if response.status_code == 200:
            data = response.json()
            probe_deadline = (
                monotonic() + _OLLAMA_CAPABILITY_PROBE_BUDGET_S
            )
            _cached_ollama_models = [
                str(model['name']) for model in data.get('models', [])
                if isinstance(model, dict) and model.get('name')
                and _ollama_model_supports_completion(
                    model, ollama_url, probe_deadline,
                )
            ]
            _ollama_checked = True
            return _cached_ollama_models
        # Non-200: Ollama-shaped endpoint that isn't serving models.
        # Cache the negative result — without this, every LLMConfig()
        # construction on a key-less install re-paid the probe (up to
        # the 2s connect timeout on filtered/proxied hosts), defeating
        # the per-process cache this function promises.
        _cached_ollama_models = []
        _ollama_checked = True
    except Exception as e:  # noqa: BLE001
        if _host_is_local(RaptorConfig.OLLAMA_HOST):
            ollama_display = RaptorConfig.OLLAMA_HOST
            err_display = str(e)
        else:
            # Redact the exception text too, not just the display
            # name — requests/urllib3 connection errors embed the
            # target host verbatim in their message.
            ollama_display = '[REMOTE-OLLAMA]'
            err_display = _redact_remote_host(str(e), ollama_url)
        logger.debug("Could not connect to Ollama at %s: %s", ollama_display, err_display)
        # Cache the unreachable result too (see the non-200 branch) —
        # an absent Ollama is the common case on cloud-key installs.
        _cached_ollama_models = []
        _ollama_checked = True
    return []


def _check_litellm_installed() -> bool:
    """Check for litellm: auto-migrate config if present, stop if compromised.

    Returns True if litellm was found, False otherwise. The migration
    attempt here is best-effort (failures are swallowed) — callers must
    still run :func:`_check_litellm_migration` to surface manual
    guidance when auto-migration failed.
    """
    try:
        from importlib.metadata import PackageNotFoundError
        from importlib.metadata import version as pkg_version
        try:
            installed = pkg_version("litellm")

            # litellm is installed — PyYAML is guaranteed (transitive dep).
            # Pre-emptively migrate config before any other checks.
            #
            # Catch the specific failure modes rather than bare
            # `except Exception`:
            #   * RuntimeError — Path.home() raises this when no HOME
            #     is set (some daemon/systemd-unit environments).
            #   * OSError — exists() / migration file ops.
            # (yaml.YAMLError — malformed source config — never
            # reaches here: _try_auto_migrate swallows it internally
            # and returns False.)
            # Bare `except Exception` would also swallow programming
            # bugs (AttributeError, NameError) introduced by future
            # edits — losing valuable signal during development.
            try:
                old_config = Path.home() / ".config/litellm/config.yaml"
                new_config = Path.home() / ".config/raptor/models.json"
                if old_config.exists() and not new_config.exists():
                    _try_auto_migrate(old_config, new_config)
            except (RuntimeError, OSError):
                pass  # Migration is best-effort

            if installed in ("1.82.7", "1.82.8"):
                msg = (
                    f"\n  ⚠️  WARNING: litellm=={installed} is installed and contains malicious code.\n"
                    f"  It exfiltrates API keys, SSH keys, and cloud credentials.\n"
                    f"  RAPTOR no longer uses litellm, but the package can still harm your system.\n"
                    f"\n"
                )
                if installed == "1.82.8":
                    # Removal must scope to Python's actual site-packages
                    # locations rather than `find / -path '*/litellm*'`
                    # which would:
                    #   * traverse the whole filesystem on multi-mount /
                    #     NFS hosts (hours; hits /proc/*, /sys/*),
                    #   * delete unrelated files whose path happens to
                    #     contain "litellm" (logs, research papers,
                    #     symlinks, /tmp scratch dirs).
                    # Narrow to the known Python site dirs from `python
                    # -c "import site; print(site.getsitepackages(),
                    # site.getusersitepackages())"`. The for-loop
                    # iterates each one and only touches files literally
                    # under `<sitedir>/litellm*` and the matching .pth.
                    msg += (
                        "  Version 1.82.8 runs on ANY Python startup via a .pth file.\n"
                        "  Do NOT use pip to remove it — pip invokes Python, triggering the payload.\n"
                        "\n"
                        "  1. Identify your Python site-packages locations:\n"
                        "     python -c 'import site; print(*site.getsitepackages(), site.getusersitepackages())'\n"
                        "\n"
                        "  2. For EACH location printed above, remove the litellm package + .pth shim:\n"
                        "     SITE=/exact/path/from/step/1\n"
                        "     rm -rf \"$SITE\"/litellm \"$SITE\"/litellm-*.dist-info\n"
                        "     find \"$SITE\" -maxdepth 1 -name 'litellm*.pth' -delete\n"
                        "\n"
                        "  Then rotate all API keys, SSH keys, and cloud credentials.\n"
                    )
                else:
                    msg += (
                        "  Remove it: pip uninstall litellm\n"
                    )
                msg += (
                    "\n"
                    "  Ref: https://github.com/BerriAI/litellm/issues/24518\n"
                )
                print(msg)
                msg_0 = (
                    f"RAPTOR cannot run with litellm {installed} installed. "
                    f"Remove it using the instructions above, then try again. "
                    f"Ref: https://github.com/BerriAI/litellm/issues/24518"
                )
                raise SystemExit(msg_0)

            return True  # litellm found (migration attempt was best-effort)
        except PackageNotFoundError:
            return False  # litellm not installed
    except ImportError:
        return False  # importlib.metadata not available


def _try_auto_migrate(old_config: Path, new_config: Path) -> bool:
    """Attempt to auto-migrate LiteLLM YAML config to RAPTOR JSON.

    Only runs if PyYAML is installed (e.g. as a transitive dependency).
    Does not require or import litellm.

    Returns True if migration succeeded, False if it couldn't run.
    """
    try:
        import yaml
    except ImportError:
        return False


    # Allowlist of providers RAPTOR's downstream code can handle.
    # LiteLLM supports a much wider set (vertex_ai, sagemaker,
    # cohere, replicate, etc.) — migrating those produces JSON
    # entries that our config loader silently ignores at best, or
    # crashes on at worst. Skip with a debug log so the operator can
    # see what was dropped and add a manual entry if needed.
    # ``bedrock`` is first-class downstream (config.py registers
    # _build_bedrock_config; _config_has_keyed_models recognises the
    # provider and its auth signals), so Bedrock entries migrate too —
    # pre-fix they were silently dropped to skipped_unknown.
    _SUPPORTED_PROVIDERS = frozenset({
        "anthropic", "openai", "gemini", "mistral", "ollama", "claudecode",
        "bedrock",
    })

    try:
        with preserving_stream_error(Path(old_config).open(encoding="utf-8")) as f:
            data = yaml.safe_load(f)

        if not data or not isinstance(data.get('model_list'), list):
            return False

        models = []
        skipped_unknown: list[str] = []
        for entry in data['model_list']:
            if not isinstance(entry, dict):
                continue

            params = entry.get('litellm_params', {}) or {}
            underlying = params.get('model', '')
            if not underlying or '/' not in underlying:
                continue

            provider = underlying.split('/')[0]
            model_name = underlying.split('/', 1)[1]

            if provider not in _SUPPORTED_PROVIDERS:
                # Drop the entry rather than write an unsupported
                # provider into the migrated config. The loader would
                # later silently skip it (best case) or crash on a
                # missing builder (worst case).
                skipped_unknown.append(f"{provider}/{model_name}")
                continue

            model_entry = {"provider": provider, "model": model_name}

            # Resolve API key
            api_key_val = params.get('api_key', '')
            if api_key_val and isinstance(api_key_val, str):
                if api_key_val.startswith('os.environ/'):
                    env_var = api_key_val.replace('os.environ/', '')
                    key = os.getenv(env_var)
                    if key:
                        # Don't store resolved keys — env var takes precedence
                        pass
                    else:
                        # Env var not set, store a placeholder
                        model_entry["api_key"] = f"${{{env_var}}}"
                else:
                    model_entry["api_key"] = api_key_val

            models.append(model_entry)

        if not models:
            return False

        if skipped_unknown:
            logger.info(
                "Auto-migration skipped %d unsupported provider(s): %s. "
                "RAPTOR supports: %s. Add a manual entry to %s if needed.",
                len(skipped_unknown),
                ", ".join(skipped_unknown),
                ", ".join(sorted(_SUPPORTED_PROVIDERS)),
                new_config,
            )

        # Write new config with restrictive permissions atomically
        from core.json import save_json
        save_json(new_config, {"models": models}, mode=0o600)

        # Check if any keys need attention
        needs_keys = any(
            e.get("api_key", "").startswith("${") or "api_key" not in e
            for e in models
        )
        key_msg = ""
        if needs_keys:
            key_msg = (
                "\n"
                "  ⚠️  Some models need API keys. Either:\n"
                "    - Set env vars (ANTHROPIC_API_KEY, OPENAI_API_KEY, etc.), or\n"
                "    - Replace placeholders in the JSON with actual keys\n"
            )

        print(
            f"\n  [raptor] Auto-migrated LiteLLM config → {new_config}\n"
            f"  Converted {len(models)} model(s) from {old_config}\n"
            f"{key_msg}"
            f"\n"
            f"  Your old config at {old_config} was not modified.\n"
        )
        return True

    except Exception as e:  # noqa: BLE001
        logger.debug("Auto-migration failed: %s", e)
        return False


def _check_litellm_migration() -> None:
    """Print migration guidance if old LiteLLM config exists but new config does not."""
    try:
        old_config = Path.home() / ".config/litellm/config.yaml"
        new_config = Path.home() / ".config/raptor/models.json"
    except RuntimeError:
        # Path.home() can fail in environments with no HOME set
        return

    if old_config.exists() and not new_config.exists():
        # Try auto-migration if PyYAML happens to be installed
        if _try_auto_migrate(old_config, new_config):
            return

        # Manual migration guidance
        sample = _generate_sample_config()
        sample_indented = "\n".join("    " + line for line in sample.splitlines())
        print(
            "\n  [raptor] LiteLLM is no longer used. Your config needs migrating.\n"
            "\n"
            "  Found:    ~/.config/litellm/config.yaml\n"
            "  Expected: ~/.config/raptor/models.json\n"
            "\n"
            "  Create the new config:\n"
            "\n"
            "    mkdir -p -m 700 ~/.config/raptor\n"
            "    chmod 700 ~/.config/raptor   # if the folder existed already\n"
            "    cat > ~/.config/raptor/models.json << 'EOF'\n"
            f"{sample_indented}\n"
            "    EOF\n"
            "    chmod 600 ~/.config/raptor/models.json\n"
            "\n"
            "  Copy your API keys from the old config into the new one, or\n"
            "  set them as env vars (ANTHROPIC_API_KEY, OPENAI_API_KEY, etc.).\n"
            "\n"
            "  Your old config at ~/.config/litellm/config.yaml is not modified.\n"
            "  Delete it when you're done migrating (if no other tools use it).\n"
        )


def _generate_sample_config() -> str:
    """Generate a sample models.json config from current defaults.

    Uses PROVIDER_DEFAULT_MODELS so the example stays in sync with
    the actual defaults. Includes a commented example showing the
    api_key field format. Called by migration guidance and CLI help.
    """

    from .model_data import PROVIDER_DEFAULT_MODELS

    models = []
    for provider, model in PROVIDER_DEFAULT_MODELS.items():
        models.append({"provider": provider, "model": model})

    from core.json import dumps_display

    raw = dumps_display({"models": models})

    # Add a commented example showing how to add an API key.
    # Our JSON parser strips // comments, so this is safe to copy-paste.
    #
    # NB the example uses ``"REDACTED"`` rather than ``"sk-ant-..."``
    # — operators occasionally pasted the literal "..." form into
    # models.json verbatim. The dispatcher then sent that obvious
    # placeholder to Anthropic in the Authorization header, which
    # rejects it with 401. The new placeholder reads as clearly
    # non-functional and points to the env-var path as the default.
    raw += "\n// To add API keys inline (alternative to env vars):\n"
    raw += '// {"provider": "anthropic", "model": "claude-opus-4-6", "api_key": "REDACTED — copy your real key here"}\n'

    return raw


# ``RAPTOR_CONFIG`` is core.llm's models.json path.
# packages/exploit_feasibility historically overloaded the same
# variable for its analysis-settings JSON before cutting over to
# ``RAPTOR_EF_CONFIG`` (docs/environment.md), so stale environments
# may still point RAPTOR_CONFIG at an AnalysisConfig file. These
# field names are AnalysisConfig's signature (a seed
# subset of its distinctive fields — any one suffices, so the set
# doesn't need to be exhaustive) — a dict with no "models" key but
# any of these was almost certainly written for the OTHER reader, so
# say so instead of silently seeing zero models.
_ANALYSIS_SETTINGS_KEYS = frozenset({
    "checksec_path", "ropgadget_path", "one_gadget_path",
    "timeout_fast", "enable_caching", "cache_dir",
    "max_gadgets_to_analyze", "verify_format_n_empirically",
    "sample_address_space",
})

_schema_mismatch_warned: set = set()


def looks_like_analysis_settings(data: object) -> bool:
    """True when *data* is shaped like ``packages/exploit_feasibility``'s
    AnalysisConfig JSON rather than a models config."""
    return (
        isinstance(data, dict)
        and "models" not in data
        and bool(_ANALYSIS_SETTINGS_KEYS.intersection(data))
    )


def _warn_analysis_settings_mismatch(config_path: Path) -> None:
    """Once per path per process — actionable, names the other reader."""
    key = str(config_path)
    if key in _schema_mismatch_warned:
        return
    _schema_mismatch_warned.add(key)
    logger.error(
        "RAPTOR_CONFIG points at %s, which looks like a "
        "packages/exploit_feasibility analysis-settings file "
        "(AnalysisConfig JSON), not a models config. core.llm expects "
        "{\"models\": [...]} or a bare list here — no models will be "
        "loaded. Point RAPTOR_CONFIG at models.json; "
        "exploit-feasibility settings moved to RAPTOR_EF_CONFIG "
        "(see docs/environment.md).",
        config_path,
    )


def _models_config_path() -> Path:
    """Resolved models config path: ``$RAPTOR_CONFIG`` when set,
    otherwise ``~/.config/raptor/models.json``."""
    config_path_str = os.getenv('RAPTOR_CONFIG')
    if config_path_str:
        return Path(config_path_str).resolve()
    return Path.home() / ".config/raptor/models.json"


# Provider spellings that declare the claude CLI transport — the same
# aliases ``create_provider`` accepts. A config listing only these has
# explicitly chosen the CLI transport; anything else in the list means
# the operator configured something beyond it.
_CLI_TRANSPORT_PROVIDERS = frozenset({
    "claudecode", "claudecode-resumable",
    "claude-code", "claude-code-resumable", "claude_code",
})


def models_config_status() -> tuple[str, Path]:
    """Classify the operator's models config file for diagnostics.

    Consumed by the no-external-LLM transport banner so it can say
    WHY the run is on the CLI transport instead of the blanket "No
    external LLM configured" — a ``{"models": []}`` stub or an
    unparseable file otherwise reads as an intentional setup.

    Returns ``(status, path)`` where status is one of:

    * ``"absent"``       — no file at the resolved path
    * ``"unparseable"``  — file exists but doesn't parse as a models
      config (bad JSON or wrong shape)
    * ``"other_schema"`` — the file is an analysis-settings config
      (``_read_config_models`` already logs a precise error for it)
    * ``"empty"``        — file parses but lists zero model entries
    * ``"cli_only"``     — every listed entry explicitly declares the
      claude CLI transport (an intentional setup, not a misconfig)
    * ``"external"``     — anything else is listed (including
      malformed non-dict entries, which route nowhere)
    """
    path = _models_config_path()
    if not path.exists():
        return ("absent", path)
    try:
        from core.json import load_json_with_comments

        data = load_json_with_comments(path)
        if data is None:
            return ("unparseable", path)
        if isinstance(data, dict):
            if looks_like_analysis_settings(data):
                return ("other_schema", path)
            model_list = data.get("models", [])
            if not isinstance(model_list, list):
                return ("unparseable", path)
        elif isinstance(data, list):
            model_list = data
        else:
            return ("unparseable", path)
    except Exception:  # noqa: BLE001 — diagnostics must never raise
        return ("unparseable", path)

    if not model_list:
        return ("empty", path)
    external = any(
        not (isinstance(entry, dict)
             and entry.get("provider") in _CLI_TRANSPORT_PROVIDERS)
        for entry in model_list
    )
    return ("external" if external else "cli_only", path)


# Roles recognised only by the thinking-model scorer
# (``_get_best_thinking_model`` boosts entries tagged thinking /
# reasoning). They are not in ``VALID_ROLES`` but do change selection,
# so they must not trip the unknown-role warning below.
_SCORER_HINT_ROLES = frozenset({"thinking", "reasoning"})

# (config path, entry name, role repr) triples already warned about —
# ``_read_config_models`` runs many times per process and the warning
# must print once per offending entry, not once per read.
_warned_unknown_roles: set[tuple[str, str, str]] = set()


def _warn_unknown_roles(model_list: list, config_path: Path) -> None:
    """Warn once per config entry whose ``role`` is not a known value.

    An unknown role (e.g. ``"primary"``) is a trap wherever roles are
    consulted: multi-model role resolution rejects it via ConfigError,
    and Bedrock default-primary selection skips the entry — so a
    config error that *names* the operator's intent ("primary") can
    silently produce the opposite (the run falls through to the CLI
    transport). Paths that don't consult roles still pick the entry,
    so the warning states the role does nothing rather than claiming
    the entry is dead. This is the single load chokepoint every
    consumer reads through, so the warning fires no matter which
    resolution path runs. Diagnostics must never break config reads —
    any internal failure degrades to a debug line.
    """
    try:
        # Lazy import: core.llm.config imports this module at load
        # time, and VALID_ROLES stays authoritative there.
        from .config import VALID_ROLES
        from core.security.log_sanitisation import escape_nonprintable
        for entry in model_list:
            if not isinstance(entry, dict):
                continue
            role = entry.get("role")
            if role is None or role == "":
                continue
            if isinstance(role, str) and (
                role in VALID_ROLES or role in _SCORER_HINT_ROLES
            ):
                continue
            name = str(
                entry.get("model") or entry.get("provider") or "<unnamed>")
            key = (str(config_path), name, repr(role))
            if key in _warned_unknown_roles:
                continue
            _warned_unknown_roles.add(key)
            logger.warning(
                "models config %s: entry %r has unknown role %r — "
                "the role is never honoured: where roles are "
                "consulted, multi-model role resolution rejects it "
                "and Bedrock default-primary selection skips the "
                "entry. Valid roles: %s; omit 'role' to make the "
                "entry a default-primary candidate.",
                escape_nonprintable(str(config_path)), name, role,
                ", ".join(sorted(VALID_ROLES)),
            )
    except Exception as e:  # noqa: BLE001 — diagnostics never block reads
        logger.debug("unknown-role check skipped: %s", e)


def _read_config_models() -> list:
    """Read model entries from RAPTOR config file.

    Shared config file parsing — used by both detection and config modules.
    Returns a list of model dicts, or empty list on any error.

    Schema guard: ``RAPTOR_CONFIG`` is also read by
    ``packages/exploit_feasibility`` as its analysis-settings path (one
    name, two schemas). A file shaped like AnalysisConfig JSON logs an
    actionable error (once per path) naming that other use instead of
    silently yielding zero models.

    Anthropic model names are resolved through the live ``/v1/models``
    inventory before return: operators usually configure unversioned
    aliases (e.g. ``claude-haiku-4-5``) but the SDK requires the
    versioned snapshot (``claude-haiku-4-5-20251001``). See
    :mod:`core.llm.model_resolution` for the resolver and its failure
    posture (verbatim passthrough on any error).

    Permission gate: this loader reads the identical file the
    dispatcher credential seeder does, so it applies the identical
    fail-closed gate (:mod:`core.llm.models_config_perm`) — a
    group/other-readable file that carries inline ``api_key`` entries
    refuses to load instead of carrying the exposed keys into live
    transports.

    Raises:
        WorldReadableModelsConfigError: the file is group/other-
            readable AND carries inline API keys, and
            ``RAPTOR_ALLOW_WORLD_READABLE_MODELS_JSON=1`` is not set.
            The message names the ``chmod 600`` remedy. Deliberately
            NOT folded into the return-[] error posture below — a
            silent zero-model result would hide the refusal (and its
            remedy) behind whatever downstream fallback runs next.
    """
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._journal_refusal import JournalProtectionRefused

    try:
        from core.llm._models_config_custody import load_models_config

        config_path = _models_config_path()

        data = load_models_config(config_path)
        if data is None:
            return []

        # Accept both {"models": [...]} and bare [...]
        if isinstance(data, dict):
            if looks_like_analysis_settings(data):
                _warn_analysis_settings_mismatch(config_path)
                return []
            model_list = data.get("models", [])
            if not isinstance(model_list, list):
                return []
        elif isinstance(data, list):
            model_list = data
        else:
            return []

        # Fail-closed permission gate, BEFORE anything consumes the
        # entries' api_key fields (_apply_anthropic_resolution uses
        # them for the network inventory fetch).
        loose_mode = loose_mode_bits(config_path)
        if loose_mode is not None:
            refuse_exposed_inline_keys(config_path, loose_mode, model_list)

        _warn_unknown_roles(model_list, config_path)
        return _apply_anthropic_resolution(model_list)
    except (LLMBudgetExceededError, JournalProtectionRefused):
        raise  # A protected consumption refusal must not become parse fallback.
    except WorldReadableModelsConfigError:
        # The refusal must surface — swallowing it into the return-[]
        # posture turns a named, remediable exposure into a silent
        # zero-model brick.
        raise
    except Exception as e:  # noqa: BLE001
        logger.debug("detection: model list parse failed, returning []: %s", e)
        return []


def _apply_anthropic_resolution(entries: list) -> list:
    """Rewrite each Anthropic entry's ``model`` field through the resolver.

    Non-anthropic entries are returned unchanged. Anthropic entries
    with no ``model`` field, a non-string ``model``, or no api_key
    are returned unchanged (the resolver needs the key for the
    inventory fetch). Resolution failures fall through to verbatim
    so a misconfigured or unreachable Anthropic API can never break
    config reads.
    """
    try:
        from .model_resolution import resolve_anthropic
    except ImportError:
        return entries

    out = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("provider") != "anthropic":
            out.append(entry)
            continue
        name = entry.get("model")
        api_key = entry.get("api_key") or os.getenv("ANTHROPIC_API_KEY")
        if not isinstance(name, str) or not api_key:
            out.append(entry)
            continue
        resolved = resolve_anthropic(name, api_key)
        if resolved == name:
            out.append(entry)
        else:
            new_entry = dict(entry)
            new_entry["model"] = resolved
            # Preserve the operator's input for diagnostics. Run logs
            # and reports can show "configured as X, resolved to Y".
            new_entry.setdefault("_configured_model", name)
            out.append(new_entry)
    return out


def bedrock_sigv4_intent() -> bool:
    """True when the environment carries a SigV4 credential signal for
    Bedrock: a RAPTOR-pinned profile, an ambient AWS profile, env
    access keys, or a shared credentials file.

    This is the selection-side twin of the predicate inside
    ``CredentialStore.bedrock_session_warnings`` — both must agree on
    what counts as "the operator configured SigV4", so detection never
    reports a Bedrock model the signer can't authenticate (or the
    reverse).  It gates only *explicitly configured* Bedrock routes
    (a config-file entry or a ``RAPTOR_BEDROCK_*`` env var); it is
    never a selection signal by itself.  ``AWS_REGION`` alone is
    deliberately NOT signal — it's set for unrelated reasons on any
    AWS user's machine.
    """
    return bool(
        os.getenv("RAPTOR_BEDROCK_PROFILE")
        or os.getenv("AWS_PROFILE")
        or (os.getenv("AWS_ACCESS_KEY_ID")
            and os.getenv("AWS_SECRET_ACCESS_KEY"))
        or os.getenv("AWS_SHARED_CREDENTIALS_FILE")
        or (Path.home() / ".aws" / "credentials").is_file()
    )


def _config_has_keyed_models() -> bool:
    """Check if the RAPTOR config file has any usable model.

    A model is usable if it has an API key (inline or via env var)
    AND the required SDK is installed to talk to its provider.
    """
    from core.security.llm_family import provider_of

    from .model_data import PROVIDER_ENV_KEYS

    for entry in _read_config_models():
        if not isinstance(entry, dict):
            continue

        provider = entry.get("provider", "")
        # When the operator config omits ``provider`` but specifies
        # a Bedrock-shaped model id, derive the routing provider
        # via ``provider_of`` so the entry is recognised here.
        if not provider:
            model_name = entry.get("model", "")
            if model_name:
                provider = provider_of(model_name)

        # Check SDK availability for this provider
        if provider == "anthropic":
            if not (_sdk_available("ANTHROPIC_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE")):
                continue
        elif provider == "ollama":
            if not _sdk_available("OPENAI_SDK_AVAILABLE"):
                continue
        elif provider == "gemini":
            if not (_sdk_available("GENAI_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE")):
                continue
        elif provider in ("openai", "mistral"):
            if not _sdk_available("OPENAI_SDK_AVAILABLE"):
                continue
        elif provider == "bedrock":
            # Bedrock entries are usable via the dispatcher (no SDK
            # in this process) OR via direct SigV4 (botocore in this
            # process).  Either path counts.  Without this branch,
            # an operator with AWS credentials + a config-file Bedrock
            # model + no dispatcher route + botocore installed would
            # fail detection (the May 28 review's "direct-SigV4 gap").
            if not (bool(os.getenv("RAPTOR_LLM_SOCKET"))
                    or _sdk_available("BOTOCORE_SDK_AVAILABLE")):
                continue
        elif not _sdk_available("OPENAI_SDK_AVAILABLE"):
            continue

        # Check if model has a key
        if entry.get("api_key"):
            return True
        env_key = PROVIDER_ENV_KEYS.get(provider)
        if env_key and os.getenv(env_key):
            return True
        # Bedrock auth signals: bearer token OR any SigV4 credential
        # source (env access keys, pinned/ambient profile, shared
        # credentials file).  The operator opted in by writing the
        # Bedrock entry; profile-backed SigV4 must count the same as
        # static keys or detection contradicts the dispatcher's signer,
        # which resolves profiles fine.  AWS_REGION alone is NOT
        # signal — it's set for unrelated reasons on any AWS user's
        # machine.
        if provider == "bedrock" and (
            os.getenv("AWS_BEARER_TOKEN_BEDROCK")
            or bedrock_sigv4_intent()
        ):
            return True

    return False


_cached_llm_availability: LLMAvailability | None = None


def detect_llm_availability() -> LLMAvailability:
    """
    Single source of truth for LLM availability.

    Checks all possible LLM sources once and returns cached flags that
    all callers should use instead of ad-hoc env var checks.
    Result is cached per-process to avoid repeated Ollama HTTP checks.

    Returns:
        LLMAvailability with three flags: external_llm, claude_code, llm_available
    """
    global _cached_llm_availability
    if _cached_llm_availability is not None:
        return _cached_llm_availability

    _check_litellm_installed()
    # Always run the migration check, whether or not litellm is
    # installed. _check_litellm_installed attempts auto-migration as a
    # best-effort side effect but swallows failures and returns True
    # whenever litellm is present — pre-fix the guidance below was
    # gated on `not litellm_found`, so an operator with litellm
    # installed and a stale LiteLLM config whose auto-migration failed
    # never saw the step-by-step manual migration instructions.
    # When the earlier attempt succeeded (or no old config exists)
    # this is a cheap no-op (two Path.exists checks); when it failed,
    # this retries once and, on a second failure, prints the manual
    # guidance.
    _check_litellm_migration()

    # Check cloud API keys, gated on SDK availability
    has_anthropic = bool(os.getenv("ANTHROPIC_API_KEY")) and (_sdk_available("ANTHROPIC_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE"))
    has_openai = bool(os.getenv("OPENAI_API_KEY")) and _sdk_available("OPENAI_SDK_AVAILABLE")
    has_gemini = bool(os.getenv("GEMINI_API_KEY")) and (_sdk_available("GENAI_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE"))
    has_mistral = bool(os.getenv("MISTRAL_API_KEY")) and _sdk_available("OPENAI_SDK_AVAILABLE")

    # AWS Bedrock — gate on EXPLICIT opt-in only, NOT bare AWS_REGION
    # (which is set for countless unrelated reasons on any AWS user's
    # box and would FP-fire detection on AWS users who don't run RAPTOR
    # against Bedrock).  Recognised explicit signals:
    #   * ``AWS_BEARER_TOKEN_BEDROCK`` — the AWS-recommended bearer
    #     token; its presence is an unambiguous statement of intent.
    #   * A config-file model with a Bedrock-shaped name AND any
    #     AWS-credential signal (checked downstream in
    #     ``_config_has_keyed_models``).
    # Direct (non-dispatcher) Bedrock use requires botocore; the
    # dispatcher route handles signing in the parent and only needs
    # the env signal here.  Without dispatcher AND without botocore
    # there's no usable Bedrock path even if the env signal is present,
    # so we additionally require either ``has_dispatcher_route`` (set
    # below) OR ``BOTOCORE_SDK_AVAILABLE`` for ``has_bedrock`` to count.
    # ``has_dispatcher_route`` is computed a few lines down; we wire
    # the join after both are known.
    #
    # Signals, all explicit statements of intent: the bearer token,
    # or a RAPTOR-specific Bedrock env var (``RAPTOR_BEDROCK_MODEL``
    # pins a model, ``RAPTOR_BEDROCK_PROFILE`` pins a SigV4 profile).
    # Ambient AWS credentials (AWS_PROFILE, ~/.aws/credentials) are
    # NOT signal here — they gate only explicitly-configured Bedrock
    # entries (see ``_config_has_keyed_models``), never selection.
    has_bedrock_signal = bool(
        os.getenv("AWS_BEARER_TOKEN_BEDROCK")
        or os.getenv("RAPTOR_BEDROCK_MODEL")
        or os.getenv("RAPTOR_BEDROCK_PROFILE")
    )

    has_cloud_keys = (
        has_anthropic or has_openai or has_gemini or has_mistral
    )

    # Phase B credential-isolation: a worker spawned via the
    # dispatcher has ``RAPTOR_LLM_SOCKET`` set but no API keys in
    # env (post-Phase-C this is the steady state). The dispatcher
    # itself was constructed in the parent against the parent's
    # keys, so external-LLM access is in fact available via the
    # UDS — count it as ``external_llm`` for downstream gating
    # (Phase 4 orchestration in raptor_agentic.py, the ``--prep-only``
    # decision in agent.py, etc.). Without this, Phase C would
    # silently degrade ``--sequential`` runs to ClaudeCodeProvider /
    # manual-review even though the operator configured an API key.
    has_dispatcher_route = bool(os.getenv("RAPTOR_LLM_SOCKET"))

    # Bedrock signal counts only when a usable Bedrock path exists:
    # via the dispatcher (parent does the signing) or direct via
    # botocore.  Bearer-token-via-dispatcher requires no SDK in this
    # process; SigV4-via-dispatcher requires botocore in the parent
    # process (which the dispatcher checks separately) — both modes
    # only need ``has_dispatcher_route`` here.
    has_bedrock = has_bedrock_signal and (
        has_dispatcher_route or _sdk_available("BOTOCORE_SDK_AVAILABLE")
    )
    has_cloud_keys = has_cloud_keys or has_bedrock

    # Check config file for models with valid keys (no import from config.py
    # needed — just check if any model entry has an API key, either inline
    # or via env var for its provider)
    has_config_file = False
    if not has_cloud_keys and not has_dispatcher_route:
        has_config_file = _config_has_keyed_models()

    # Check Ollama reachability (requires OpenAI SDK for API calls)
    has_ollama = _sdk_available("OPENAI_SDK_AVAILABLE") and bool(_get_available_ollama_models())

    # Check Claude Code environment
    in_claude_code = bool(os.getenv("CLAUDECODE"))
    claude_on_path = shutil.which("claude") is not None
    claude_code = in_claude_code or claude_on_path

    external_llm = (
        has_cloud_keys or has_config_file or has_ollama or has_dispatcher_route
    )

    availability = LLMAvailability(
        external_llm=external_llm,
        claude_code=claude_code,
        llm_available=external_llm or claude_code,
    )

    logger.debug(
        "LLM availability: external_llm=%s, claude_code=%s, llm_available=%s", availability.external_llm, availability.claude_code, availability.llm_available
    )

    # Warn about specific misconfigurations
    _warn_unusable_keys()

    _cached_llm_availability = availability
    return availability


def _warn_unusable_keys() -> None:
    """Warn if API keys are set but the required SDK is missing."""
    from .model_data import PROVIDER_ENV_KEYS

    sdk_requirements = {
        "anthropic": ("anthropic or openai", _sdk_available("ANTHROPIC_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE")),
        "openai": ("openai", _sdk_available("OPENAI_SDK_AVAILABLE")),
        "gemini": ("google-genai or openai", _sdk_available("GENAI_SDK_AVAILABLE") or _sdk_available("OPENAI_SDK_AVAILABLE")),
        "mistral": ("openai", _sdk_available("OPENAI_SDK_AVAILABLE")),
    }

    for provider, env_var in PROVIDER_ENV_KEYS.items():
        if os.getenv(env_var):
            sdk_name, available = sdk_requirements.get(provider, ("openai", _sdk_available("OPENAI_SDK_AVAILABLE")))
            if not available:
                logger.warning(
                    f"{env_var} is set but the {sdk_name} SDK is not installed. "
                    f"Install with: pip install {sdk_name.split(' or ')[0]}"
                )

    # Bedrock: warn ONLY when the operator has set an explicit opt-in
    # signal (bearer token or a RAPTOR_BEDROCK_* env var) AND no
    # usable path is available (no dispatcher route, no botocore).
    # Gating on bare AWS_REGION here would FP-warn every AWS user who
    # happens to have the env var set for unrelated reasons; that's
    # what we're avoiding by keying off the explicit signals.
    if (os.getenv("AWS_BEARER_TOKEN_BEDROCK")
            or os.getenv("RAPTOR_BEDROCK_MODEL")
            or os.getenv("RAPTOR_BEDROCK_PROFILE")):
        has_dispatcher_route = bool(os.getenv("RAPTOR_LLM_SOCKET"))
        if not has_dispatcher_route and not _sdk_available("BOTOCORE_SDK_AVAILABLE"):
            logger.warning(
                "A Bedrock opt-in signal (AWS_BEARER_TOKEN_BEDROCK or a "
                "RAPTOR_BEDROCK_* env var) is set but neither the dispatcher "
                "(RAPTOR_LLM_SOCKET) nor botocore is available for Bedrock "
                "calls.  Install botocore (pip install botocore; boto3 "
                "also includes it) or run via the RAPTOR dispatcher."
            )


# Keep explicit wildcard imports compatible without resolving SDKs eagerly.
__all__ = [name for name in globals() if not name.startswith("_")] + list(_SDK_IMPORTS)
