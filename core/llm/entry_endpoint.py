"""Whether a models.json entry has an endpoint of its own.

An entry's key belongs to the entry's endpoint. The provider's own public
address, written out, is not another endpoint.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_ANTHROPIC_ENDPOINT = "https://api.anthropic.com"
_BEDROCK_HOST = re.compile(
    r"bedrock-(runtime|runtime-fips|mantle)\.[a-z0-9-]+\.(amazonaws\.com(\.cn)?|api\.aws)")


class UnsupportedEndpointError(RuntimeError, SystemExit):
    """An entry sets an endpoint that its provider's client does not use.

    Also a ``SystemExit``, so a command that does not handle it ends with the
    message and status 1 instead of a traceback.
    """

    def __init__(self, message: str):
        super().__init__(message)
        self.code = message


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"https": 443, "http": 80}.get(parts.scheme)


def has_custom_endpoint(provider: str, api_base: object) -> bool:
    """Whether ``api_base`` leads elsewhere than the provider's own address."""
    if not api_base:
        return False
    from core.llm.model_brokers import model_broker
    from core.llm.model_data import PROVIDER_ENDPOINTS

    provider = provider.lower()
    try:
        origin = _origin(api_base)  # type: ignore[arg-type]
        if provider == "bedrock":
            return not (origin[0] == "https" and origin[2] == 443
                        and _BEDROCK_HOST.fullmatch(origin[1] or ""))
        broker = model_broker(provider)
        own = (_ANTHROPIC_ENDPOINT if provider == "anthropic"
               else broker.api_base if broker else PROVIDER_ENDPOINTS.get(provider))
        return own is None or origin != _origin(own)
    except (AttributeError, TypeError, ValueError):
        return True  # Not a URL, so not the provider's address either.


def _ignores_endpoint(provider: str) -> bool:
    if provider == "gemini":
        # Without google-genai the OpenAI client is used, which honours it.
        from core.llm.detection import _sdk_available
        return _sdk_available("GENAI_SDK_AVAILABLE")
    return provider in ("anthropic", "bedrock")


def require_usable_endpoints(entries: list) -> None:
    """Refuse a config with an endpoint that RAPTOR would not use."""
    from core.security.llm_family import provider_of

    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or not entry.get("api_base"):
            continue
        provider = entry.get("provider") or provider_of(str(entry.get("model") or ""))
        provider = provider.lower() if isinstance(provider, str) else ""
        if not has_custom_endpoint(provider, entry["api_base"]) or not _ignores_endpoint(provider):
            continue
        other = ("For another Bedrock endpoint, set AWS_ENDPOINT_URL_BEDROCK instead."
                 if provider == "bedrock" else
                 'For a gateway with an OpenAI-compatible interface, set "provider": "openai".')
        from core.llm.detection import _models_config_path
        from core.security.log_sanitisation import escape_nonprintable
        raise UnsupportedEndpointError(
            f"models.json entry {number} sets api_base, but RAPTOR calls the provider "
            f"{provider} only at its own address. "
            f"Remove api_base from the entry to use that address. {other} "
            f"File: {escape_nonprintable(str(_models_config_path()))}")
