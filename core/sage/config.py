"""SAGE configuration for RAPTOR."""

import logging
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from core.config import env_flag as _env_flag

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 30.0
_DEFAULT_URL = "http://localhost:8090"
_OLLAMA_URL = "http://localhost:11435"


def ensure_loopback_no_proxy() -> None:
    """Exempt loopback from proxy env vars for this process.

    httpx honours HTTP_PROXY/HTTPS_PROXY but — unlike browsers — does
    not special-case loopback: with a proxy set and no NO_PROXY entry,
    every call to the localhost SAGE/Ollama sidecars is routed to a
    proxy that cannot reach this machine's loopback, and SAGE silently
    degrades to unavailable. Corporate NO_PROXY values rarely include
    loopback, so append it ourselves. Additive and idempotent —
    non-loopback SAGE hosts still use the configured proxy chain over https.

    Over plain http a proxy could read and change everything, and a session
    can set HTTP_PROXY. So requests to exactly the address in SAGE_URL or
    SAGE_OLLAMA_URL go there directly. So do those to this computer in any
    spelling, such as 127.0.0.2 or ``localhost.``.

    Lives here (not client.py) so hooks.py can call it without a
    hooks↔client import cycle; every SAGE consumer already imports
    this module.
    """
    if not any(
        os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                  "http_proxy", "https_proxy", "all_proxy")
    ):
        return
    for var in ("NO_PROXY", "no_proxy"):
        entries = [e.strip() for e in os.environ.get(var, "").split(",") if e.strip()]
        for host in ("localhost", "127.0.0.1", "::1", *_reached_directly()):
            if host not in entries:
                entries.append(host)
        os.environ[var] = ",".join(entries)


def _reached_directly() -> list[str]:
    """The configured servers that no proxy gets to see, as NO_PROXY names them."""
    return [address for address, here in _servers() if here or address.startswith("http:")]


def is_readable_by_others() -> bool:
    """Whether a configured server on another computer uses plain http."""
    return any(address.startswith("http:") and not here for address, here in _servers())


def _servers() -> list[tuple[str, bool]]:
    """Scheme, host and port of the configured servers, and if it is this computer."""
    from .server_identity import is_loopback_host
    found = []
    for name in ("SAGE_URL", "SAGE_OLLAMA_URL"):
        try:
            parts = urlsplit(os.getenv(name) or "")
            host, port = parts.hostname, parts.port
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and host:
            here = is_loopback_host(host)
            host = f"[{host}]" if ":" in host else host
            port = port or (443 if parts.scheme == "https" else 80)
            found.append((f"{parts.scheme}://{host}:{port}", here))
    return found


def _not_a_sage_request(record: logging.LogRecord) -> bool:
    """httpx notes each request with its full address, a password included."""
    try:
        asked = urlsplit(str(record.args[1]))  # type: ignore[index]
        for name, default in (("SAGE_URL", _DEFAULT_URL), ("SAGE_OLLAMA_URL", _OLLAMA_URL)):
            server = urlsplit(os.getenv(name) or default)
            if (asked.hostname, asked.port) == (server.hostname, server.port):
                return False
    except (IndexError, KeyError, TypeError, ValueError):
        pass
    return True


def is_chosen() -> bool:
    """Whether the user set SAGE up, switched it on, or named a server.

    If not, there is no server of theirs to ask at the default address.
    """
    from core.startup.operator_settings import sage_is_set_up
    return (_env_flag("SAGE_ENABLED", default=False) or bool(os.getenv("SAGE_URL"))
            or sage_is_set_up())


def quiet_requests() -> None:
    """Keep the requests to SAGE and its Ollama off the screen and out of logs."""
    # The same function is added only once.
    logging.getLogger("httpx").addFilter(_not_a_sage_request)


def _read_timeout() -> float:
    """Parse SAGE_TIMEOUT, falling back to the default on bad input.

    `float(os.getenv("SAGE_TIMEOUT", "30.0"))` raised ValueError on
    non-numeric values (e.g., `SAGE_TIMEOUT=15s`, a typo, or an
    accidentally-quoted shell variable). The exception propagated
    out of dataclass `field(default_factory=...)` at the FIRST
    construction of SageConfig anywhere in the program — every
    SAGE consumer (hooks, client, scripts) crashed with a confusing
    "could not convert string to float" traceback rather than the
    self-explanatory "operator typo'd SAGE_TIMEOUT". Now: warn,
    fall back to default, keep the run going.
    """
    raw = os.getenv("SAGE_TIMEOUT")
    if raw is None or raw == "":
        return _DEFAULT_TIMEOUT
    try:
        value = float(raw)
    except (TypeError, ValueError):
        logger.warning(
            "SAGE_TIMEOUT=%r is not a valid float — using default %s",
            raw, _DEFAULT_TIMEOUT,
        )
        return _DEFAULT_TIMEOUT
    if value <= 0:
        logger.warning(
            "SAGE_TIMEOUT=%s must be positive — using default %s",
            value, _DEFAULT_TIMEOUT,
        )
        return _DEFAULT_TIMEOUT
    return value


@dataclass
class SageConfig:
    """
    Configuration for SAGE persistent memory.

    All settings can be overridden via environment variables.
    """

    enabled: bool = field(
        # core.config.env_flag rather than a hand-rolled parse: the
        # hand-rolled version silently disabled SAGE on "on"/"ON" and
        # on whitespace-padded values; env_flag accepts the canonical
        # spellings (case-insensitive, stripped) and warns on typos.
        default_factory=lambda: _env_flag("SAGE_ENABLED", default=False)
    )
    url: str = field(
        default_factory=lambda: os.getenv("SAGE_URL", _DEFAULT_URL)
    )
    identity_path: str | None = field(
        default_factory=lambda: os.getenv("SAGE_IDENTITY_PATH")
    )
    timeout: float = field(default_factory=_read_timeout)

    @staticmethod
    def from_env() -> "SageConfig":
        """Create config from environment variables."""
        return SageConfig()
