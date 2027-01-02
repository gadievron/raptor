"""The way of plain http requests to the scan target.

With a cloud model, RAPTOR points the proxy settings of its own process at the
proxy for model requests. That one makes https tunnels only and answers every
plain http request itself. Plain http requests to the target therefore follow
the proxy settings that the user started RAPTOR with.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit
from urllib.request import proxy_bypass_environment  # type: ignore[attr-defined]

import requests
from requests.utils import address_in_network, is_ipv4_address, is_valid_cidr
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url


def user_proxy_env() -> dict[str, str]:
    """The proxy variables as they were when RAPTOR was started."""
    from core.llm.egress import operator_proxy_env
    return operator_proxy_env()


def http_proxy() -> str | None:
    """The proxy that the user set for plain http, if any."""
    env = user_proxy_env()
    # As in urllib: the small spelling wins, and empty it switches the proxy off.
    for name in ("http_proxy", "HTTP_PROXY"):
        if name in env:
            if env[name]:
                return env[name]
            break
    return env.get("all_proxy") or env.get("ALL_PROXY") or None


def no_proxy() -> str:
    """The hosts that the user wants to reach without a proxy."""
    env = user_proxy_env()
    return env.get("no_proxy") or env.get("NO_PROXY") or ""


def _is_exception(url: str) -> bool:
    """As ``requests.utils.should_bypass_proxies``, for the user's own value.

    That function would set the value in the environment of the whole process
    for a moment, where model requests in other threads could see it.
    """
    parts = urlsplit(url)
    host, value = parts.hostname or "", no_proxy().replace(" ", "")
    if is_ipv4_address(host) and any(
            is_valid_cidr(entry) and address_in_network(host, entry) for entry in value.split(",")):
        return True
    names = [host, f"{host}:{parts.port}"] if parts.port else [host]
    return any(proxy_bypass_environment(name, {"no": value}) for name in names)


def _check_proxy(proxy: str) -> None:
    """Refuse a mistyped address before requests repeats it, login included."""
    try:
        parsed = parse_url(proxy)
        valid = "@" not in (parsed.path or "") + (parsed.query or "") + (parsed.fragment or "")
        urlsplit(proxy)  # Refuses characters that turn into / or @ later on.
    except (LocationParseError, ValueError):
        valid = False
    if not valid:
        msg = (
            "the address of your proxy (http_proxy/all_proxy) is not valid; special "
            "characters in its login must be percent-encoded"
        )
        raise requests.exceptions.InvalidProxyURL(msg) from None


class TargetSession(requests.Session):
    """A session whose plain http requests take the user's own way."""

    def merge_environment_settings(
        self, url: Any, proxies: Any, stream: Any, verify: Any, cert: Any,
    ) -> dict[str, Any]:
        given = dict(proxies or {})  # requests adds the environment's proxies to its copy
        settings = dict(super().merge_environment_settings(url, dict(given), stream, verify, cert))
        if self.trust_env and urlsplit(str(url)).scheme.lower() == "http":
            route = {**self.proxies, **given}
            proxy = http_proxy()
            if proxy and not _is_exception(str(url)):
                _check_proxy(proxy)
                route.setdefault("http", proxy)
            settings["proxies"] = route
        return settings
