"""Egress-allowlisted backend for :class:`core.http.HttpClient`.

Routes outbound HTTP(S) through the in-process proxy at
:mod:`core.sandbox.proxy`. The proxy enforces a hostname allowlist —
CONNECT to anything outside the registered hosts is refused — closing
the gap that direct urlopen leaves open: a parser compromise can't
exfiltrate to attacker hosts, only to the small set of feeds the
caller declared.

Backend swap is transparent to consumers: same :class:`HttpClient`
Protocol, same retry/backoff/size-cap behaviour (inherited from
UrllibClient via the injected pool manager). Only the network path
changes — every request is forwarded through the in-process
``ProxyManager``.

``no_proxy`` semantics — important to understand:

  - ``no_proxy`` is honoured **at the chaining layer**, NOT at the
    chokepoint layer. The in-process proxy reads ``NO_PROXY`` /
    ``no_proxy`` env vars on first call and uses them to decide
    whether to chain through ``HTTPS_PROXY`` upstream for a given
    backend host. So in a corporate-proxy setup
    (``HTTPS_PROXY=http://corp:8080``, ``no_proxy=internal.corp``),
    requests to ``internal.corp`` correctly bypass the corporate
    proxy and connect direct from the in-process proxy. This is
    the most common ``no_proxy`` use case and works as expected.

  - ``no_proxy`` does NOT bypass the in-process proxy itself.
    Every EgressClient request is forwarded through the in-process
    proxy unconditionally — the urllib3 ``ProxyManager`` doesn't
    read ``no_proxy`` at request time. **The hostname allowlist
    on the in-process proxy supersedes ``no_proxy``.** If a host
    needs to bypass the chokepoint, add it to ``allowed_hosts`` at
    construction; don't expect ``no_proxy`` to do it.

This is intentional: pre-urllib3 we used the stdlib
``urllib.request.ProxyHandler``, which silently honoured
``no_proxy`` AT THE CHOKEPOINT and would route direct (skipping
the in-process proxy entirely) for matching hosts — defeating
the allowlist. urllib3 closes that bypass; if it accepted a
``respect_no_proxy=True`` opt-out, the bypass would re-open.

Hosts are registered with the proxy on construction. The proxy is
process-wide singleton with UNION-of-all-callers allowlist semantics
(see :func:`core.sandbox.proxy.get_proxy`), so two EgressClient
instances with different ``allowed_hosts`` lists each see the union
— acceptable in our threat model since RAPTOR's own code is trusted
and the allowlist exists to constrain the attack surface, not to
isolate caller-from-caller.

Upstream proxy autodetect: when ``HTTPS_PROXY`` is set in the parent
environment at first ``get_proxy`` call, the in-process proxy chains
through it for outbound connections (except ``NO_PROXY`` matches).
Lets RAPTOR work behind corporate proxies transparently.

Inside a macOS seatbelt child behind the parent's egress proxy, the
profile denies bind/listen, so no in-process proxy can start there.
The client then routes through the parent proxy named by the
spawn-layer marker (:data:`core.sandbox.seatbelt.PARENT_EGRESS_PROXY_ENV`)
— only when the kernel reports this process as sandboxed and the
marker matches ``HTTPS_PROXY``. The parent proxy enforces its own
hostname allowlist and is the only egress the profile admits.

A read-restricted RAPTOR child on Linux has the same need: its own proxy
identifies each client from ``/proc/net/tcp``, which such a child cannot see
beside a models config, so every request would be refused. A launcher that puts
RAPTOR's code in a network namespace behind its proxy says so on the command
line, and the child calls :func:`use_parent_proxy`. Clients then use that proxy,
but only when the kernel shows no network interface besides loopback.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Iterable

from core.http import DEFAULT_USER_AGENT
from core.http.urllib_backend import UrllibClient

logger = logging.getLogger(__name__)

_LOOPBACK_PROXY_RE = re.compile(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}")


def _process_is_sandboxed() -> bool:
    """Kernel truth: is this process running under a seatbelt profile?"""
    try:
        import ctypes
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        check = lib.sandbox_check
        check.restype = ctypes.c_int
        check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        return check(os.getpid(), None, 0) == 1
    except (OSError, AttributeError) as exc:
        logger.debug(
            "sandbox_check() unavailable (%s); assuming not sandboxed",
            exc,
        )
        return False


def _seatbelt_parent_proxy_url() -> str | None:
    """Parent egress-proxy URL for a seatbelt child behind it, else None."""
    if sys.platform != "darwin":
        return None
    from core.sandbox.seatbelt import PARENT_EGRESS_PROXY_ENV
    url = os.environ.get(PARENT_EGRESS_PROXY_ENV)
    if not url or url != os.environ.get("HTTPS_PROXY"):
        return None
    if not _LOOPBACK_PROXY_RE.fullmatch(url):
        return None
    if int(url.rsplit(":", 1)[1]) > 65535:
        return None
    if not _process_is_sandboxed():
        return None
    return url


_behind_parent_proxy = False


def use_parent_proxy() -> None:
    """Route this process's later clients through its launcher's proxy.

    Has no effect outside a loopback-only network namespace, where the
    launcher's proxy is not known to be the only way out.
    """
    global _behind_parent_proxy
    _behind_parent_proxy = True


def _ipv4_interfaces() -> set[bytes]:
    """Names of the interfaces that have an IPv4 address."""
    import array
    import fcntl
    import socket
    import struct
    siocgifconf, entry_size = 0x8912, 40
    buffer = array.array("B", bytes(entry_size * 64))
    address, length = buffer.buffer_info()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        reply = fcntl.ioctl(probe, siocgifconf, struct.pack("iL", length, address))
    used = struct.unpack("iL", reply)[0]
    return {bytes(buffer[at:at + 16]).split(b"\0", 1)[0]
            for at in range(0, used, entry_size)}


def _reaches_ipv6() -> bool:
    """Whether a route to a global IPv6 address exists. Sends nothing."""
    import socket
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect(("2001:db8::1", 9))
    except OSError:
        return False
    return True


def _only_loopback_network() -> bool:
    """Kernel truth: does this network namespace offer nothing but loopback?"""
    try:
        names = _ipv4_interfaces()
    except OSError as exc:
        logger.debug("interface listing failed (%s); assuming a wider network", exc)
        return False
    return names == {b"lo"} and not _reaches_ipv6()


def _netns_parent_proxy_url() -> str | None:
    """Parent egress-proxy URL for a child in a loopback-only namespace."""
    if sys.platform != "linux" or not _behind_parent_proxy:
        return None
    url = os.environ.get("HTTPS_PROXY") or ""
    if not _LOOPBACK_PROXY_RE.fullmatch(url) or int(url.rsplit(":", 1)[1]) > 65535:
        return None
    return url if _only_loopback_network() else None


class EgressClient(UrllibClient):
    """HttpClient backend that routes via :mod:`core.sandbox.proxy`.

    Both HTTP and HTTPS use CONNECT through the enforcement proxy.
    """

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        proxy_url = _seatbelt_parent_proxy_url() or _netns_parent_proxy_url()
        if proxy_url is None:
            from core.sandbox.proxy import get_proxy
            proxy = get_proxy(list(allowed_hosts))
            proxy_url = f"http://127.0.0.1:{proxy.port}"
        # urllib3.ProxyManager forwards every request through the proxy
        # unconditionally — no no_proxy autodetect (unlike the stdlib
        # urllib.request.ProxyHandler we used pre-pooling). Built via
        # the shared helper so this pool carries the SAME secure
        # defaults as every other pool construction — notably the
        # certifi CA pin (pre-fix this pool alone fell back to the
        # system trust store: stale-CA MITM residual, plus hard
        # failure on hosts with no system bundle). retries=False so
        # urllib3's retry doesn't fight UrllibClient's own; maxsize
        # matches UrllibClient (10) — connections to the proxy, each
        # carrying its own CONNECT tunnel, well within the in-process
        # proxy's 64-tunnel cap.
        from core.http.urllib_backend import _new_proxy_manager
        from core.http._connect import ConnectProxyManager
        proxy_pool = _new_proxy_manager(proxy_url, manager_class=ConnectProxyManager)
        logger.debug(
            "core.http.EgressClient: routing via egress proxy at %s",
            proxy_url,
        )
        super().__init__(user_agent=user_agent, _http=proxy_pool)


__all__ = ["EgressClient", "use_parent_proxy"]
