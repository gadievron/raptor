"""In the air gap mode the egress proxy reaches no other computer."""

import socket

import pytest

from core.sandbox.proxy import EgressProxy
from core.startup import policy_file


@pytest.fixture
def air_gap(monkeypatch):
    monkeypatch.setenv(policy_file.AIR_GAP_VARIABLE, "1")
    policy_file.current.cache_clear()
    yield
    policy_file.current.cache_clear()


def _ask(port, host):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as link:
        link.sendall(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
        return link.recv(200).split(b"\r\n")[0]


@pytest.mark.parametrize("upstream", [None, "http://127.0.0.1:9"])
@pytest.mark.parametrize("audit", [False, True])
def test_an_allowed_host_is_refused_without_a_lookup(air_gap, monkeypatch, upstream, audit):
    proxy = EgressProxy({"example.com"}, upstream_proxy=upstream, audit_log_only=audit)
    looked_up = []
    monkeypatch.setattr(proxy, "_cached_getaddrinfo", looked_up.append)
    try:
        assert b"403" in _ask(proxy.port, "example.com")
        assert b"403" in _ask(proxy.port, "192.0.2.7")
    finally:
        proxy.stop()
    assert not looked_up
