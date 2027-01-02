"""A login in the proxy URL reaches the user's proxy and nothing else."""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import socket
import sys

import pytest

from core.sandbox import proxy as proxy_mod
from core.sandbox import run
from core.sandbox.errors import PrivateViewRefused
from core.sandbox.tests.socket_server import SocketServer
from core.testing.proxy_scope import isolated_proxy_scope

PASSWORD = "pl@nted/secret"
WRITTEN = "pl%40nted%2Fsecret"
LOGIN = base64.b64encode(f"ann:{PASSWORD}".encode()).decode()
NAMES = ("HTTPS_PROXY", "ALL_PROXY", "HTTP_PROXY", "NO_PROXY")


@pytest.fixture
def upstream():
    """A proxy that wants the login; yields its port and the requests it gets."""
    requests: list[bytes] = []

    def serve(conn):
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(4096) or b"\r\n\r\n"
        requests.append(data)
        if f"\r\nProxy-Authorization: Basic {LOGIN}\r\n".encode() not in data:
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            return
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with contextlib.suppress(OSError):
            conn.sendall(b"echo " + conn.recv(4096))

    listener = socket.create_server(("127.0.0.1", 0))
    server = SocketServer(listener, serve)
    yield listener.getsockname()[1], requests
    server.close()


@pytest.fixture
def start(monkeypatch, hermetic_invalid_dns):
    """Start RAPTOR's own proxy as a command does: from the user's variables."""
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    with isolated_proxy_scope():
        def configure(url, name="HTTPS_PROXY"):
            monkeypatch.setenv(name, url)
            return proxy_mod.get_proxy(["site.invalid"])
        yield configure


def _ask(port, extra=b""):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(b"CONNECT site.invalid:443 HTTP/1.1\r\nHost: site.invalid:443\r\n"
                     + extra + b"\r\n")
        answer = conn.recv(4096)
        if b" 200 " in answer:
            conn.sendall(b"hello")
            answer += conn.recv(4096)
        return answer


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "ALL_PROXY"])
def test_the_login_opens_the_tunnel_and_is_shown_nowhere(upstream, start, caplog, capfd, name):
    port, requests = upstream
    caplog.set_level(logging.DEBUG)
    proxy = start(f"http://ann:{WRITTEN}@127.0.0.1:{port}", name)
    token = proxy.register_sandbox(caller_label="test")
    answer = _ask(proxy.port)
    events = proxy.unregister_sandbox(token)
    assert answer.endswith(b"echo hello") and len(requests) == 1
    seen = "".join((answer.decode(), json.dumps(events, default=str), caplog.text, *capfd.readouterr()))
    assert "with a login" in caplog.text
    for secret in (PASSWORD, WRITTEN, LOGIN, "ann:"):
        assert secret not in seen


def test_a_client_cannot_send_a_login_of_its_own(upstream, start):
    port, requests = upstream
    proxy = start(f"http://ann:{WRITTEN}@127.0.0.1:{port}")
    _ask(proxy.port, b"Proxy-Authorization: Basic b3RoZXI6bG9naW4=\r\n")
    assert all(request.count(b"Proxy-Authorization") == 1 and LOGIN.encode() in request
               for request in requests)


@pytest.mark.parametrize("login, advice", [
    ("", "asks for a login"), ("ann:wrong-one@", "did not accept the login")])
def test_a_refused_login_says_what_to_do(upstream, start, caplog, login, advice):
    proxy = start(f"http://{login}127.0.0.1:{upstream[0]}")
    assert b" 502 " in _ask(proxy.port)
    assert advice in caplog.text and "wrong-one" not in caplog.text


def test_a_direct_connection_gets_no_login(upstream, start, monkeypatch):
    """Hosts in NO_PROXY are not reached through the user's proxy."""
    monkeypatch.setenv("NO_PROXY", "site.invalid")
    proxy = start(f"http://ann:{WRITTEN}@127.0.0.1:{upstream[0]}")
    _ask(proxy.port)
    assert upstream[1] == []


@pytest.mark.linux_native  # A real launch: both markers leave out simulated platforms only.
@pytest.mark.darwin_native
@pytest.mark.fresh_process
@pytest.mark.parametrize("network", [
    {"use_egress_proxy": True, "proxy_hosts": ["site.invalid"]}, {"block_network": True}],
    ids=["own-proxy", "no-network"])
@pytest.mark.parametrize("models_config", [True, False])
def test_a_sandboxed_program_never_sees_the_login(
        upstream, start, tmp_path, monkeypatch, models_config, network):
    """Beside a models config the key protection removes more of the caller's variables."""
    work, settings = tmp_path / "work", tmp_path / "settings"
    work.mkdir()
    settings.mkdir(mode=0o700)
    if models_config:
        (settings / "models.json").write_text('{"models": []}')
        (settings / "models.json").chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(settings / "models.json"))
    monkeypatch.setenv("HOME", str(settings))
    url = f"http://ann:{WRITTEN}@127.0.0.1:{upstream[0]}"
    start(url)
    environment = {"PATH": "/usr/bin:/bin", "ALL_PROXY": url, "all_proxy": url,
                   "HTTPS_PROXY": url, "http_proxy": url,
                   "PIP_PROXY": url, "npm_config_https_proxy": url}
    try:
        result = run(
            [sys.executable, "-I", "-c", "import os; print(dict(os.environ))"],
            env=environment, **network, target=str(work), output=str(work), restrict_reads=True,
            readable_paths=[sys.prefix, sys.base_prefix], capture_output=True, text=True, timeout=60)
    except PrivateViewRefused:
        assert models_config  # This machine cannot hide the config, so nothing started.
        return
    assert result.returncode == 0 and "PATH" in result.stdout, result.stderr
    assert ("127.0.0.1" in result.stdout) is ("proxy_hosts" in network)
    for secret in (PASSWORD, WRITTEN, LOGIN, "ann:"):
        assert secret not in result.stdout + result.stderr
