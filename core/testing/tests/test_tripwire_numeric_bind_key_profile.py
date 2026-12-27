"""Genuine listener/HTTP journal with startup name resolution forbidden."""

import json
import socket
from http.server import BaseHTTPRequestHandler

import pytest

from core.testing.llm_tripwire import Listener, _NumericLoopbackHTTPServer


def test_numeric_tripwire_keeps_listener_and_journal_without_name_lookup(tmp_path, monkeypatch):
    lookups = []

    def forbidden(*args, **kwargs):
        lookups.append((args, kwargs))
        raise AssertionError("numeric tripwire attempted name resolution")

    for name in ("getfqdn", "gethostbyaddr", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    journal = tmp_path / "owned-tripwire.jsonl"
    listener = Listener(journal, "synthetic-key-native-guard")
    try:
        assert listener.server.server_name == "127.0.0.1"
        host, port = listener.server.server_address
        assert host == "127.0.0.1" and 0 < port < 65536
        assert listener.server.server_port == port
        assert listener.url == f"http://127.0.0.1:{port}/v1"
        assert listener.thread.is_alive()
        listener.active = "synthetic-numeric-bind-case"
        body = b'{"probe":"synthetic-only"}'
        request = (
            b"POST /v1/metadata-boundary HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: synthetic-header-do-not-record\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect((host, port))
            client.sendall(request)
            response = bytearray()
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
                assert len(response) <= 16384
        headers, payload = bytes(response).split(b"\r\n\r\n", 1)
        assert headers.split(b"\r\n", 1)[0].split()[1] == b"400"
        assert json.loads(payload)["error"]["code"] == "llm_leak"
        rows = [json.loads(line) for line in journal.read_text().splitlines()]
        assert len(rows) == listener.count == 1
        row = rows[0]
        assert row["worker"] == "synthetic-key-native-guard"
        assert row["active_test"] == "synthetic-numeric-bind-case"
        assert row["method"] == "POST" and row["path"] == "/v1/metadata-boundary"
        assert row["body_excerpt"] == body.decode("ascii")
        assert "synthetic-header-do-not-record" not in journal.read_text()
        assert listener.journal_errors == []
    finally:
        listener.close()
    assert not listener.thread.is_alive()
    assert lookups == []


@pytest.mark.parametrize("host", ["localhost", "0.0.0.0", "::1"])
def test_numeric_tripwire_refuses_other_bind_forms_before_lookup(host, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unsupported bind attempted name resolution")

    monkeypatch.setattr(socket, "getfqdn", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    with pytest.raises(ValueError, match="numeric IPv4 loopback"):
        _NumericLoopbackHTTPServer((host, 0), BaseHTTPRequestHandler)
