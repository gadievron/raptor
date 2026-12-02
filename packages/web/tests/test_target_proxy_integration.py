"""Scanner target admission through an active, real CONNECT enforcement proxy."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import shutil
import socket
import ssl
import subprocess

import pytest
import requests

from core.llm import egress
from core.llm.config import LLMConfig, ModelConfig
from core.sandbox import proxy as proxy_mod
from core.testing import reset_llm_egress_state
from core.testing.processes import run_in_process_group
from core.testing.proxy_scope import isolated_proxy_scope
from packages.web.scanner import WebScanner
from packages.web.tests.http_server import start_http_server

pytestmark = pytest.mark.integration


@pytest.fixture
def clean_egress():
    with pytest.MonkeyPatch.context() as patch:
        yield from reset_llm_egress_state(patch)


@pytest.fixture
def tls_target(tmp_path, request):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    openssl = shutil.which("openssl")
    assert openssl is not None, "openssl is required for the owned TLS origin"
    run_in_process_group([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "1",
        "-subj", "/CN=target.example", "-addext", "subjectAltName=DNS:target.example",
        "-addext", "basicConstraints=critical,CA:TRUE",
    ], timeout=15, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        env={"PATH": os.defpath})
    key.chmod(0o600)
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append((self.path, dict(self.headers)))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    request.addfinalizer(server.server_close)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    try:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    except BaseException:
        server.server_close()
        raise
    start_http_server(server, lambda cb, *args: request.addfinalizer(lambda: cb(*args)))
    return f"https://target.example:{server.server_port}", cert, hits


@pytest.mark.parametrize("allow_fixture_ip", [True, False])
def test_scanner_admission_preserves_real_proxy_gates(
    clean_egress, tls_target, tmp_path, monkeypatch, allow_fixture_ip,
):
    origin, cert, hits = tls_target
    resolutions = []

    async def owned_dns(self, host, port):
        # Only this fixture origin resolves. Any unexpected DNS attempt fails
        # instead of reaching a resolver or an external service.
        assert host == "target.example", host
        resolutions.append((host, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                 "", ("127.0.0.1", port))]

    if allow_fixture_ip:
        blocked = proxy_mod._ip_is_blocked
        monkeypatch.setattr(proxy_mod, "_ip_is_blocked",
                            lambda ip: False if ip == "127.0.0.1" else blocked(ip))
    monkeypatch.setattr(proxy_mod.EgressProxy, "_cached_getaddrinfo", owned_dns)
    with isolated_proxy_scope():
        # Configure egress without constructing an SDK client or making any
        # model/provider request. The only granted initial host is test-owned.
        config = LLMConfig(
            primary_model=None, fallback_models=[], specialized_models={
                "fixture": ModelConfig(provider="openai", model_name="fixture",
                                       max_context=1000, api_key="fixture",
                                       api_base="https://llm.fixture.example"),
            }, enable_caching=False, cache_dir=tmp_path / "cache",
        )
        egress.enable_llm_egress(config)
        proxy = proxy_mod.get_proxy([])
        assert os.environ["HTTPS_PROXY"] == f"http://127.0.0.1:{proxy.port}"
        with requests.Session() as outside:
            with pytest.raises(requests.exceptions.ProxyError):
                outside.get(origin, verify=str(cert), timeout=3)
            assert hits == []
            assert resolutions == []  # Host denial happens before DNS.
            with WebScanner(origin, out_dir=tmp_path / "scan",
                            origin_verify="a" * 64, block_private_ips=False) as scanner:
                # Keep certificate validation enabled, trusting only this
                # fixture CA. The real Requests transport still picks up the
                # proxy from enable_llm_egress; no per-client proxy injection.
                scanner.client.verify_ssl = str(cert)
                assert scanner.client.session.trust_env is True
                if allow_fixture_ip:
                    response = scanner.client.get("/admitted")
                    assert response.status_code == 200
                    assert response.content == b"ok"
                    response.close()
                    assert [path for path, _headers in hits] == ["/admitted"]
                    assert hits[0][1]["X-Origin-Verify"] == "a" * 64
                else:
                    with pytest.raises(requests.exceptions.ProxyError):
                        scanner.client.get("/admitted")
                    assert hits == []  # Registration cannot bypass IP policy.
            before = len(resolutions)
            with pytest.raises(requests.exceptions.ProxyError):
                outside.get(origin.replace("target.example", "denied.example"),
                            verify=str(cert), timeout=3)
            assert len(resolutions) == before
        assert proxy.snapshot()["connections_denied"] >= 2
