"""A web application with a certificate that nobody else has signed."""

import http.server
import shutil
import ssl
import subprocess
import sys
from functools import partial

import pytest

pytest.importorskip("bs4")
requests = pytest.importorskip("requests")

import packages.web.scanner as scanner_mod  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *_args):
        pass


class _Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *_args):
        """A client that refuses the certificate breaks off; that is expected."""


@pytest.fixture
def address(tmp_path, request):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl to make a certificate")
    certificate, key = tmp_path / "certificate.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(certificate)],
        check=True, capture_output=True, timeout=30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server = _Server(("127.0.0.1", 0), _Hello)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
    return f"https://127.0.0.1:{server.server_address[1]}"


@pytest.mark.parametrize("insecure", [False, True])
def test_only_insecure_accepts_the_certificate(address, tmp_path, monkeypatch, insecure):
    """From the command line to the connection."""
    answers = []

    class FirstPageOnly(scanner_mod.WebScanner):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)

        def scan(self):
            try:
                answers.append(self.client.get("/").text)
            except requests.exceptions.SSLError:
                answers.append("refused")
            return {"discovery": {}, "total_vulnerabilities": 0, "findings": []}

    monkeypatch.setattr(scanner_mod, "WebScanner", FirstPageOnly)
    # The user starts the scan: only then may the target be this computer.
    monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: False)
    monkeypatch.setattr("packages.web.internal_target.started_by_the_user", lambda: True)
    monkeypatch.setattr(sys, "argv", ["scanner.py", "--url", address, "--out", str(tmp_path / "out"), "--no-llm",
                                      *(["--insecure"] if insecure else [])])
    assert scanner_mod.main() == 0
    assert answers == ["hello" if insecure else "refused"]
