"""A password from a .netrc file never goes to a model server."""

import base64
import http.server
import threading

import pytest
import requests

from core.llm import egress, model_resolution
from core.startup import init

_BASIC = "Basic " + base64.b64encode(b"user:word").decode()
_USER = {"Authorization": _BASIC}  # The login in the address of the server.
_LOGIN = "login me password dummy-netrc-password"


@pytest.fixture(params=["server", "default", "home"])
def netrc(request, monkeypatch, tmp_path):
    """The file has an entry for the server or for all, in NETRC or at home."""
    path = tmp_path / (".netrc" if request.param == "home" else "elsewhere")
    monkeypatch.delenv("NETRC", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    if request.param != "home":
        monkeypatch.setenv("NETRC", str(path))

    def write(host):
        path.write_text(f"{'default' if request.param == 'default' else 'machine ' + host} "
                        f"{_LOGIN}\n")
        path.chmod(0o600)
        assert requests.utils.get_netrc_auth(f"http://{host}/") == ("me", "dummy-netrc-password")
    return write


@pytest.mark.parametrize("host, ask, sent", [
    ("api.openai.com", lambda: init._test_key("openai", "k"), {"Authorization": "Bearer k"}),
    ("gpu.lan", lambda: init._test_key("openai", "k", "http://gpu.lan:8000/v1"),
     {"Authorization": "Bearer k"}),
    ("gpu.lan", lambda: init._test_key("mistral", "k", "http://gpu.lan:8000/v1"),
     {"Authorization": "Bearer k"}),
    ("api.anthropic.com", lambda: init._test_key("anthropic", "k"), {"x-api-key": "k"}),
    ("generativelanguage.googleapis.com", lambda: init._test_key("gemini", "k"),
     {"x-goog-api-key": "k"}),
    ("gpu.lan", lambda: init._test_key("ollama", "", "http://gpu.lan:11434"), {}),
    ("127.0.0.1", lambda: init._test_key("openai", "k", "http://127.0.0.1:8000/v1"),
     {"Authorization": "Bearer k"}),
    ("api.anthropic.com", lambda: model_resolution._fetch_inventory("k"), {"x-api-key": "k"}),
    ("gpu.lan", lambda: egress.loopback_safe_get("http://gpu.lan/x", timeout=1), {}),
    ("gpu.lan", lambda: egress.loopback_safe_post("http://gpu.lan/x", json={}, timeout=1), {}),
    ("gpu.lan", lambda: init._test_key("ollama", "", "http://user:word@gpu.lan:11434"), _USER),
    ("127.0.0.1", lambda: init._test_key("ollama", "", "http://user:word@127.0.0.1:9"), _USER),
    ("gpu.lan", lambda: egress.loopback_safe_get("http://user:word@gpu.lan/x", timeout=1), _USER),
    ("gpu.lan", lambda: egress.loopback_safe_post(
        "http://user:word@gpu.lan/x", json={}, timeout=1), _USER),
], ids=["openai", "openai-server", "mistral-server", "anthropic", "gemini", "ollama",
        "this-machine", "anthropic-models", "get", "post",
        "ollama-login", "this-machine-login", "get-login", "post-login"])
def test_only_the_key_of_the_model_is_sent(monkeypatch, netrc, host, ask, sent):
    seen = []

    def send(_adapter, request, **_options):
        seen.append({name: request.headers[name]
                     for name in ("Authorization", "x-api-key", "x-goog-api-key")
                     if name in request.headers})
        answer = requests.Response()
        answer.status_code, answer._content = 200, b'{"data": []}'
        answer.url, answer.request = request.url, request
        return answer

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    netrc(host)
    ask()
    assert seen == [sent]


@pytest.mark.parametrize("login, own", [("", "Bearer k"), ("user:word@", _BASIC)])
@pytest.mark.parametrize("target", ["/moved", "http://other.lan/moved"])
def test_a_redirect_and_the_login_of_the_proxy(monkeypatch, netrc, target, login, own):
    """The key stays with its server, and the proxy still gets its own login."""
    seen = []
    key = own if target == "/moved" else None

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization"),
                         self.headers.get("Proxy-Authorization")))
            self.send_response(200 if self.path.endswith("/moved") else 302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

    for name in ("NO_PROXY", "no_proxy", "RAPTOR_SEMGREP_OFFLINE", "RAPTOR_CODEQL_OFFLINE"):
        monkeypatch.delenv(name, raising=False)
    server = http.server.HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for name in ("HTTP_PROXY", "http_proxy"):
            monkeypatch.setenv(name, f"http://user:word@127.0.0.1:{server.server_port}")
        netrc("other.lan" if key is None else "gpu.lan")
        with egress.session_without_netrc() as session:
            answer = session.get(f"http://{login}gpu.lan/first", timeout=5,
                                 headers={"Authorization": "Bearer k"})
    finally:
        server.shutdown()
        server.server_close()
    moved = "http://other.lan/moved" if key is None else "http://gpu.lan/moved"
    assert answer.status_code == 200
    assert seen == [("http://gpu.lan/first", own, _BASIC), (moved, key, _BASIC)]
