"""Plain http requests to a target while a cloud model is configured."""

import base64
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from core.llm import egress
from core.llm.config import LLMConfig, ModelConfig
from core.testing import reset_llm_egress_state
from core.testing.proxy_scope import isolated_proxy_scope
from packages.web import client as client_module
from packages.web.browser import BrowserEngine
from packages.web.checks.information import VerboseHttpMethodsCheck
from packages.web.checks.tls import HttpsRedirectCheck
from packages.web.client import ScopeRedirectBlockedError, WebClient
from packages.web.tests.http_server import start_http_server

_MODEL_KEY = "not-a-real-model-key"
_PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


@pytest.fixture
def user_env(monkeypatch):
    for name in _PROXY_NAMES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    return monkeypatch


@pytest.fixture
def with_model(tmp_path, user_env):
    """Call it once the user's own settings are in place."""
    with pytest.MonkeyPatch.context() as patch, isolated_proxy_scope():
        state = reset_llm_egress_state(patch)
        next(state)

        def configure():
            egress.enable_llm_egress(LLMConfig(
                primary_model=None, fallback_models=[], specialized_models={
                    "fixture": ModelConfig(provider="openai", model_name="fixture", max_context=1000,
                                           api_key=_MODEL_KEY, api_base="https://llm.fixture.example"),
                }, enable_caching=False, cache_dir=tmp_path / "cache"))
            return os.environ["HTTP_PROXY"]
        yield configure
        next(state, None)


@pytest.fixture
def serve(request):
    """Start a server; it returns its port and the requests that it gets."""
    def start(redirect=None, addresses=None):
        seen: list = []
        addresses = [] if addresses is None else addresses

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen.append((self.path, dict(self.headers)))
                addresses.append(self.connection.getsockname()[0])
                away = redirect and self.path == "/away"
                self.send_response(302 if away else 200)
                if away:
                    self.send_header("Location", redirect)
                self.send_header("Content-Length", "0" if away else "2")
                self.end_headers()
                if not away:
                    self.wfile.write(b"ok")

            def do_OPTIONS(self):  # noqa: N802
                seen.append((self.path, dict(self.headers)))
                self.send_response(200)
                self.send_header("Allow", "GET, TRACE")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass
        server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        start_http_server(server, lambda call, *args: request.addfinalizer(lambda: call(*args)))
        return server.server_port, seen
    return start


@pytest.fixture
def names(monkeypatch):
    """The addresses of site.example, one after the other; the last one stays."""
    answers = ["127.0.0.1"]
    real = client_module._original_getaddrinfo or socket.getaddrinfo

    def resolve(host, port, *args, **kwargs):
        if host == "site.example":
            address = answers.pop(0) if len(answers) > 1 else answers[0]
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]
        return real(host, port, *args, **kwargs)
    # The client keeps its own lookup in place once a request has installed it.
    monkeypatch.setattr(client_module, "_original_getaddrinfo", resolve)
    monkeypatch.setattr(socket, "getaddrinfo", client_module._pinning_getaddrinfo)
    return answers


def _client(port, scheme="http", **options):
    return WebClient(f"{scheme}://site.example:{port}", rate_limit=0, timeout=5,
                     **{"block_private_ips": False, **options})


def test_the_target_is_reached_and_https_keeps_its_way(with_model, serve, names):
    port, seen = serve()
    model_proxy = with_model()
    client = _client(port)
    response = client.get("/page")
    assert (response.status_code, response.text) == (200, "ok")
    assert [path for path, _ in seen] == ["/page"]
    assert _MODEL_KEY not in str(seen)
    assert client._request_proxy(f"http://site.example:{port}/") is None
    assert client._request_proxy("https://site.example/") == model_proxy
    assert os.environ["HTTP_PROXY"] == model_proxy  # for model requests


@pytest.mark.parametrize("name", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
def test_the_users_own_proxy_is_used(with_model, serve, names, user_env, name):
    port, target = serve()
    proxy_port, proxy = serve()
    user_env.setenv(name, f"http://127.0.0.1:{proxy_port}")
    with_model()
    assert _client(port).get("/page").status_code == 200
    assert [path for path, _ in proxy] == [f"http://site.example:{port}/page"]
    assert _MODEL_KEY not in str(proxy) and target == []


def test_the_login_of_the_users_proxy_is_kept(with_model, serve, names, user_env):
    port, target = serve()
    proxy_port, proxy = serve()
    user_env.setenv("HTTP_PROXY", f"http://ann:pass@127.0.0.1:{proxy_port}")
    assert "ann" not in with_model()
    assert _client(port).get("/page").status_code == 200
    (path, headers), = proxy
    assert path == f"http://site.example:{port}/page"
    assert headers["Proxy-Authorization"] == "Basic " + base64.b64encode(b"ann:pass").decode()
    assert _MODEL_KEY not in str(proxy) and target == []


@pytest.mark.parametrize("off", [
    {"NO_PROXY": "other.example,site.example"}, {"NO_PROXY": "*"}, {"http_proxy": ""},
    {"no_proxy": "site.example", "NO_PROXY": "other.example"}])
def test_the_users_exceptions_are_kept(with_model, serve, names, user_env, off):
    port, target = serve()
    proxy_port, proxy = serve()
    user_env.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")
    for name, value in off.items():
        user_env.setenv(name, value)
    with_model()
    assert _client(port).get("/page").status_code == 200
    assert proxy == [] and [path for path, _ in target] == ["/page"]


@pytest.mark.parametrize("place", ["http://127.0.0.1:{port}/", "http://169.254.169.254/", "https://site.example/"])
def test_a_redirect_to_another_place_is_not_followed(with_model, serve, names, place):
    inside, reached = serve()
    port, _seen = serve(redirect=place.format(port=inside))
    with_model()
    with pytest.raises(ScopeRedirectBlockedError):
        _client(port).get("/away")
    assert reached == []


def test_a_name_that_leads_inside_is_refused(with_model, serve, names):
    port, seen = serve()
    with_model()
    with pytest.raises(ValueError, match="non-global"):
        _client(port, block_private_ips=True).get("/page")
    assert seen == []


@pytest.fixture
def one_public_address(monkeypatch):
    """Treat 127.0.0.1 as an address on the internet, and every other as before."""
    judged = client_module._non_global_answer
    monkeypatch.setattr(client_module, "_non_global_answer",
                        lambda address: None if str(address) == "127.0.0.1" else judged(address))


def test_the_checked_address_is_the_one_that_is_used(with_model, serve, names, one_public_address):
    used: list = []
    port, _seen = serve(addresses=used)
    names[:] = ["127.0.0.1", "127.0.0.2"]
    with_model()
    assert _client(port, block_private_ips=True).get("/page").status_code == 200
    assert used == ["127.0.0.1"]
    assert names == ["127.0.0.2"]  # asked for once


def test_a_name_that_leads_inside_after_a_redirect_is_refused(with_model, serve, names, one_public_address):
    port, seen = serve(redirect="/next")
    names[:] = ["127.0.0.1", "127.0.0.2"]
    with_model()
    with pytest.raises(ValueError, match="non-global"):
        _client(port, block_private_ips=True).get("/away")
    assert [path for path, _ in seen] == ["/away"]


def test_a_name_that_only_the_users_proxy_knows(with_model, names, user_env, monkeypatch):
    def unknown(*_args, **_kwargs):
        raise socket.gaierror("unknown")
    user_env.setenv("HTTP_PROXY", "http://proxy.example:3128")
    with_model()
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    client = _client(80, block_private_ips=True)
    assert client._resolve_and_validate("http://site.example/") is None
    user_env.setattr(egress, "_original_proxy_env", {})
    with pytest.raises(ValueError, match="DNS resolution failed"):
        client._resolve_and_validate("http://site.example/")


def test_the_check_for_a_redirect_to_https_asks_the_target(with_model, serve, names):
    port, seen = serve()
    with_model()
    client = _client(port, scheme="https")
    HttpsRedirectCheck().run(client, client.base_url)
    assert len(seen) == 1 and client.transport_errors == 0


@pytest.mark.parametrize("entries, host, direct", [
    ("site.example", "www.site.example", True), (".site.example", "site.example", True),
    ("a.example, site.example:80", "site.example", True), ("site.example:81", "site.example", False),
    ("ite.example", "site.example", False), ("*", "site.example", True), ("", "site.example", False),
    ("8.8.8.0/24", "8.8.8.7", True), ("8.8.8.7", "8.8.8.7", True), ("8.8.8.0/24", "9.9.9.9", False),
])
def test_exceptions_mean_the_same_with_and_without_a_model(with_model, user_env, entries, host, direct):
    user_env.setenv("HTTP_PROXY", "http://proxy.example:3128")
    user_env.setenv("NO_PROXY", entries)
    url = f"http://{host}:80/"
    plain = requests.utils.get_environ_proxies(url).get("http")
    with_model()
    chosen = WebClient(url, block_private_ips=False)._request_proxy(url)
    assert chosen == plain == (None if direct else "http://proxy.example:3128")


def test_the_check_for_risky_methods_asks_the_target(with_model, serve, names):
    port, seen = serve()
    with_model()
    client = _client(port)
    result, = VerboseHttpMethodsCheck().run(client, client.base_url)
    assert not result.passed and "TRACE" in result.evidence
    assert len(seen) == 2 and client.transport_errors == 0


@pytest.mark.parametrize("settings, chosen", [
    ({"HTTPS_PROXY": "http://s.example:1", "HTTP_PROXY": "http://h.example:2"}, "http://h.example:2"),
    ({"ALL_PROXY": "http://a.example:3"}, "http://a.example:3"),
    ({"ALL_PROXY": "socks5h://a.example:3"}, "socks5://a.example:3"),
    ({"HTTPS_PROXY": "http://s.example:1"}, "http://s.example:1"),
])
def test_the_browser_uses_the_users_proxy_for_http(user_env, settings, chosen):
    user_env.setattr(egress, "_original_proxy_env", settings)
    assert BrowserEngine("http://site.example/")._proxy_settings() == {"server": chosen}


def test_the_browser_takes_the_same_way(with_model, user_env):
    model_proxy = with_model()
    assert BrowserEngine("http://site.example/")._proxy_settings() is None
    settings = BrowserEngine("https://site.example/")._proxy_settings()
    assert settings is not None and settings["server"] == model_proxy
    user_env.setattr(egress, "_original_proxy_env", {"HTTP_PROXY": "http://proxy.example:3128", "NO_PROXY": "a.example"})
    assert BrowserEngine("http://site.example/")._proxy_settings() == {
        "server": "http://proxy.example:3128", "bypass": "a.example"}


@pytest.mark.parametrize("login", ["ann:SECRET/more", "ann:12/SECRET", "ann:SECRET\u2100"])
def test_a_mistyped_proxy_address_is_not_shown(user_env, login, names, caplog):
    user_env.setenv("http_proxy", f"http://{login}@proxy.example:3128")
    with pytest.raises(requests.exceptions.InvalidProxyURL, match="percent-encoded") as refused:
        _client(80).get("/page")
    assert "SECRET" not in caplog.text + str(refused.value)
