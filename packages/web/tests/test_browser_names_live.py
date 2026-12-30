"""Real Chromium reaches a target given by name, and only at the address that RAPTOR has checked."""

import base64
import hashlib
import select
import socket
import ssl
import subprocess
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("bs4")

import packages.web.browser as browser_mod  # noqa: E402
from packages.web.browser import BrowserEngine, browser_available  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402

pytestmark = [pytest.mark.slow, pytest.mark.integration, pytest.mark.linux_native, pytest.mark.darwin_native]

NAME = "shop.example"  # No name server knows it.
PAGE = """<!doctype html><script>
const add = (path) => { const a = document.createElement('a'); a.href = path; document.documentElement.append(a) };
add('/built-by-script');
const socket = new WebSocket(location.href.replace('http', 'ws') + 'socket');
socket.onopen = () => add('/socket-open');
for (const host of ['login.example', 'other.example'])
  fetch('http://' + host + ':' + location.port + '/').then(() => add('/reached-' + host), () => add('/refused-' + host));
</script>"""


@pytest.fixture(scope="module", autouse=True)
def installed_browser():
    with pytest.MonkeyPatch.context() as patch:
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"):
            patch.delenv(name, raising=False)
        if not browser_available():
            pytest.skip("playwright/chromium or required outer containment not available")
        yield


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.hosts.add(self.headers["Host"])
        if self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response(101)
            for field in (("Upgrade", "websocket"), ("Connection", "Upgrade"),
                          ("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())):  # noqa: S324
                self.send_header(*field)
            self.end_headers()
            select.select([self.connection], [], [], 5)
            self.close_connection = True
            return
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        """A proxy that takes every name to the server beside it."""
        self.server.asked.add(self.path)
        with socket.create_connection(self.server.forward, timeout=5) as onward:
            self.send_response(200)
            self.end_headers()
            ends = [self.connection, onward]
            while ready := select.select(ends, [], [], 5)[0]:
                for end in ready:
                    data = end.recv(65536)
                    if not data:
                        self.close_connection = True
                        return
                    ends[1 - ends.index(end)].sendall(data)

    def log_message(self, *_args):
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, _request, _address):
        """The browser may end a connection at any time."""


@pytest.fixture
def server(request):
    def start(address="127.0.0.1", context=None):
        kind = type("Server", (_Server,), {"address_family": socket.AF_INET6 if ":" in address else socket.AF_INET})
        started = kind((address, 0), _Handler)
        started.hosts, started.asked = set(), set()
        if context is not None:
            started.socket = context.wrap_socket(started.socket, server_side=True, do_handshake_on_connect=False)
        start_http_server(started, lambda done, *args: request.addfinalizer(partial(done, *args)))
        return started, started.server_address[1]
    return start


@pytest.fixture
def show(monkeypatch):
    monkeypatch.setattr(browser_mod, "_SETTLE_MS", 1500)

    def run(url, **options):
        engine = BrowserEngine(url, **options)
        # Chromium refuses a socket to this computer for a page that the gate delivered.
        engine._launch_kwargs["args"].append("--disable-features=LocalNetworkAccessChecks")
        with engine:
            page = engine.render(url)
            paths = {link.removeprefix(url) for link in page.links} if page else None
            return paths, engine.unloaded_pages
    return run


SEEN = {"built-by-script", "socket-open", "refused-login.example", "refused-other.example"}


@pytest.mark.parametrize("host, address", [(NAME, "127.0.0.1"), (NAME, "::1"), ("[::1]", "::1"), ("127.0.0.1", "127.0.0.1")])
def test_the_page_and_its_socket_come_from_the_checked_address(server, show, host, address):
    if ":" in address:
        try:
            socket.socket(socket.AF_INET6).bind((address, 0))
        except OSError:
            pytest.skip("this machine has no IPv6")
    target, port = server(address)
    literal = host != NAME
    assert show(f"http://{host}:{port}/", addresses=() if literal else (address,)) == (SEEN, {})
    assert target.hosts == {f"{host}:{port}"}


def test_the_certificate_is_asked_for_by_name(server, show, tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", "key", "-out", "certificate", "-days", "2", "-subj", f"/CN={NAME}"],
                   cwd=tmp_path, check=True, capture_output=True, timeout=30)
    context, names = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), []
    context.load_cert_chain(tmp_path / "certificate", tmp_path / "key")
    context.sni_callback = lambda _socket, name, _context: names.append(name)
    _target, port = server(context=context)
    paths, unloaded = show(f"https://{NAME}:{port}/", addresses=("127.0.0.1",), verify_certificates=False)
    assert ({"built-by-script", "socket-open"} <= paths, unloaded) == (True, {})
    assert set(names) == {NAME}


def test_a_named_proxy_is_found_and_looks_up_the_target(server, show, monkeypatch):
    target, port = server()
    proxy, proxy_port = server()
    proxy.forward = ("127.0.0.1", port)
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *args, **options: real(
        "127.0.0.1" if host == "proxy.example" else host, *args, **options))
    monkeypatch.setenv("HTTPS_PROXY", f"http://proxy.example:{proxy_port}")
    paths, unloaded = show(f"http://{NAME}:{port}/", addresses=())
    assert ("built-by-script" in paths, unloaded) == (True, {})
    assert {request.rpartition(":")[0] for request in proxy.asked} | {host.rpartition(":")[0] for host in proxy.hosts} == {NAME}


@pytest.mark.parametrize("addresses, reason", [((), f"no address for {NAME}"), (("127.0.0.1",), "ECONNREFUSED")])
def test_a_page_that_cannot_be_loaded_is_named_with_the_reason(show, addresses, reason):
    url = f"http://{NAME}:1/"  # Nothing listens there.
    paths, unloaded = show(url, addresses=addresses)
    assert paths is None and reason in unloaded[url]
