"""A web scan reaches the internal host and port of --url, and nothing else internal."""

import http.server
import os
import pty
import select
import shlex
import socket
import sys
from functools import partial
from pathlib import Path

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import packages.web.client as client_mod  # noqa: E402
import packages.web.scanner as scanner_mod  # noqa: E402
from core.annotations import provenance  # noqa: E402
from packages.web.checks.cache import RequestSmugglingCheck  # noqa: E402
from packages.web.checks.tls import HttpsRedirectCheck  # noqa: E402
from packages.web.client import InternalAddressBlockedError, ScopeRedirectBlockedError, WebClient  # noqa: E402
from packages.web.internal_target import internal_target, started_by_the_user  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402

_LOOKUP = socket.getaddrinfo


@pytest.fixture
def server(request):
    def start(pages=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                started.hits.append(self.path)
                status, headers, body = (pages or {"/": (200, {}, b"hello")}).get(self.path, (404, {}, b""))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        started = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        started.hits = []
        start_http_server(started, lambda done, *args: request.addfinalizer(partial(done, *args)))
        return started
    return start


@pytest.fixture
def names(monkeypatch):
    """Names of the test and the addresses they lead to at the moment."""
    known, asked = {}, []

    def lookup(host, port, *args, **options):
        if host not in known:
            return _LOOKUP(host, port, *args, **options)
        asked.append(host)
        if not known[host]:
            raise socket.gaierror("no such name")
        return [(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                 (address, port, 0, 0) if ":" in address else (address, port)) for address in known[host]]

    # Below RAPTOR's own wrapper, where the name server is asked.
    monkeypatch.setattr(client_mod, "_original_getaddrinfo", lookup)
    monkeypatch.setattr(socket, "getaddrinfo", client_mod._pinning_getaddrinfo)
    known["asked"] = asked
    return known


@pytest.fixture(autouse=True)
def proxy(server, monkeypatch):
    """A proxy in the environment that must never hear of an internal address."""
    proxy = server()
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_address[1]}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    yield proxy
    assert proxy.hits == []


def _client(url):
    return WebClient(url, rate_limit=0, internal_target=internal_target(url))


def _main(monkeypatch, tmp_path, *options, user=True):
    monkeypatch.setattr("packages.web.internal_target.started_by_the_user", lambda: user)
    monkeypatch.setattr(sys, "argv", [
        "scanner.py", "--out", str(tmp_path / "out"), "--no-llm", "--rate-limit", "0", "--max-pages", "20", *options])
    return scanner_mod.main()


def test_a_scan_reaches_the_named_address_and_no_other(server, monkeypatch, tmp_path, capsys):
    other = server()
    elsewhere = f"http://127.0.0.1:{other.server_address[1]}"
    page = (f'<a href="{elsewhere}/link">a</a><a href="/moved">b</a><script src="{elsewhere}/script.js"></script>'
            f'<form action="{elsewhere}/form"><input name="q"></form><a href="/inside">c</a>').encode()
    html = {"Content-Type": "text/html"}
    target = server({
        "/": (200, html, page), "/moved": (302, {"Location": f"{elsewhere}/redirect"}, b""),
        "/robots.txt": (200, {}, f"Sitemap: {elsewhere}/sitemap.xml\nDisallow: /secret\n".encode()),
        "/sitemap.xml": (200, {"Content-Type": "application/xml"},
                         f"<urlset><url><loc>{elsewhere}/listed</loc></url></urlset>".encode()),
        "/inside": (200, html, b"<p>inside</p>")})
    code = _main(monkeypatch, tmp_path, "--url", f"http://127.0.0.1:{target.server_address[1]}")
    assert code == 0
    assert {"/", "/moved", "/inside", "/sitemap.xml"} <= set(target.hits)
    assert other.hits == []
    assert f"Internal target: 127.0.0.1, port {target.server_address[1]}, at 127.0.0.1." in capsys.readouterr().out


def test_an_agent_gets_the_command_for_the_user_and_no_request(server, monkeypatch, tmp_path, capsys):
    target = server()
    url = f"http://127.0.0.1:{target.server_address[1]}"
    code = _main(monkeypatch, tmp_path, "--url", url, "--password", "hunter2", "--token=abc", user=False)
    assert code == 2
    assert target.hits == []
    shown = capsys.readouterr().err
    assert f"bin/raptor web --out {tmp_path / 'out'}" in shown and f"--url {url}" in shown
    assert "outside every agent session" in shown
    assert "hunter2" not in shown and "abc" not in shown


@pytest.mark.parametrize("given, kept", [
    (["--tok", "hunter2"], "--tok YOUR_VALUE"), (["--ffuf-cook=hunter2"], "--ffuf-cook=YOUR_VALUE"),
    (["--ffuf-head", "X-Key: hunter2"], "--ffuf-head YOUR_VALUE"),
    (["--ffuf-data", '{"password": "hunter2"}'], "--ffuf-data YOUR_VALUE"),
    (["--login-url", "http://admin:hunter2@127.0.0.1/"], "[REDACTED")])
def test_the_command_hides_every_secret_and_says_so(monkeypatch, tmp_path, capsys, given, kept):
    assert _main(monkeypatch, tmp_path, "--url", "http://127.0.0.1", *given, user=False) == 2
    shown = capsys.readouterr().err
    assert "hunter2" not in shown and kept in shown
    assert "Put your own values in the places of YOUR_VALUE and [REDACTED]." in shown


def test_a_long_command_is_not_shown_in_part(monkeypatch, tmp_path, capsys):
    for value, whole in (("it's " * 700, True), ("it's " * 1800, False), ("\U000e0001" * 1000, False)):
        assert _main(monkeypatch, tmp_path, "--url", "http://127.0.0.1", "--username", value, user=False) == 2
        shown = capsys.readouterr().err
        assert (shlex.quote(value) in shown) is whole
        assert ("too long to be shown" in shown) is not whole
        assert ("bin/raptor web" in shown) is whole


def test_the_word_of_the_first_command_counts(server, monkeypatch, tmp_path, capsys):
    """raptor.py saw an agent session; the scanner itself no longer can."""
    target = server()
    url = f"http://127.0.0.1:{target.server_address[1]}"
    assert _main(monkeypatch, tmp_path, "--url", url, f"--agent-session=--url {url} --rank") == 2
    assert target.hits == []
    assert f"bin/raptor web --url {url} --rank\n" in capsys.readouterr().err


@pytest.mark.parametrize("agent, context, expected", [
    (False, {}, True),
    (True, {}, False),
    (False, {"provenance": "non-tty"}, False),
    (False, {"sid": "self"}, False),
    (False, {"parents": "sh,script"}, False),
    (False, {"parents": "bash,2.1.252"}, False),
    pytest.param(False, {"parents": "unknown"}, False, marks=pytest.mark.skipif(
        sys.platform != "linux", reason="only Linux tells the parents")),
])
def test_doubt_about_the_user_counts_as_an_agent(monkeypatch, agent, context, expected):
    seen = {"provenance": "interactive-tty", "sid": "inherited", "parents": "python3,bash,tmux", "envm": "none"}
    monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: agent)
    monkeypatch.setattr(provenance, "detect_invocation_context", lambda: {**seen, **context})
    assert started_by_the_user() is expected


@pytest.mark.parametrize("agent", [True, False])
def test_the_command_passes_on_that_an_agent_started_it(monkeypatch, agent):
    import raptor
    given = []
    monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: agent)
    monkeypatch.setattr(raptor, "_run_with_lifecycle", lambda _command, _script, args, _text: given.extend(args) or 0)
    assert raptor.mode_web(["--url", "http://a b"]) == 0
    assert given == ["--url", "http://a b", *(["--agent-session=--url 'http://a b'"] if agent else [])]


@pytest.mark.slow
@pytest.mark.parametrize("agent", [True, False])
def test_the_real_command_in_a_terminal(server, tmp_path, agent):
    """Typed at a shell in a terminal, with and without the mark of an agent session."""
    target = server()
    root = Path(__file__).resolve().parents[3]
    command = shlex.join([
        sys.executable, str(root / "raptor.py"), "web", "--no-llm", "--rate-limit", "0", "--max-pages", "1",
        "--out", str(tmp_path / "out"), "--url", f"http://localhost:{target.server_address[1]}"])
    environment = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "RAPTOR_DIR": str(root), "TERM": "dumb"}
    if agent:
        environment["CLAUDECODE"] = "1"
    child, terminal = pty.fork()
    if child == 0:
        os.execve("/bin/bash", ["bash", "-c", f"{command}; exit $?"], environment)
    shown = b""
    try:
        while select.select([terminal], [], [], 60)[0] and (piece := os.read(terminal, 65536)):
            shown += piece
    except OSError:
        pass  # Linux ends a terminal in this way.
    finally:
        os.close(terminal)  # Ends a command that has been silent for a minute, too.
        code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    assert code == (2 if agent else 0), shown.decode(errors="replace")[-3000:]
    assert (b"Only the user can start such a scan" in shown) is agent
    assert (b"Internal target: localhost" in shown) is not agent
    assert bool(target.hits) is not agent


def test_a_redirect_to_another_port_stays_blocked(server):
    other = server()
    target = server({"/": (302, {"Location": f"http://127.0.0.1:{other.server_address[1]}/"}, b"")})
    with pytest.raises(ScopeRedirectBlockedError):
        _client(f"http://127.0.0.1:{target.server_address[1]}").get("/")
    assert target.hits == ["/"]
    assert other.hits == []


def test_the_client_opens_no_other_internal_address(server):
    """Also where nothing compares the address with the one of the scan first."""
    target, other = server(), server()
    client = _client(f"http://127.0.0.1:{target.server_address[1]}")
    for url in (f"http://127.0.0.1:{other.server_address[1]}/", f"http://localhost:{target.server_address[1]}/",
                "http://169.254.169.254/"):
        with pytest.raises(InternalAddressBlockedError):
            client._send_scoped_request("GET", url)
    assert target.hits == other.hits == []


def test_a_name_is_looked_up_once_and_keeps_its_address(server, names):
    target = server()
    port = target.server_address[1]
    names["app.test"] = ["127.0.0.1"]
    client = _client(f"http://app.test:{port}")
    names["app.test"] = ["127.0.0.9"]
    assert client.get("/").text == "hello"
    RequestSmugglingCheck.run(_named("V5.1.14", RequestSmugglingCheck), client, f"http://app.test:{port}")
    assert len(target.hits) > 1
    assert names["asked"] == ["app.test"]


def _named(reference, check):
    made = check.__new__(check)
    made.asvs_ref = reference
    return made


def test_a_name_on_the_internet_gets_no_internal_address_later(names):
    names["app.test"] = ["93.184.215.14"]
    assert internal_target("http://app.test") is None
    client = _client("http://app.test")
    names["app.test"] = ["127.0.0.1"]
    with pytest.raises(InternalAddressBlockedError):
        client.get("/")


def test_the_http_version_on_another_port_is_not_tried(monkeypatch):
    client = _client("https://127.0.0.1:443")
    monkeypatch.setattr("requests.Session.get", lambda *_args, **_options: pytest.fail("connected"))
    assert HttpsRedirectCheck.run(_named("V9.1.1", HttpsRedirectCheck), client, "https://127.0.0.1") == []


@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://[::1]:8080", "http://10.1.2.3", "http://172.16.0.1", "http://192.168.1.1", "http://100.64.0.1", "http://100.127.255.254",
    "http://[fd12::1]", "http://169.254.7.7", "http://[fe80::1]", "http://[::ffff:127.0.0.1]"])
def test_internal_addresses_can_be_named(url):
    assert internal_target(url).covers(url + "/path")


@pytest.mark.parametrize("url", [
    "http://[fe80::a9fe:a9fe]", "http://169.254.0.23", "http://[fd00:c1::a9fe:a9fe]", "http://100.100.100.200",
    "http://[fd64::a9fe:a9fe]", "http://[fd64::6464:64c8]", "http://[fd20:ce::254]", "http://[fd00:42::42]",
    "http://169.254.169.254", "http://[fd00:ec2::254]", "http://[::ffff:169.254.169.254]", "http://169.254.170.2",
    "http://[64:ff9b::a9fe:a9fe]", "http://[::169.254.169.254]", "http://[2002:a9fe:a9fe::1]", "http://0.0.0.0",
    "http://[::]", "http://metadata.google.internal",
    "http://METADATA.google.internal.", "http://2852039166", "http://0xa9fea9fe", "ftp://127.0.0.1",
    "http://127.0.0.1:99999"])
def test_other_special_addresses_stay_refused(url):
    with pytest.raises(ValueError):
        internal_target(url)


@pytest.mark.parametrize("addresses", [
    ["fd00:c1::a9fe:a9fe"], ["fd64::a9fe:a9fe"], ["169.254.169.254"], ["127.0.0.1", "169.254.169.254"], ["fd00:ec2::254"], ["::ffff:169.254.169.254"],
    ["169.254.7.7"], ["0.0.0.0"]])
def test_a_name_cannot_lead_to_them_either(names, addresses):
    names["app.test"] = addresses
    with pytest.raises(ValueError):
        internal_target("http://app.test")


def test_a_name_with_an_internet_address_is_no_internal_target(names):
    names["app.test"] = ["93.184.215.14", "127.0.0.1"]
    assert internal_target("http://app.test") is None
    with pytest.raises(InternalAddressBlockedError):
        _client("http://app.test").get("/")


def test_an_unknown_name_is_left_to_the_client(names):
    names["app.test"] = []
    assert internal_target("http://app.test") is None


def test_a_browser_is_refused_and_ffuf_left_out(server, monkeypatch, tmp_path, capsys):
    target = server()
    url = f"http://127.0.0.1:{target.server_address[1]}"
    with pytest.raises(SystemExit) as stopped:
        _main(monkeypatch, tmp_path, "--url", url, "--browser")
    assert stopped.value.code == 2
    assert "--browser cannot be used" in capsys.readouterr().err
    assert target.hits == []
    words = tmp_path / "words"
    words.write_text("admin\n")
    assert _main(monkeypatch, tmp_path, "--url", url, "--ffuf-wordlist", str(words)) == 0
    assert "Not covered: external_discovery (ffuf): RAPTOR's sandbox keeps ffuf away" in capsys.readouterr().out


def test_another_port_is_named_once(server, caplog):
    target = server()
    port = target.server_address[1]
    client = _client(f"http://127.0.0.1:{port}")
    for _again in range(2):
        assert not client._is_in_scope("http://127.0.0.1:9/")
    assert not client._is_in_scope(f"https://127.0.0.1:{port}/")
    assert [record.getMessage() for record in caplog.records if "Not scanned" in record.getMessage()] == [
        "Not scanned: port 9 of 127.0.0.1 is another service. To scan it, name it in --url."]
