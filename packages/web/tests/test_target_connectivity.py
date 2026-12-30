"""Target proxy admission and on-wire header checks."""

from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from packages.web.client import ScopeRedirectBlockedError
from packages.web.origin_verify import HEADER_NAME, read_value
from packages.web.scanner import WebScanner, build_arg_parser
from packages.web.tests.http_server import start_http_server


class _Target(BaseHTTPRequestHandler):
    received: list[dict[str, str]] = []

    def do_GET(self) -> None:  # noqa: N802
        type(self).received.append(dict(self.headers))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture
def target_server(request):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    start_http_server(server, lambda callback, *args: request.addfinalizer(lambda: callback(*args)))
    _Target.received = []
    return f"http://127.0.0.1:{server.server_port}"


@pytest.mark.integration
def test_target_header_reaches_both_real_clients(target_server, tmp_path):
    value = "a" * 64
    scanner = WebScanner(
        target_server, out_dir=tmp_path / "scan", origin_verify=value,
        block_private_ips=False,
    )
    assert scanner.client.get("/").status_code == 200
    assert scanner._make_principal_client().get("/").status_code == 200
    assert len(_Target.received) == 2
    assert all(headers.get(HEADER_NAME) == value for headers in _Target.received)


@pytest.mark.integration
def test_target_header_stays_with_the_target(request, tmp_path):
    """Neither another host nor a redirect to one gets it, also if that host is admitted for login."""
    received = {"target": [], "elsewhere": []}
    places = {}

    def serve(name):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                received[name].append((self.path, self.headers.get(HEADER_NAME)))
                place = places.get(self.path)
                self.send_response(302 if place else 200)
                if place:
                    self.send_header("Location", place)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, _format: str, *args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
        return f"http://127.0.0.1:{server.server_address[1]}"

    target, elsewhere = serve("target"), serve("elsewhere")
    places.update({"/inside": "/page", "/outside": f"{elsewhere}/page"})
    value = "a" * 64
    scanner = WebScanner(target, out_dir=tmp_path / "scan", origin_verify=value, block_private_ips=False,
                         required_hosts=["login.example.net"])
    for client in (scanner.client, scanner._make_principal_client()):
        assert client.get("/inside").status_code == 200
        with pytest.raises(ScopeRedirectBlockedError):
            client.get("/outside")
        for url in (f"{elsewhere}/page", "https://login.example.net/"):
            with pytest.raises(ValueError):
                client.get(url)
    assert received["elsewhere"] == []
    assert received["target"] == [(path, value) for path in ("/inside", "/page", "/outside")] * 2


def test_target_host_admitted_before_client_construction(monkeypatch, tmp_path):
    from core.llm import egress
    from core.sandbox import proxy

    admitted = []
    monkeypatch.setattr(egress, "_enabled", True)
    monkeypatch.setattr(proxy, "get_proxy", lambda hosts: admitted.extend(hosts))
    scanner = WebScanner(
        "https://target.example/path", out_dir=tmp_path / "scan",
        required_hosts=["Login.Example.Net", "login.example.net"],
    )
    assert admitted == ["target.example", "login.example.net"]
    assert scanner.client.base_url == "https://target.example/path"


def test_unicode_target_uses_transport_idna_form(monkeypatch):
    from core.llm import egress
    from core.sandbox import proxy
    from urllib3.util import parse_url

    admitted = []
    monkeypatch.setattr(egress, "_enabled", True)
    monkeypatch.setattr(proxy, "get_proxy", lambda hosts: admitted.extend(hosts))
    egress.register_web_target("https://faß.de/path")
    egress.register_web_target("https://[::1]/")
    egress.register_web_target("https://svc_name.internal/")
    assert admitted == ["xn--fa-hia.de", "::1", "svc_name.internal"]
    assert admitted[0] == parse_url("https://faß.de/path").host


@pytest.mark.parametrize("url", [
    "https://*.example.net", "https://example.net*", "ftp://example.net",
])
def test_proxy_admission_rejects_wildcards_and_non_http(url):
    from core.llm.egress import register_web_target

    with pytest.raises(ValueError):
        register_web_target(url)


def test_private_origin_file_and_cli(tmp_path):
    value = "b" * 64
    secret = tmp_path / "origin.secret"
    secret.write_text(value + "\n")
    secret.chmod(0o600)
    assert read_value(secret) == value
    args = build_arg_parser().parse_args([
        "--url", "https://target.example", "--origin-verify-file", str(secret),
    ])
    assert args.origin_verify_file == str(secret)
    secret.chmod(0o644)
    with pytest.raises(ValueError) as error:
        read_value(secret)
    assert value not in str(error.value)
    secret.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(secret)
    with pytest.raises(ValueError):
        read_value(link)


def test_required_hosts_cli_trims_environment_and_keeps_host_only(monkeypatch):
    from packages.web.egress_hosts import required_host

    monkeypatch.setenv("RAPTOR_WEB_REQUIRED_HOSTS", " sso.example.net , assets.example.net ")
    args = build_arg_parser().parse_args(["--url", "https://target.example"])
    assert args.required_host == ["sso.example.net", "assets.example.net"]
    assert required_host("Login.Example.Net") == "login.example.net"
    for value in ("https://login.example.net", "*.example.net", "login.example.net:443"):
        with pytest.raises(ValueError):
            required_host(value)


@pytest.mark.parametrize("url, options", [("http://target.example", {}), ("https://target.example", {"verify_ssl": False})])
def test_origin_header_reaches_private_ffuf_config_without_argv(tmp_path, url, options):
    from packages.web.discovery import DiscoveryResult
    from packages.web.ffuf import FfufConfig, FfufRunner
    from packages.web.origin_verify import with_origin_header

    value = "a" * 64
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("admin\n")
    scanner = WebScanner(
        url, out_dir=tmp_path / "scan",
        ffuf_config=FfufConfig(wordlist=wordlist, filter_size=0),
        origin_verify=value, **options,
    )
    scanner.session = SimpleNamespace(authenticated=True, mode="bearer", token="token")
    config = scanner._enriched_ffuf_config(DiscoveryResult())
    assert config.headers == ("Authorization: Bearer token", f"{HEADER_NAME}: {value}")
    assert with_origin_header((f"x-origin-verify: {'b' * 64}",), value) == (
        f"{HEADER_NAME}: {value}",
    )

    runner = FfufRunner(scanner.base_url, tmp_path)
    private_config = tmp_path / "ffuf.toml"
    assert f"{HEADER_NAME}: {value}" in runner.build_config_file_content(config)
    command = runner.build_command(config, tmp_path / "results.json", config_file=private_config)
    assert value not in " ".join(command)


@pytest.mark.parametrize("url, options, given", [
    ("http://target.example", {}, True), ("https://target.example", {"verify_ssl": False}, True),
    ("https://target.example", {}, False)])
def test_origin_header_reaches_nuclei_private_config(tmp_path, monkeypatch, url, options, given):
    from packages.web.external_validators import NucleiConfig

    value = "a" * 64
    scanner = WebScanner(
        url, out_dir=tmp_path / "scan",
        external_validators=["nuclei"],
        nuclei_config=NucleiConfig(headers=("X-Test: one",)),
        origin_verify=value, **options,
    )
    observed = []

    class CapturingRunner:
        def __init__(self, **kwargs):
            observed.append(kwargs["nuclei_config"])

        def run(self, _findings, _validators):
            return []

    monkeypatch.setattr("packages.web.scanner.ExternalValidatorRunner", CapturingRunner)
    scanner._phase_external_validation([])
    assert observed[0].headers == ("X-Test: one", *([f"{HEADER_NAME}: {value}"] if given else []))


@pytest.mark.parametrize("place", ["https://login.example.net/sso", "http://target.example/", "https://target.example:8443/"])
def test_browser_asks_no_other_origin_with_the_target_header(place):
    """Whether the page asks for the other address or is sent there."""
    from packages.web.browser import BrowserEngine

    value = "a" * 64
    engine = BrowserEngine("https://target.example/", extra_headers={HEADER_NAME: value})
    fetched, ends = [], []

    def fetch(url, *, headers, **_options):
        fetched.append((url, headers.get(HEADER_NAME.lower())))
        return SimpleNamespace(status=302, headers={"location": place}, dispose=lambda: None)

    engine._context = SimpleNamespace(cookies=lambda _url: [], request=SimpleNamespace(fetch=fetch, get=fetch))
    for url in (place, "https://target.example/start"):
        engine._route_gate(SimpleNamespace(
            request=SimpleNamespace(url=url, method="GET", headers={}, post_data_buffer=None),
            abort=lambda: ends.append("refused"), fulfill=lambda **_options: ends.append("answered")))
    assert fetched == [("https://target.example/start", value)]
    assert ends == ["refused", "refused"]
