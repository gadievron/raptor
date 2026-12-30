"""``--ca-file``: one run trusts the user's own authorities, and nothing else changes."""

import ssl
import subprocess
import sys
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import requests  # noqa: E402

import packages.web.scanner as scanner_mod  # noqa: E402
from packages.web.auth import FormAuthManager  # noqa: E402
from packages.web.ca_file import MAX_BYTES, Authorities  # noqa: E402
from packages.web.checks.information import VerboseHttpMethodsCheck  # noqa: E402
from packages.web.client import WebClient  # noqa: E402
from packages.web.internal_target import internal_target  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """Two authorities, and certificates of the first for several servers."""
    folder = tmp_path_factory.mktemp("pki")

    def openssl(*arguments):
        subprocess.run(["openssl", *arguments], cwd=folder, check=True, capture_output=True, timeout=30)

    curve = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    for name in ("ours", "other"):
        openssl("req", "-x509", *curve, "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "2",
                "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (folder / "index").touch()
    for name, host, end in (("right", "localhost", "20490101000000Z"), ("expired", "localhost", "20200102000000Z"),
                            ("elsewhere", "example.org", "20490101000000Z")):
        openssl("req", *curve, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={host}")
        (folder / "settings").write_text(
            "[ca]\ndefault_ca=ours\n[ours]\ndatabase=index\nnew_certs_dir=.\nrand_serial=yes\ndefault_md=sha256\n"
            "unique_subject=no\npolicy=any\nx509_extensions=server\n[any]\ncommonName=supplied\n[server]\n"
            f"subjectAltName=DNS:{host}\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
        openssl("ca", "-batch", "-notext", "-config", "settings", "-in", f"{name}.csr", "-cert", "ours.pem",
                "-keyfile", "ours.key", "-startdate", "20200101000000Z", "-enddate", end, "-out", f"{name}.pem")
    (folder / "bundle.pem").write_text(
        "Our authorities, för alla\n" + (folder / "other.pem").read_text() + "\n" + (folder / "ours.pem").read_text())
    return folder


@pytest.fixture
def server(pki, request):
    def start(certificate="right"):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"  # Keeps the connection, which saves many handshakes.

            def do_GET(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                started.hits.append((self.command, self.path))
                body = b'<form method="post"><input name="username"><input name="password"></form>'
                self.send_response(303 if self.command == "POST" else 200)
                if self.command == "POST":
                    self.send_header("Location", "/home")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Allow", "GET, TRACE")
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_OPTIONS = do_GET

            def log_message(self, *_args):
                pass

        class Server(ThreadingHTTPServer):
            def handle_error(self, _request, _address):
                """A client that refuses the certificate ends the connection."""

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki / f"{certificate}.pem", pki / f"{certificate}.key")
        started = Server(("127.0.0.1", 0), Handler)
        started.hits = []
        started.socket = context.wrap_socket(started.socket, server_side=True, do_handshake_on_connect=False)
        started.url = f"https://localhost:{started.server_address[1]}"
        start_http_server(started, lambda done, *args: request.addfinalizer(partial(done, *args)))
        return started
    return start


def _client(url, authorities=None):
    return WebClient(url, rate_limit=0, internal_target=internal_target(url), authorities=authorities)


@pytest.fixture
def scan(monkeypatch, tmp_path, capsys):
    def run(url, *options, agent=False):
        monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: agent)
        monkeypatch.setattr("packages.web.internal_target.started_by_the_user", lambda: not agent)
        monkeypatch.setattr(sys, "argv", ["scanner.py", "--url", url, "--out", str(tmp_path / "out"), "--no-llm",
                                          "--rate-limit", "0", "--max-pages", "1", *options])
        try:
            code = scanner_mod.main()
        except SystemExit as stopped:
            code = stopped.code
        said = capsys.readouterr()
        return code, " ".join((said.out + said.err).split())
    return run


@pytest.mark.parametrize("named", ["ours", "bundle"])
def test_the_named_authority_is_trusted_by_every_part(server, pki, named):
    target = server()
    client = _client(target.url, Authorities(pki / f"{named}.pem"))
    assert client.get("/").status_code == 200
    FormAuthManager("/login", "admin", "secret").authenticate(client)
    assert VerboseHttpMethodsCheck().run(client, target.url)[0].evidence == "Allow: GET, TRACE"
    assert {("GET", "/login"), ("POST", "/login"), ("OPTIONS", "/")} <= set(target.hits)


@pytest.mark.parametrize("certificate, named", [
    ("right", None), ("right", "other"), ("expired", "ours"), ("elsewhere", "ours")])
def test_every_other_certificate_stays_refused(server, pki, certificate, named):
    target = server(certificate)
    client = _client(target.url, named and Authorities(pki / f"{named}.pem"))
    with pytest.raises(requests.exceptions.SSLError):
        client.get("/")
    assert target.hits == []


def test_the_usual_authorities_stay_known(server, pki, monkeypatch):
    """A login host or a target with an ordinary certificate keeps working."""
    monkeypatch.setattr("requests.adapters.DEFAULT_CA_BUNDLE_PATH", str(pki / "ours.pem"))
    assert _client(server().url, Authorities(pki / "other.pem")).get("/").status_code == 200


def test_the_file_is_read_once(server, pki, tmp_path):
    target, named = server(), tmp_path / "named.pem"
    named.write_bytes((pki / "ours.pem").read_bytes())
    trusted = Authorities(named)
    named.write_bytes((pki / "other.pem").read_bytes())
    assert _client(target.url, trusted).get("/").status_code == 200
    named.unlink()
    assert _client(target.url, trusted).get("/").status_code == 200


def test_a_connection_through_a_proxy_knows_it_too(pki):
    session = requests.Session()
    Authorities(pki / "ours.pem").use_in(session)
    adapter = session.get_adapter("https://target.example")
    manager = adapter.proxy_manager_for("http://proxy.example:3128")
    context = manager.connection_pool_kw["ssl_context"]
    assert context is adapter.poolmanager.connection_pool_kw["ssl_context"]
    assert (context.verify_mode, context.check_hostname) == (ssl.CERT_REQUIRED, True)
    assert "ours" in str(context.get_ca_certs())


def test_files_that_cannot_be_used(server, pki, scan, tmp_path):
    target = server()
    certificate, key = (pki / "ours.pem").read_text(), (pki / "ours.key").read_text()
    middle = len(certificate) // 2
    files = {
        "contains a private key": certificate + key, "contains no certificate": "nothing here",
        "is larger than": certificate + "x" * MAX_BYTES,
        "is damaged": certificate.replace("MII", "MIJ", 1),
        "in the file is damaged": certificate + certificate[:middle]}
    for said, content in files.items():
        (tmp_path / "file.pem").write_text(content)
        code, shown = scan(target.url, "--ca-file", str(tmp_path / "file.pem"))
        assert code == 2 and said in shown and "Traceback" not in shown, said
    for said, path in (("not a regular file", tmp_path), ("cannot be read", tmp_path / "missing")):
        code, shown = scan(target.url, "--ca-file", str(path))
        assert code == 2 and said in shown, said
    assert target.hits == []


@pytest.mark.parametrize("option", ["--insecure", "--browser"])
def test_options_that_cannot_go_with_it(server, pki, scan, option):
    target = server()
    code, shown = scan(target.url, "--ca-file", str(pki / "ours.pem"), option)
    assert (code, target.hits) == (2, [])
    assert "--ca-file" in shown and option in shown


def test_a_scan_with_it(server, pki, scan, tmp_path):
    target = server()
    assert scan(target.url, "--ca-file", str(pki / "ours.pem"), "--approval-level", "passive")[0] == 0
    assert ("GET", "/") in target.hits
    assert not [path for path in (tmp_path / "out").rglob("*")
                if path.is_file() and b"BEGIN CERTIFICATE" in path.read_bytes()]


@pytest.mark.parametrize("certificate, options, expected", [
    ("right", (), "name its certificate with --ca-file FILE. --insecure"),
    ("right", ("other",), "no authority in --ca-file, and none of the usual ones"),
    ("expired", ("ours",), "outside its period of validity"),
    ("elsewhere", ("ours",), "belongs to another host name")])
def test_the_user_is_told_what_is_wrong(server, pki, scan, tmp_path, caplog, certificate, options, expected):
    target = server(certificate)
    code, _shown = scan(target.url, *(f"--ca-file={pki / name}.pem" for name in options))
    report = " ".join((tmp_path / "out" / "web-report.md").read_text().split())
    assert (code, target.hits) == (1, [])
    assert expected in caplog.text and expected in report


@pytest.mark.parametrize("url", ["https://target.example", None])
def test_an_agent_cannot_name_an_authority(server, pki, scan, monkeypatch, url):
    target = server()
    if url is not None:
        monkeypatch.setattr("packages.web.internal_target.internal_target", lambda _url: None)
    code, shown = scan(url or target.url, "--ca-file", str(pki / "ours.pem"), agent=True)
    assert (code, target.hits) == (2, [])
    assert "The command for that terminal" in shown and f"--ca-file {pki / 'ours.pem'}" in shown


def test_tools_that_check_no_certificate_are_left_out(pki, tmp_path):
    scanner = scanner_mod.WebScanner("https://target.example", out_dir=tmp_path, external_validators=["nuclei"],
                                     authorities=Authorities(pki / "ours.pem"))
    assert scanner._tool_left_out("content_discovery", "ffuf")
    scanner._phase_external_validation([SimpleNamespace(url="https://target.example/", target_url="", vuln_type="xss")])
    assert {row["tool"] for row in scanner._phases_incomplete
            if "does not check certificates" in row["reason"]} == {"ffuf", "nuclei"}
