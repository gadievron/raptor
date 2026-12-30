"""What the user reads at the end of a web scan is true."""

import json
import socket
import sys
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import requests  # noqa: E402

import packages.web.scanner as scanner_mod  # noqa: E402
from core.security.session_variables import SetBy  # noqa: E402
from packages.web.client import UnknownHostError  # noqa: E402
from packages.web.internal_target import JOB_SETTING  # noqa: E402
from packages.web.models import WebFinding  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402

_LINKS = "".join(f'<a href="/page-{number}">{number}</a>' for number in range(4)).encode()


@pytest.fixture
def target(request):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in server.silent:
                self.close_connection = True
                return
            if self.path in server.to_login:
                self.send_response(302)
                self.send_header("Location", server.login_at)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            page = server.links if self.path == "/" or self.path.startswith("/page-") else b""
            if self.path == "/login" and server.to_login:
                page = b'<form method="post"><input name="pw" type="PASSWORD"></form>'
            self.send_response(server.status.get(self.path) or server.status.get("*") or (200 if page else 404))
            self.send_header("Content-Type", "text/plain" if self.path.endswith(".txt") else "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.silent = set()
    server.status = {}
    server.links = _LINKS
    server.to_login = set()
    server.login_at = "/login"
    server.address = f"127.0.0.1:{server.server_address[1]}"
    start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
    return server


@pytest.fixture
def out(tmp_path):
    return tmp_path / "out"


@pytest.fixture
def scan(target, monkeypatch, out, capsys):
    """Run the scan of the command line, but without the checks; return its exit code and what it said."""
    def run(*options, url=None, found=()):
        monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: False)
        monkeypatch.setattr("core.security.session_variables.set_by", lambda _name: SetBy.LATER)
        monkeypatch.setenv(JOB_SETTING, target.address)
        for phase, findings in (("_phase_passive_checks", found), ("_phase_injection", ())):
            monkeypatch.setattr(
                scanner_mod.WebScanner, phase, lambda *_args, findings=findings, **_options: list(findings))
        monkeypatch.setattr(sys, "argv", [
            "scanner.py", "--url", url or f"http://{target.address}", "--out", str(out), "--no-llm",
            "--rate-limit", "0", *options])
        code = scanner_mod.main()
        said = capsys.readouterr()
        return code, said.out, said.err
    return run


def _named_files(said):
    return [line.split(": ", 1)[1] for line in said.splitlines() if line.startswith("   - ")]


def test_a_clean_scan_reads_as_before(scan, out):
    code, said, _errors = scan()
    assert code == 0
    assert said.endswith(f"""
{"=" * 70}
Scan Complete
{"=" * 70}
✓ Pages crawled: 5
✓ Parameters found: 0
✓ Vulnerabilities found: 0

📁 Results saved to: {out}
   - Crawl results: {out}/crawl_results.json
   - Security report: {out}/web_scan_report.json
{"=" * 70}

""")


def _assert_failed(code, said):
    assert code == 1
    assert "\nScan Failed\n" in said and "Complete" not in said
    assert "Vulnerabilities" not in said and "✓" not in said
    assert "saved" not in said and not _named_files(said)


def test_a_target_out_of_reach_is_no_result(scan, target):
    target.shutdown()
    target.server_close()
    code, said, _errors = scan()
    _assert_failed(code, said)
    assert "target unreachable: nothing accepts connections at that address and port" in said
    assert "Check the address and port in --url" in said


def test_files_of_an_earlier_scan_are_not_named(scan, target, out):
    assert scan()[0] == 0
    target.shutdown()
    target.server_close()
    assert (out / "web_scan_report.json").exists()
    _assert_failed(*scan()[:2])


def test_a_target_refused_by_the_address_rules_is_no_result(scan, monkeypatch):
    # The name leads elsewhere once the scan runs, so the client refuses it.
    monkeypatch.setattr("packages.web.internal_target.internal_target", lambda _url: None)
    monkeypatch.setattr("packages.web.internal_target.is_internal_host", lambda *_args: False)
    code, said, _errors = scan()
    _assert_failed(code, said)
    assert "Blocked request to non-global IP 127.0.0.1" in said
    assert "docs/commands.md" in said and "block_private_ips" not in said


def test_a_scan_that_stops_at_the_page_limit_is_incomplete(scan, out):
    code, said, _errors = scan("--max-pages", "2")
    assert code == 0
    assert "\nScan Incomplete\n" in said and "Scan Complete" not in said
    assert "2 of at least 5 pages read, the limit of --max-pages; add --max-pages 5 to read more" in said
    assert "- Vulnerabilities found in the part that was covered: 0" in said and "✓ Vuln" not in said
    assert len(_named_files(said)) == 2
    report = json.loads((out / "web_scan_report.json").read_text())
    assert [gap["phase"] for gap in report["phases_incomplete"]] == ["crawl"]


def test_pages_without_an_answer_make_the_scan_incomplete(scan, target):
    target.silent = {"/page-1", "/page-2"}
    code, said, _errors = scan()
    assert code == 0
    assert "\nScan Incomplete\n" in said
    assert "Not covered: crawl (crawler): 2 of 5 page(s) could not be fetched" in said


@pytest.mark.parametrize(("error", "code", "reason"), [
    (RuntimeError("the disk is full"), 1, "Scan failed: the disk is full"),
    (KeyboardInterrupt(), 130, "Scan interrupted by user"),
])
def test_a_scan_that_stops_early_names_what_it_wrote(scan, monkeypatch, out, error, code, reason):
    def stop(*_args):
        raise error

    monkeypatch.setattr(scanner_mod.WebScanner, "_phase_external_validation", stop)
    ended, said, errors = scan()
    assert ended == code
    assert "\nScan Stopped Early\n" in errors and reason in errors
    assert _named_files(errors) == [f"{out}/crawl_results.json"]
    assert "Complete" not in said + errors and "Vulnerabilities" not in said + errors


def test_checks_that_failed_make_the_scan_incomplete():
    gaps = scanner_mod._coverage_gaps({
        "check_failures": {"passive_checks": ["A", "B"]}, "checks_degraded": {"auth_checks": {"C": 3}}})
    assert gaps == ["Not covered: passive_checks: check(s) that broke off: A, B",
                    "Partly covered: auth_checks: request(s) of these checks failed: C"]


@pytest.mark.parametrize(("error", "cause", "advice"), [
    (UnknownHostError("DNS resolution failed for shop.example: no answer"), "could not be looked up", "only your proxy knows"),
    (OSError("HTTPConnectionPool(host='a'): Max retries exceeded (Read timed out.)"), "did not answer in time", "--url"),
    (requests.exceptions.ProxyError("('Unable to connect to proxy', OSError('Tunnel connection failed: "
                                    "407 Proxy Authentication Required'))"),
     "the proxy refused the connection: 407 Proxy Authentication Required", "https_proxy"),
    (OSError("an error nobody has seen yet"), "an error nobody has seen yet", "--url"),
])
def test_the_cause_is_given_in_plain_words(error, cause, advice):
    said = scanner_mod._why_unreachable(error)
    assert cause in said[0] and advice in said[1]


def test_a_proxy_that_is_down_is_not_blamed_on_the_target():
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        with pytest.raises(requests.exceptions.ProxyError) as caught:
            requests.get("http://shop.example", timeout=5,
                         proxies={"http": f"http://127.0.0.1:{unused.getsockname()[1]}"})
    cause, advice = scanner_mod._why_unreachable(caught.value)
    assert cause == "the proxy could not be reached" and "http_proxy" in advice and "--url" not in advice


def test_a_host_name_that_gets_lost_makes_the_scan_incomplete(scan, monkeypatch):
    fetch = scanner_mod.WebClient.get

    def get(self, path, *args, **options):
        if "/page-" in path:
            raise UnknownHostError("DNS resolution failed")
        return fetch(self, path, *args, **options)

    monkeypatch.setattr(scanner_mod.WebClient, "get", get)
    _code, said, _errors = scan()
    assert "\nScan Incomplete\n" in said and "4 of 5 page(s) could not be fetched" in said


def test_links_beyond_the_depth_are_named_but_are_no_gap(scan, out):
    code, said, _errors = scan("--max-depth", "0")
    note = "4 link(s) lie deeper than --max-depth 0 and were not followed; add --max-depth 1"
    assert code == 0 and "\nScan Complete\n" in said and f"\n- {note}\n" in said
    assert json.loads((out / "web_scan_report.json").read_text())["scope_notes"] == [note]
    assert note in (out / "web-report.md").read_text().replace("\\", "")


@pytest.mark.parametrize(("status", "advice"), [
    (401, "--auth-mode"), (403, "--auth-mode"), (429, "--rate-limit"), (503, "HTTP 503"), (404, "HTTP 404")])
def test_a_target_that_refuses_every_page_was_not_scanned(scan, target, status, advice):
    target.status = {"*": status, "/robots.txt": 200}
    code, said, _errors = scan()
    assert code == 1
    assert "\nTarget Not Scanned\n" in said and "Complete" not in said
    assert f"page(s) could be read (HTTP {status}: " in said and advice in said
    assert "✓" not in said and "Vulnerabilities" not in said


def test_findings_of_a_target_that_was_not_scanned_are_kept(scan, target, out):
    target.status = {"*": 403, "/robots.txt": 200}
    code, said, _errors = scan(found=[WebFinding(
        id="WEB-1", title="No HSTS", severity="low", confidence="high", status="confirmed", url="/", evidence="",
        description="", recommendation="", vuln_type="headers", asvs_category="V3.4", check_id="V3.4.1")])
    assert code == 1
    assert "\nTarget Not Scanned\n" in said and "- Findings of the checks that need no page: 1\n" in said
    assert "No HSTS" in (out / "web_scan_report.json").read_text()


@pytest.mark.parametrize(("found", "status", "headline"), [
    ({"openapi_spec": {"paths": {}}}, 404, "Scan Complete"), ({"graphql_endpoint": "/graphql"}, 404, "Scan Complete"),
    ({"openapi_spec": {"paths": {}}}, 401, "Scan Incomplete")])
def test_an_api_without_a_start_page_is_scanned(scan, target, monkeypatch, found, status, headline):
    discover = scanner_mod.WebScanner._phase_discovery

    def with_api(self):
        result = discover(self)
        for name, value in found.items():
            setattr(result, name, value)
        return result

    monkeypatch.setattr(scanner_mod.WebScanner, "_phase_discovery", with_api)
    target.status = {"*": status}
    code, said, _errors = scan()
    assert code == 0 and f"\n{headline}\n" in said


def test_a_target_that_stops_answering_after_the_start_was_not_scanned(scan, target, monkeypatch):
    crawl = scanner_mod.WebScanner._phase_crawl

    def silent(self, discovery):
        target.silent.update({"/", "/login"})
        return crawl(self, discovery)

    monkeypatch.setattr(scanner_mod.WebScanner, "_phase_crawl", silent)
    code, said, _errors = scan()
    assert code == 1 and "\nTarget Not Scanned\n" in said and "could not be fetched" in said


def test_a_refused_part_is_named(scan, target):
    target.status = {"/page-0": 403, "/page-1": 403, "/page-2": 500}
    _code, said, _errors = scan()
    assert "\nScan Incomplete\n" in said
    assert "3 of 5 page(s) were refused (HTTP 403: 2, HTTP 500: 1); if they need a login" in said


def test_a_few_error_pages_and_refused_guesses_are_ordinary(scan, target):
    target.status = {"/page-0": 403, "/page-1": 403, "/page-2": 404,
                     **dict.fromkeys(("/admin", "/login", "/backup", "/config", "/.env", "/.git/HEAD"), 403)}
    _code, said, _errors = scan()
    assert "\nScan Complete\n" in said and "Not covered" not in said


def test_a_guessed_page_that_the_site_links_counts(scan, target):
    target.links = b'<a href="/admin">a</a><a href="/api">b</a><a href="/login">c</a>'
    target.status = dict.fromkeys(("/admin", "/api", "/login"), 403)
    _code, said, _errors = scan()
    assert "\nScan Incomplete\n" in said and "3 of 4 page(s) were refused (HTTP 403: 3)" in said


@pytest.mark.parametrize(("to_login", "pages", "is_gap"), [
    ({"/"}, 1, True), ({"/page-0", "/page-1", "/page-2"}, 5, True), ({"/page-0"}, 5, False)])
def test_pages_that_lead_to_a_login_were_not_read(scan, target, to_login, pages, is_gap):
    target.to_login = to_login
    code, said, _errors = scan()
    assert code == 0 and ("\nScan Incomplete\n" in said) is is_gap
    assert (f"{len(to_login)} of {pages} page(s) led to a login instead; give one with --auth-mode" in said) is is_gap


_LOGIN_BOX = b'<form method="post"><input name="pw" type="password"></form>'


def test_a_start_page_that_is_the_login_where_everything_leads(scan, target):
    target.links = _LOGIN_BOX + _LINKS
    target.to_login, target.login_at = {f"/page-{number}" for number in range(4)}, "/"
    code, said, _errors = scan()
    assert code == 0 and "\nScan Incomplete\n" in said
    assert "4 of 5 page(s) led to a login instead; give one with --auth-mode" in said


@pytest.mark.parametrize("links", [
    b"", b'<a href="/login">Log in</a>', b'<a href="/page-0">Forgot password?</a><a href="/page-1">Imprint</a>'])
def test_a_start_page_that_is_only_a_login(scan, target, links):
    target.links = _LOGIN_BOX + links
    target.to_login, target.login_at = {"/admin", "/login"}, "/"
    code, said, _errors = scan()
    assert code == 0 and "\nScan Incomplete\n" in said
    assert "the start page asks for a login; pages behind it were not scanned; give one with --auth-mode" in said


def test_a_home_page_with_a_login_box_and_three_more_pages_is_ordinary(scan, target):
    target.links = _LOGIN_BOX + b"".join(b'<a href="/page-%d">x</a>' % number for number in range(3))
    _code, said, _errors = scan()
    assert "\nScan Complete\n" in said and "Not covered" not in said


def test_a_home_page_with_a_login_box_and_old_links_is_ordinary(scan, target):
    target.links = _LOGIN_BOX + b"".join(b'<a href="/page-%d">x</a>' % number for number in range(8))
    target.to_login, target.login_at = {"/page-0", "/page-1", "/page-2"}, "/"
    _code, said, _errors = scan()
    assert "\nScan Complete\n" in said and "Not covered" not in said


def test_a_guessed_page_that_was_read_is_a_page():
    text, unread = scanner_mod._refused_pages({"/": 403, "/login": 200}, {"/login"}, {"/login"})
    assert text.startswith("1 of 1 page(s) were refused") and not unread


@pytest.mark.parametrize(("refused", "pages", "is_gap"), [(2, 4, False), (2, 3, True), (3, 30, True), (3, 31, False)])
def test_how_many_refused_pages_are_a_gap(refused, pages, is_gap):
    status = {str(number): 403 if number < refused else 200 for number in range(pages)}
    text, unread = scanner_mod._refused_pages(status, set(), set())
    assert (text is not None) is is_gap and not unread


def test_the_number_of_parameters_is_the_real_one_everywhere(scan, out, monkeypatch):
    discover = scanner_mod.WebScanner._phase_discovery
    crawl = scanner_mod.WebScanner._phase_crawl

    def with_two(self):
        result = discover(self)
        result.parameters = ["page", "lang"]
        return result

    def with_three(self, discovery):
        return {**crawl(self, discovery), "discovered_parameters": ["id", "page", "q"]}

    monkeypatch.setattr(scanner_mod.WebScanner, "_phase_discovery", with_two)
    monkeypatch.setattr(scanner_mod.WebScanner, "_phase_crawl", with_three)
    _code, said, _errors = scan()
    assert "✓ Parameters found: 4\n" in said  # "page" is in both.
    report = json.loads((out / "web_scan_report.json").read_text())
    assert report["discovery"]["total_parameters"] == 4
    assert report["crawl"]["total_parameters"] == 4
    assert report["web_session_context"]["parameter_count"] == 4
