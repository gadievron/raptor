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
from packages.web.tests.http_server import start_http_server  # noqa: E402

_LINKS = "".join(f'<a href="/page-{number}">{number}</a>' for number in range(4)).encode()


@pytest.fixture
def target(request):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path in server.silent:
                self.close_connection = True
                return
            page = _LINKS if self.path == "/" or self.path.startswith("/page-") else b""
            self.send_response(200 if page else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.silent = set()
    server.address = f"127.0.0.1:{server.server_address[1]}"
    start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
    return server


@pytest.fixture
def out(tmp_path):
    return tmp_path / "out"


@pytest.fixture
def scan(target, monkeypatch, out, capsys):
    """Run the scan of the command line, but without the checks; return its exit code and what it said."""
    def run(*options, url=None):
        monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: False)
        monkeypatch.setattr("core.security.session_variables.set_by", lambda _name: SetBy.LATER)
        monkeypatch.setenv(JOB_SETTING, target.address)
        for phase in ("_phase_passive_checks", "_phase_injection"):
            monkeypatch.setattr(scanner_mod.WebScanner, phase, lambda *_args, **_options: [])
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
