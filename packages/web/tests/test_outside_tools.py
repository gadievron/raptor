"""A phase of ffuf or nuclei that did not reach the target is never reported as completed."""

import http.server
import json
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import packages.web.external_validators as validators_mod  # noqa: E402
import packages.web.ffuf as ffuf_mod  # noqa: E402
import packages.web.scanner as scanner_mod  # noqa: E402
from packages.web.discovery import DiscoveryResult  # noqa: E402
from packages.web.ffuf import FfufConfig  # noqa: E402
from packages.web.models import WebFinding  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402


@pytest.fixture
def program(tmp_path):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return path


@pytest.fixture
def words(tmp_path):
    path = tmp_path / "words.txt"
    path.write_text("admin\n")
    return path


@pytest.fixture
def ended(monkeypatch):
    """How the sandboxed program ends; without it, starting one fails the test."""
    def refuse(*_args, **_options):
        pytest.fail("the program was started")
    monkeypatch.setattr(ffuf_mod, "run_untrusted_networked", refuse)
    monkeypatch.setattr(validators_mod, "run_untrusted_networked", refuse)

    def set_result(**result):
        completed = SimpleNamespace(**{"returncode": 0, "stdout": "", "stderr": "", **result})
        for module in (ffuf_mod, validators_mod):
            monkeypatch.setattr(module, "run_untrusted_networked", lambda *_args, **_options: completed)
    return set_result


def test_a_target_out_of_reach_is_named_in_the_summary_and_the_reports(
        request, tmp_path, monkeypatch, capsys, program, words, ended):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        do_POST = do_GET

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
    monkeypatch.setattr(scanner_mod, "WebScanner", partial(scanner_mod.WebScanner, block_private_ips=False))
    monkeypatch.setattr("packages.web.internal_target.internal_target", lambda _url: None)  # As on the internet.
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", [
        "scanner.py", "--url", f"http://127.0.0.1:{server.server_address[1]}", "--out", str(out), "--no-llm",
        "--rate-limit", "0", "--max-pages", "2", "--ffuf-wordlist", str(words), "--ffuf-bin", str(program),
        "--validator", "nuclei", "--nuclei-templates", str(tmp_path)])

    assert scanner_mod.main() == 0

    summary = capsys.readouterr().out
    report = json.loads((out / "web_scan_report.json").read_text())
    for phase, tool in (("external_discovery", "ffuf"), ("external_validation", "nuclei")):
        assert f"✗ Not covered: {phase} ({tool}): {tool} reaches only https targets on port 443" in summary
        assert phase not in report["phases_completed"]
        assert (phase, "skipped") in [(gap["phase"], gap["state"]) for gap in report["phases_incomplete"]]
    assert "does not cover the target" in (out / "web-report.md").read_text()
    assert "crawl" in report["phases_completed"]


def _progress(done, total, errors, job="1/1"):
    return f":: Progress: [{done}/{total}] :: Job [{job}] :: 9 req/sec :: Duration: [0:00:03] :: Errors: {errors} ::\n"


@pytest.mark.parametrize("result, reason", [
    ({"stderr": "\r:: Progress: [3/3] :: Job [1/1] :: 9 req/sec :: Duration: [0:00:00] :: Errors: 3 ::"},
     "none of the 3 request(s) of ffuf got an answer"),
    ({"sandbox_info": {"proxy_events": [{"result": "denied_resolved_ip"}, {"result": "allowed"}]}},
     "the sandbox's proxy refused 1 connection(s) of ffuf"),
    ({"returncode": 1}, "ffuf ended with exit code 1"),
    ({"stderr": _progress(20, 400, 0) + _progress(400, 400, 19)}, None),
    ({"stderr": _progress(400, 400, 20)}, "20 of the 400 requests of ffuf got no answer"),
    ({"stderr": _progress(57, 4600, 0)}, "ffuf ended early, with 57 of 4600 requests done"),
    ({"stderr": _progress(61, 400, 4) + "[WARN] Maximum running time for entire process reached, exiting.\n"},
     "ffuf ended at its own time limit, with 61 of 400 requests done"),
    ({"stderr": _progress(400, 400, 0, "1/2") + _progress(61, 400, 0, "2/2")
      + "[WARN] Maximum running time for this job reached, continuing with next job if one exists.\n"},
     "ffuf ended at its own time limit, with 461 of 800 requests done"),
    ({"stderr": _progress(67, 400, 3) + "[WARN] Getting an unusual amount of 403 responses, exiting.\n"},
     "ffuf ended after too many refusals by the target, with 67 of 400 requests done"),
    ({"stderr": _progress(53, 400, 13) + "[WARN] Receiving spurious errors, exiting.\n"},
     "ffuf ended after too many failed requests, with 53 of 400 requests done"),
    ({"stderr": _progress(5, 400, 0), "_capture_truncated": (False, True)},
     "ffuf printed more messages than RAPTOR can keep, so it is not known whether it finished"),
])
def test_a_run_without_answers_is_incomplete(tmp_path, program, words, ended, result, reason):
    ended(**result)
    scanner = scanner_mod.WebScanner(
        "https://example.com", None, tmp_path / "out",
        ffuf_config=FfufConfig(wordlist=words, binary=str(program), filter_size=0))
    scanner._phase_external_discovery(DiscoveryResult(urls=[]))
    assert ("external_discovery" in scanner._phases_completed) is (reason is None)
    assert [gap["reason"] for gap in scanner._phases_incomplete] == ([reason] if reason else [])


def test_nuclei_without_a_connection_is_no_missing_match(tmp_path, program, ended):
    ended(sandbox_info={"proxy_events": [{"result": "denied_port"}]})
    scanner = scanner_mod.WebScanner(
        "https://example.com", None, tmp_path / "out", external_validators=["nuclei"],
        nuclei_config=validators_mod.NucleiConfig(binary=str(program), templates_dir=Path(tmp_path)))
    scanner._phase_external_validation([WebFinding(
        id="WEB-0001", title="t", severity="high", confidence="medium", status="needs_review",
        url="https://example.com/a", target_url="https://example.com/a", evidence="e", description="d",
        recommendation="r", vuln_type="sqli", asvs_category="V5", check_id="V5.2.1")])
    assert [row["status"] for row in scanner._external_validation_results] == ["incomplete"]
    assert "external_validation" not in scanner._phases_completed
    assert scanner._phases_incomplete[0]["state"] == "partial"


@pytest.mark.parametrize("ending, state, reason", [
    (ValueError("ffuf binary not found"), "failed", "ffuf binary not found"),
    (OSError("cannot be started"), "failed", "cannot be started"),
    ({"incomplete": "ffuf ended early", "results": []}, "partial", "ffuf ended early"),
])
def test_an_api_sweep_that_did_not_run_is_named(tmp_path, monkeypatch, program, words, ending, state, reason):
    def run(_runner, _config):
        if isinstance(ending, Exception):
            raise ending
        return ending
    monkeypatch.setattr(scanner_mod.FfufRunner, "run", run)
    scanner = scanner_mod.WebScanner("https://example.com", None, tmp_path / "out", ffuf_api_wordlist=words)
    monkeypatch.setattr("packages.web.api_testing.build_raw_request", lambda *_args: "POST / HTTP/1.1\r\n\r\nFUZZ")
    operation = SimpleNamespace(url="https://example.com/a", body_template={"a": "b"}, string_body_fields=["a"])
    scanner._api_scale_sweep([operation], lambda *_args: None)
    assert scanner._phases_incomplete == [
        {"phase": "api_sweep", "tool": "ffuf", "state": state, "reason": reason}]
