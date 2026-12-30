"""Whoever runs a scheduled job can allow exact internal targets for it."""

import os
import subprocess
import sys
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import packages.web.internal_target as rules  # noqa: E402
import packages.web.scanner as scanner_mod  # noqa: E402
from core.security.session_variables import SetBy  # noqa: E402
from packages.web.internal_target import JOB_SETTING, targets_of_the_job  # noqa: E402
from packages.web.tests.http_server import start_http_server  # noqa: E402

_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def target(request):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            server.hits.append(self.headers.get("X-Origin-Verify"))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.hits = []
    server.address = f"127.0.0.1:{server.server_address[1]}"
    start_http_server(server, lambda done, *args: request.addfinalizer(partial(done, *args)))
    return server


@pytest.fixture
def scan(target, monkeypatch, tmp_path, capsys):
    """Run a scan without a terminal of the user; return its exit code and what it said."""
    def run(setting, *options, agent=False, set_by=SetBy.LATER, url=None):
        monkeypatch.setattr("core.security.operator_folders.in_agent_session", lambda: agent)
        monkeypatch.setattr("core.security.session_variables.set_by", lambda _name: set_by)
        monkeypatch.setattr(rules, "started_by_the_user", lambda: False)
        if setting is None:
            monkeypatch.delenv(JOB_SETTING, raising=False)
        else:
            monkeypatch.setenv(JOB_SETTING, setting)
        monkeypatch.setattr(sys, "argv", [
            "scanner.py", "--url", url or f"http://{target.address}", "--out", str(tmp_path / "out"), "--no-llm",
            "--rate-limit", "0", "--max-pages", "1", *options])
        try:
            code = scanner_mod.main()
        except SystemExit as stopped:
            code = stopped.code
        said = capsys.readouterr()
        return code, said.out + said.err
    return run


def test_a_job_scans_the_target_that_it_allows(scan, target):
    code, said = scan(f"staging.corp:8443, {target.address}")
    assert code == 0 and target.hits
    assert f"It is allowed by {JOB_SETTING}." in said
    assert JOB_SETTING not in os.environ, "a tool of the scan would inherit it"


@pytest.mark.parametrize("setting", [None, "", "127.0.0.1", "127.0.0.1:1", "localhost:8080"])
def test_without_the_exact_target_the_job_is_told_what_to_set(scan, target, setting):
    code, said = scan(setting)
    assert (code, target.hits) == (2, [])
    assert f"{JOB_SETTING}={target.address}\n" in said


@pytest.mark.parametrize("set_by", [SetBy.LATER, SetBy.UNKNOWN])
def test_an_agent_cannot_allow_a_target(scan, target, set_by):
    code, said = scan(target.address, agent=True, set_by=set_by)
    assert (code, target.hits) == (2, [])
    assert said.count(JOB_SETTING) == 1 and f"{JOB_SETTING} is ignored" in said
    assert "The command for that terminal" in said
    assert JOB_SETTING not in os.environ


def test_the_user_allows_it_for_a_session(scan, target):
    code, said = scan(target.address, agent=True, set_by=SetBy.FRONT_END)
    assert code == 0 and target.hits
    assert f"It is allowed by {JOB_SETTING}." in said


def test_an_agent_is_not_told_about_the_setting(scan, target):
    code, said = scan(None, agent=True)
    assert (code, target.hits) == (2, [])
    assert JOB_SETTING not in said


@pytest.mark.parametrize("entry", [
    "all", "ALL", "*", "*.corp", "10.0.0.0/8", "10.0.0.1-10.0.0.9", "10.0.0", "http://staging.corp", "staging.corp/x",
    "user@staging.corp", "staging.corp:", "staging.corp:0", "staging.corp:70000", "staging.corp:http", ":8080",
    "fd00::1", "fd00::1:8080", "[fd00::1", "a b", "a,,b", "a,"])
def test_a_wrong_entry_stops_the_start(scan, target, entry):
    code, said = scan(f"{target.address},{entry}")
    assert (code, target.hits) == (2, [])
    assert f"{JOB_SETTING} has the entry" in said and "Traceback" not in said


@pytest.mark.parametrize("entry", [
    "169.254.169.254", "169.254.169.254:8080", "100.100.100.200", "[::ffff:169.254.169.254]:80", "[fd00:ec2::254]", "[fd00:c1::a9fe:a9fe]:80",
    "metadata.google.internal", "Metadata.Google.Internal.:80"])
def test_metadata_services_cannot_be_allowed(scan, target, entry):
    code, said = scan(f"{target.address},{entry}")
    assert (code, target.hits) == (2, [])
    assert "metadata service" in said
    code, said = scan(entry, url=f"http://{entry}/")
    assert code == 2 and "metadata service" in said


def test_a_missing_port_is_the_normal_one(monkeypatch):
    for url, port in (("http://x", 80), ("https://x", 443)):
        monkeypatch.setenv(JOB_SETTING, "Staging.Corp,10.0.0.5:8080,[FD00::1],[::1]:3000")
        assert targets_of_the_job(url, agent=False) == {
            ("staging.corp", port), ("10.0.0.5", 8080), ("fd00::1", port), ("::1", 3000)}


@pytest.mark.parametrize("agent", [True, False])
def test_an_internal_login_host_is_refused(scan, target, monkeypatch, agent):
    monkeypatch.setenv("RAPTOR_WEB_REQUIRED_HOSTS", "login.corp.example")
    lookup = rules.socket.getaddrinfo
    monkeypatch.setattr(rules.socket, "getaddrinfo", lambda host, port, *args, **options: lookup(
        "10.0.0.7" if host == "login.corp.example" else host, port, *args, **options))
    code, said = scan(target.address, agent=agent, set_by=SetBy.FRONT_END)
    assert (code, target.hits) == (2, [])
    assert "login host login.corp.example is on this computer or an internal network" in said
    assert (JOB_SETTING in said) is not agent


@pytest.mark.slow
@pytest.mark.parametrize("allowed", [True, False])
def test_the_real_command_in_a_job(target, tmp_path, allowed):
    value = tmp_path / "value"
    value.write_text("a" * 64)
    value.chmod(0o600)
    environment = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "RAPTOR_DIR": str(_ROOT),
                   "RAPTOR_ORIGIN_VERIFY_FILE": str(value)}
    if allowed:
        environment[JOB_SETTING] = target.address
    done = subprocess.run(
        [sys.executable, str(_ROOT / "raptor.py"), "web", "--no-llm", "--rate-limit", "0", "--max-pages", "1",
         "--out", str(tmp_path / "out"), "--url", f"http://{target.address}"],
        env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, start_new_session=True)
    said = done.stdout + done.stderr
    assert done.returncode == (0 if allowed else 2), said[-3000:]
    assert (f"It is allowed by {JOB_SETTING}." in said) is allowed
    assert (f"{JOB_SETTING}={target.address}" in said) is not allowed
    assert ("a" * 64 in target.hits) is allowed
