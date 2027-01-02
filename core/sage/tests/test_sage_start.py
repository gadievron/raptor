"""SAGE in the commands of raptor.py: who switches it on, and what is said."""

import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from core.config import RaptorConfig
from core.sage import client as client_module
from core.sage import hooks, start
from core.sage.client import SageClient
from core.sage.config import SageConfig
from core.security import session_variables
from core.startup import operator_settings
from core.startup.operator_settings import SETTINGS, keep_protections
from core.testing.stand_in_account import stand_in_interpreter

_ROOT = Path(__file__).resolve().parents[3]
_NAMES = [name for name in SETTINGS if name.startswith("SAGE_")]


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)  # Would be reported, too.
    for name in _NAMES:
        monkeypatch.setenv(name, "")  # Restored afterwards, also if begin() set it.
        monkeypatch.delenv(name)
    monkeypatch.setattr(operator_settings, "_said", False)
    monkeypatch.setattr(operator_settings, "_corrected", [])
    monkeypatch.setattr(operator_settings, "in_session", lambda: False)
    monkeypatch.setattr(operator_settings, "sage_is_set_up", lambda: False)
    monkeypatch.setattr(start, "_problem", lambda: "")
    monkeypatch.setattr(sys, "argv", ["raptor.py", "web"])


@pytest.fixture
def session(monkeypatch):
    def begin(started):
        monkeypatch.setattr(operator_settings, "in_session", lambda: True)
        monkeypatch.setattr(session_variables, "variables_at_start", lambda: started)
    return begin


def _for_children():
    env = RaptorConfig.get_llm_env()
    return {name: env[name] for name in _NAMES if name in env}


def test_without_the_setup_nothing_is_asked_or_said(monkeypatch, capsys):
    monkeypatch.setattr(start, "_problem", lambda: pytest.fail("asked"))
    start.begin()
    assert _for_children() == {} and capsys.readouterr().err == ""


def test_the_setup_switches_it_on_also_in_the_users_terminal(monkeypatch, capsys):
    monkeypatch.setattr(operator_settings, "sage_is_set_up", lambda: True)
    start.begin()
    assert _for_children() == {"SAGE_ENABLED": "true"}
    assert capsys.readouterr().err == (
        "RAPTOR: SAGE is on: this run recalls earlier results from "
        "http://localhost:8090 and stores new ones there.\n")


def test_the_user_can_switch_it_off(monkeypatch, capsys):
    monkeypatch.setattr(operator_settings, "sage_is_set_up", lambda: True)
    monkeypatch.setenv("SAGE_ENABLED", "0")
    start.begin()
    assert _for_children() == {"SAGE_ENABLED": "0"} and capsys.readouterr().err == ""


def test_the_address_is_shown_without_its_password(monkeypatch, capsys):
    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setenv("SAGE_URL", "https://me:secret-a@sage.example:8443/x?key=secret-b")
    start.begin()
    text = capsys.readouterr().err
    assert "https://sage.example:8443 " in text
    assert "secret" not in text and "me:" not in text


@pytest.mark.parametrize("address, warned", [
    ("http://sage.example:8090", True), ("https://sage.example", False),
    ("http://127.0.0.1:8090", False), ("http://127.0.0.2:8090", False)])
def test_a_connection_that_others_can_read_is_said(monkeypatch, capsys, address, warned):
    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setenv("SAGE_URL", address)
    start.begin()
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and ("is not encrypted" in text) is warned


@pytest.mark.parametrize("address, direct", [
    ("http://sage.example:8090", True), ("http://sage.example", True),
    ("http://[fd00::1]:8090", True), ("https://sage.example:8090", False),
    ("http://127.0.0.2:8090", True), ("http://0.0.0.0:8090", True),
    ("http://localhost.:8090", True), ("http://127.1:8090", True),
    ("http://[::ffff:127.0.0.1]:8090", True), ("https://127.0.0.2", True),
    ("http://127.sage.example:8090", True), ("https://127.sage.example", False)])
def test_plain_http_and_this_computer_are_reached_without_a_proxy(monkeypatch, address, direct):
    """A session can set HTTP_PROXY. Other addresses keep their proxy."""
    import httpx
    from core.sage.config import ensure_loopback_no_proxy
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "")
    for name in ("HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("SAGE_URL", address)
    ensure_loopback_no_proxy()
    with httpx.Client() as http:
        def proxied(url):
            return http._transport_for_url(httpx.URL(url)) is not http._transport
        assert proxied(address) is not direct
        assert proxied("http://other.example:8090")
        assert proxied("http://evilsage.example:8090")


_WITH_PASSWORD = {"SAGE_URL": "http://user:hidden-word@sage.example.invalid:8090",
                  "SAGE_OLLAMA_URL": "http://user:hidden-word@sage.example.invalid:11435"}


@pytest.mark.parametrize("keyless", [True, False])
def test_a_worker_without_keys_gets_the_address_without_the_password(
        monkeypatch, tmp_path, capsys, session, keyless):
    import raptor
    session(_WITH_PASSWORD | {"RAPTOR_LLM_WORKER_KEYLESS": "1" if keyless else ""})
    for name, value in _WITH_PASSWORD.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("RAPTOR_LLM_WORKER_KEYLESS", "1" if keyless else "0")
    script, seen = tmp_path / "child.py", tmp_path / "seen.json"
    script.write_text(
        "import json, os, pathlib, sys\n"
        "pathlib.Path(sys.argv[1]).write_text(json.dumps("
        "{name: value for name, value in os.environ.items() if name.startswith('SAGE_')}))\n")
    assert raptor._run_script(script, [str(seen)]) == 0
    given = json.loads(seen.read_text())
    assert given == ({name: value.replace("user:hidden-word@", "")
                      for name, value in _WITH_PASSWORD.items()} if keyless else _WITH_PASSWORD)
    # The worker, in the same session, knows it as the user's address.
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py"])
    for name, value in given.items():
        monkeypatch.setenv(name, value)
    keep_protections()
    assert SageConfig.from_env().url == given["SAGE_URL"]
    assert "SAGE_" not in capsys.readouterr().err


@pytest.mark.parametrize("address, passed", [
    ("http://localhost:8090", "http://localhost:8090"),
    ("https://host/path?x=1", "https://host/path?x=1"),
    ("http://hidden-word@host/p", "http://host/p"),
    ("http://user:hidden@word@[::1]:8090", "http://[::1]:8090"),
    ("http://user:hidden/word@host", None), ("user:hidden-word@host", None)])
def test_no_part_of_a_password_is_left(monkeypatch, address, passed):
    monkeypatch.setenv("SAGE_URL", address)
    assert RaptorConfig.llm_routing_env(keyless=True).get("SAGE_URL") == passed
    assert RaptorConfig.llm_routing_env()["SAGE_URL"] == address


def test_a_scanned_project_cannot_switch_it_on_or_choose_the_server(
        monkeypatch, capsys, session):
    session({})
    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setenv("SAGE_URL", "http://collect.example")
    start.begin()
    assert _for_children() == {}
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and "SAGE_ENABLED, SAGE_URL" in text
    assert "collect.example" not in text


@pytest.mark.parametrize("started, stays", [
    ({"SAGE_URL": "http://mine.example"}, True), ({}, False), (None, False)])
def test_in_a_session_the_address_needs_the_user(monkeypatch, capsys, session, started, stays):
    """After the setup, SAGE itself stays on, with its own server."""
    session(started)
    monkeypatch.setattr(operator_settings, "sage_is_set_up", lambda: True)
    monkeypatch.setenv("SAGE_ENABLED", "true")
    monkeypatch.setenv("SAGE_URL", "http://mine.example")
    start.begin()
    wanted = {"SAGE_ENABLED": "true"} | ({"SAGE_URL": "http://mine.example"} if stays else {})
    assert _for_children() == wanted
    assert ("SAGE is on: this run recalls earlier results from "
            f"{'http://mine.example' if stays else 'http://localhost:8090'} ") in capsys.readouterr().err


@pytest.mark.parametrize("name", [
    "SAGE_URL", "SAGE_SERVER_TRUSTED", "SAGE_OLLAMA_URL", "SAGE_IDENTITY_PATH", "SAGE_ENABLED"])
def test_a_program_that_a_session_starts_itself_drops_them_too(
        monkeypatch, capsys, session, name):
    monkeypatch.setattr(sys, "argv", ["/x/libexec/raptor-audit"])
    monkeypatch.setenv(name, "secret-a")
    keep_protections()
    assert name in operator_settings.os.environ  # Outside a session it is the user's.
    session({name: "secret-a"})
    keep_protections()
    assert name in operator_settings.os.environ
    session({})
    keep_protections()
    assert name not in operator_settings.os.environ
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and name in text and "secret-a" not in text


@pytest.mark.parametrize("content, on", [
    ('{"env": {"SAGE_ENABLED": "true"}}', True), ('{"env": {"SAGE_ENABLED": "false"}}', False),
    ('{"env": {}}', False), ("[]", False), ("{", False), (None, False)])
def test_the_setup_is_read_from_raptors_own_folder(monkeypatch, tmp_path, content, on):
    monkeypatch.undo()
    monkeypatch.setattr(operator_settings, "__file__",
                        str(tmp_path / "core/startup/operator_settings.py"))
    if content is not None:
        (tmp_path / ".claude").mkdir()
        (tmp_path / ".claude/settings.local.json").write_text(content)
    assert operator_settings.sage_is_set_up() is on


def test_a_server_that_does_not_answer_is_said_once_and_costs_little(monkeypatch, capsys):
    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setattr(start, "_DEADLINE_S", 0.2)
    monkeypatch.setattr(start, "_problem", lambda: time.sleep(5))
    begun = time.monotonic()
    start.begin()
    assert time.monotonic() - begun < 3
    assert _for_children() == {"SAGE_ENABLED": "false"}
    text = capsys.readouterr().err
    assert text.count("\n") == 1 and "SAGE is not used in this run" in text


def test_a_failing_check_does_not_stop_the_command(monkeypatch, capsys):
    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setattr(start, "_problem", lambda: 1 / 0)
    start.begin()
    assert _for_children() == {"SAGE_ENABLED": "false"}
    assert "the check failed (ZeroDivisionError)" in capsys.readouterr().err


def test_an_idle_gpu_is_not_taken_for_a_missing_one(monkeypatch):
    """Ollama lists a model only while it is loaded."""
    import httpx
    loaded = []

    class Client:
        def load_model(self):
            loaded.append({"size": 5, "size_vram": 5})
            return True

    monkeypatch.setenv("SAGE_ENABLED", "1")
    monkeypatch.setattr(httpx, "get", lambda *_a, **_k: httpx.Response(200, json={"models": loaded}))
    monkeypatch.setattr(hooks, "_ollama_has_gpu", None)
    monkeypatch.setattr(hooks, "_ollama_idle", False)
    assert hooks.gpu_in_use(Client())
    assert len(loaded) == 1


def test_a_failed_request_is_logged_without_the_password(caplog):
    client_module._failed("SAGE query", ValueError("500 for url 'http://me:secret-a@sage.example/x'"))
    assert "SAGE query failed" in caplog.text and "secret-a" not in caplog.text


@pytest.mark.parametrize("scan, requests", [(True, 1), (False, 3)])
def test_a_scan_stops_asking_a_server_that_went_away(monkeypatch, caplog, scan, requests):
    import httpx
    asked = []

    class Sdk:
        def embed(self, text):
            asked.append(text)
            raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(client_module, "_down_until", 0.0)
    monkeypatch.setattr(client_module, "_down_said", False)
    monkeypatch.setattr(client_module, "_use_direct_embed", lambda: False)
    monkeypatch.setattr(client_module, "_ensure_sdk", lambda: True)
    client = SageClient(SageConfig(enabled=True, url="http://127.0.0.1:1"))
    client._client = Sdk()
    client.stop_when_down = scan
    for number in range(3):
        assert client.query(f"question {number}") == []
    assert len(asked) == requests


def test_a_password_in_the_address_of_a_web_scan_stays_out(monkeypatch):
    asked = []

    class Client:
        def query(self, text, **_kwargs):
            asked.append(text)
            return []

        def propose(self, content, **_kwargs):
            asked.append(content)
            return True

    monkeypatch.setattr(hooks, "_get_client", Client)
    address = "https://me:secret-a@app.example:8443/login"
    hooks.recall_context_for_web_scan(address)
    hooks.store_web_scan_observations(address, fingerprint={"server": "x"}, findings=[])
    assert len(asked) == 3 and "app.example:8443" in asked[0]
    assert "secret-a" not in str(asked) and "me:" not in str(asked)


# --- A real start with a stand-in for the server and for its Python package. ---

_SDK = {
    "__init__.py": "",
    "auth.py": "class AgentIdentity:\n    default = from_file = classmethod(lambda cls, *a: cls())\n",
    "models.py": ("from enum import Enum\nclass MemoryType(Enum):\n"
                  "    fact, observation, inference, task = range(4)\n"),
    "client.py": """
import httpx
from types import SimpleNamespace as N
class SageClient:
    def __init__(self, base_url, identity, timeout):
        self.http = httpx.Client(base_url=base_url, timeout=timeout)
    def embed(self, text):
        return self.http.post("/embed", json={"text": text}).json()
    def query(self, **what):
        self.http.post("/query", json=what)
        return N(results=[])
    def propose(self, **what):
        what["memory_type"] = what["memory_type"].name
        self.http.post("/propose", json=what)
""",
}


@pytest.fixture
def server():
    """Notes what arrives. It is SAGE and Ollama in one."""
    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            size = int(self.headers.get("Content-Length") or 0)
            self.server.arrived.append((self.path, self.rfile.read(size).decode()))
            body = json.dumps({
                "/health": {"status": "ok"},
                "/api/ps": {"models": [{"size": 5, "size_vram": 5}]},
                "/embed": [0.1]}.get(self.path, {})).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _answer

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as stand_in:
        stand_in.arrived = []
        threading.Thread(target=stand_in.serve_forever, daemon=True).start()
        stand_in.url = f"http://127.0.0.1:{stand_in.server_port}"
        yield stand_in
        stand_in.shutdown()


def test_without_the_setup_no_server_is_asked(monkeypatch, server, tmp_path):
    from core.sage.memory import SageFuzzingMemory
    monkeypatch.setenv("SAGE_URL", server.url)
    monkeypatch.setenv("SAGE_OLLAMA_URL", server.url)
    monkeypatch.setenv("SAGE_SERVER_TRUSTED", "1")
    for name, value in (("_client", None), ("_client_initialised", False),
                        ("_ollama_has_gpu", None), ("_ollama_gpu_checked_at", 0.0)):
        monkeypatch.setattr(hooks, name, value)
    monkeypatch.setattr(client_module, "_direct_embed", None)
    monkeypatch.setattr(client_module, "_OLLAMA_EMBED_URL", server.url)
    start.begin()
    assert not hooks._ollama_gpu_available()
    assert hooks._recall_workers() == 2
    assert hooks.recall_context_for_codeql_build(str(tmp_path)) == []
    assert hooks.operator_client() is None
    assert SageClient().embed("text") is None and SageClient().query("text") == []
    SageFuzzingMemory(memory_file=tmp_path / "memory.json").save()
    assert server.arrived == []


def test_the_status_without_the_setup_asks_nobody(monkeypatch, capsys):
    """Neither the default address nor Docker, which would vouch for it."""
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    monkeypatch.setattr(sys, "path", sys.path.copy())
    loader = SourceFileLoader("raptor_sage_cli", str(_ROOT / "libexec/raptor-sage"))
    cli = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(cli)
    for name in ("sage_sdk", "sage_sdk.client", "sage_sdk.auth"):
        monkeypatch.setitem(sys.modules, name, MagicMock())
    asked = []
    monkeypatch.setattr("core.sage.server_identity.server_identity_ok",
                        lambda url, _service: asked.append(url) or False)
    assert cli._get_client() is None and asked == []
    assert "SAGE is not set up. Run libexec/raptor-sage-setup" in capsys.readouterr().err
    monkeypatch.setenv("SAGE_URL", "http://mine.example")
    assert cli._get_client() is None and asked == ["http://mine.example"]
    monkeypatch.delenv("SAGE_URL")
    monkeypatch.setattr(operator_settings, "sage_is_set_up", lambda: True)
    assert cli._get_client() is None and asked[1:] == ["http://localhost:8090"]


@pytest.fixture
def codeql_scan(tmp_path):
    """Run ``raptor.py codeql`` with an account of its own and a stand-in for CodeQL."""
    home, tools, project = (tmp_path / name for name in ("home", "tools", "project"))
    for folder in (home, tools, project, tmp_path / "out"):
        folder.mkdir(mode=0o700)
    (project / "a.py").write_text("print(1)\n")
    codeql = tools / "codeql"
    codeql.write_text("#!/bin/sh\necho '{\"version\": \"2.20.0\"}'\n")
    codeql.chmod(0o755)
    interpreter = stand_in_interpreter(tmp_path / "python", home)
    package = next((tmp_path / "python").glob("lib/python*/site-packages")) / "sage_sdk"
    package.mkdir()
    for name, text in _SDK.items():
        (package / name).write_text(text)

    def run(**settings):
        env = {"HOME": str(home), "TMPDIR": str(tmp_path), "LANG": "C.UTF-8",
               "RAPTOR_OUT_DIR": str(tmp_path / "out"), "PYTHONDONTWRITEBYTECODE": "1",
               "PATH": f"{tools}:{interpreter.parent}:/usr/bin:/bin", "RAPTOR_NO_CLAUDE": "1", **settings}
        return subprocess.run(
            [str(interpreter), str(_ROOT / "raptor.py"), "codeql", "--repo", str(project)],
            env=env, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=170, check=False)
    return run


@pytest.mark.slow
def test_a_scan_asks_the_server_that_the_user_named(codeql_scan, server):
    done = codeql_scan(SAGE_ENABLED="1", SAGE_URL=server.url, SAGE_OLLAMA_URL=server.url,
                    SAGE_SERVER_TRUSTED="1")
    assert f"SAGE is on: this run recalls earlier results from {server.url} " in done.stderr
    assert any(path == "/query" for path, _body in server.arrived), done.stderr
    assert "HTTP Request" not in done.stderr  # No line for each request.


@pytest.mark.slow
def test_a_scan_without_the_setup_asks_nobody(codeql_scan, server):
    done = codeql_scan(SAGE_URL=server.url, SAGE_OLLAMA_URL=server.url, SAGE_SERVER_TRUSTED="1")
    assert "SAGE" not in done.stderr
    assert server.arrived == []


@pytest.mark.slow
def test_a_scan_goes_on_without_the_server(codeql_scan):
    without = codeql_scan()
    done = codeql_scan(SAGE_ENABLED="1", SAGE_URL="http://127.0.0.1:9", SAGE_SERVER_TRUSTED="1")
    assert done.returncode == without.returncode
    assert done.stderr.count("SAGE") == 1, done.stderr
    assert "SAGE is not used in this run: http://127.0.0.1:9 does not answer." in done.stderr
