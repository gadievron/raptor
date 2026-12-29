"""Tests cannot reach public model providers, and trying makes them fail."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing import provider_access_block as block
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]

_CASES = '''
import socket, threading
import pytest

def lookup():
    try:
        socket.getaddrinfo("api.anthropic.com", 443)
    except OSError:
        pass

def test_lookup():
    lookup()

def test_connect():
    with socket.socket() as client, pytest.raises(ConnectionError):
        client.connect(("api.openai.com", 443))

def test_thread():
    worker = threading.Thread(target=lookup)
    worker.start()
    worker.join()

@pytest.fixture
def late():
    yield
    lookup()

def test_teardown(late):
    pass

def test_sdk():
    httpx = pytest.importorskip("httpx")
    with pytest.raises(httpx.ConnectError):
        httpx.get("https://api.anthropic.com/v1/models", trust_env=False)

def test_loopback():
    with socket.create_server(("127.0.0.1", 0)) as server:
        socket.create_connection(server.getsockname()).close()
'''


def test_an_attempt_fails_the_test_that_made_it(tmp_path):
    (tmp_path / "test_cases.py").write_text(_CASES)
    with standalone_cli_env() as env:
        env.update(PYTHONPATH=str(_REPO))
        env.pop("RAPTOR_TEST_LIVE_LLM", None)
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "core.testing.provider_access_block",
             "-p", "no:cacheprovider", "-rA", "--rootdir", str(tmp_path), "-c", os.devnull,
             str(tmp_path / "test_cases.py")],
            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=60)
    assert done.returncode == 1, done.stdout + done.stderr
    for name in ("test_lookup", "test_connect", "test_thread"):
        assert f"FAILED test_cases.py::{name}" in done.stdout, done.stdout
    assert "ERROR test_cases.py::test_teardown" in done.stdout
    assert "PASSED test_cases.py::test_loopback" in done.stdout
    assert "FAILED test_cases.py::test_loopback" not in done.stdout
    assert "::test_lookup tried to contact a model provider: api.anthropic.com" in done.stdout


def test_the_block_is_on_in_this_session(pytestconfig):
    assert pytestconfig.pluginmanager.is_registered(block)
    assert block._installed or os.environ.get("RAPTOR_TEST_LIVE_LLM") == "1"


@pytest.mark.parametrize("host,expected", [
    ("api.anthropic.com", True), ("API.OpenAI.com.", True), (b"api.openai.com", True),
    ("bedrock-runtime.eu-west-1.amazonaws.com", True),
    ("us-central1-aiplatform.googleapis.com", True), ("example.openai.azure.com", True),
    ("127.0.0.1", False), ("localhost", False), ("example.com", False), (None, False),
])
def test_provider_names(host, expected):
    assert block.is_provider(host, block.provider_hosts()) is expected
