"""OLLAMA_HOST is read the way Ollama reads it."""

import pytest

from core.config import RaptorConfig
from core.llm.detection import _host_is_local, _validate_ollama_url
from core.llm.egress import url_is_loopback


@pytest.mark.parametrize(("value", "url"), [
    ("localhost", "http://localhost:11434"),
    ("0.0.0.0", "http://0.0.0.0:11434"),
    (" 127.0.0.1/ ", "http://127.0.0.1:11434"),
    ("box.example/ollama", "http://box.example:11434/ollama"),
    ("127.0.0.1:8080", "http://127.0.0.1:8080"),
    ("localhost:8080/ollama", "http://localhost:8080/ollama"),
    # Every colon of an IPv6 address belongs to the address, not to a port.
    ("::1", "http://[::1]:11434"),
    ("[::1]", "http://[::1]:11434"),
    ("[::1]:8080", "http://[::1]:8080"),
    ("::", "http://[::]:11434"),
    ("fd00::5/ollama", "http://[fd00::5]:11434/ollama"),
    # A scheme brings its own port, in Ollama as well.
    ("http://localhost", "http://localhost"),
    ("https://box.example", "https://box.example"),
    ("http://[::1]:8080/", "http://[::1]:8080"),
])
def test_missing_port_is_ollamas_own(value, url):
    assert _validate_ollama_url(value) == url


@pytest.mark.parametrize("value", ["", "  ", "/"])
def test_empty_value_is_refused(value):
    with pytest.raises(ValueError, match="empty"):
        _validate_ollama_url(value)


@pytest.mark.parametrize("value", ["localhost", "0.0.0.0", "::1", "[::1]", "::", "[::]:11434"])
def test_value_without_a_port_stays_local_and_reaches_a_child(monkeypatch, value):
    monkeypatch.setenv("OLLAMA_HOST", value)
    child = RaptorConfig.get_llm_env()["OLLAMA_HOST"]
    assert child == value
    assert _host_is_local(_validate_ollama_url(child))
    assert url_is_loopback(_validate_ollama_url(child))  # Not through the model proxy.
