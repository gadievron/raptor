"""A models.json key is used at the endpoint of its own entry."""

from __future__ import annotations

import dataclasses
import http.server
import json
import threading

import pytest

from core.llm import config, detection
from core.llm.entry_endpoint import (
    UnsupportedEndpointError, require_usable_endpoints,
)

_GATEWAY_KEY = "dummy-gateway-key"
_PUBLIC_KEY = "dummy-public-key"
_GATEWAY = "https://gateway.example/v1"


@pytest.fixture
def models(tmp_path, monkeypatch):
    """Write models.json; no other source of a model exists."""
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY",
                 "RAPTOR_LLM_SOCKET", "RAPTOR_LLM_TOKEN_FD", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
    for module in (config, detection):
        monkeypatch.setattr(module, "_get_available_ollama_models", list)
    monkeypatch.setattr(config, "_cached_thinking_model", None)
    monkeypatch.setattr(config, "_thinking_model_checked", False)
    monkeypatch.setattr(detection, "_cached_llm_availability", None)

    def write(*entries):
        path = tmp_path / "models.json"
        path.write_text(json.dumps({"models": list(entries)}))
        path.chmod(0o600)
        monkeypatch.setenv("RAPTOR_CONFIG", str(path))

    return write


def _entry(model, provider="openai", **fields):
    return {"provider": provider, "model": model, **fields}


# Selection -----------------------------------------------------------------

def _pairs(llm_config):
    found = [*llm_config._configured_models()]
    for role in ("consensus_models", "judge_models", "aggregate_models"):
        found.extend(getattr(llm_config, role, None) or [])
    return {(item.api_key, item.api_base) for item in found}


def _flags(**flags):
    from packages.llm_analysis.orchestrator import build_llm_config_from_flags
    return build_llm_config_from_flags(**flags)


def _pinned(name):
    from core.llm.client import _pinned_llm_config
    return _pinned_llm_config(name)


_OURS = (_GATEWAY_KEY, _GATEWAY)


@pytest.mark.parametrize("select", [
    pytest.param(config.LLMConfig, id="no-flags"),
    pytest.param(lambda: _flags(models=["gpt-5.4"]), id="model"),
    pytest.param(lambda: _flags(models=["gpt-5.4", "gpt-5.2"]), id="two-models"),
    pytest.param(lambda: _flags(consensus="gpt-5.4"), id="consensus"),
    pytest.param(lambda: _flags(judge="gpt-5.4"), id="judge"),
    pytest.param(lambda: _flags(consensus="gpt-5.4", aggregate="gpt-5.2"), id="aggregate"),
    pytest.param(lambda: _flags(exploit="gpt-5.4"), id="exploit"),
    pytest.param(lambda: _pinned("gpt-5.4"), id="pinned"),
    pytest.param(lambda: _pinned("gpt-5.4-mini"), id="pinned-sibling"),
])
def test_every_selection_keeps_key_and_endpoint_together(models, select):
    models(_entry("gpt-5.4", api_key=_GATEWAY_KEY, api_base=_GATEWAY),
           _entry("gpt-5.2", api_key=_PUBLIC_KEY))
    pairs = _pairs(select())
    assert _OURS in pairs
    assert pairs <= {_OURS, (_PUBLIC_KEY, "https://api.openai.com/v1")}


@pytest.mark.parametrize("entries, winner", [
    ([{"api_key": _PUBLIC_KEY}, {"api_key": _GATEWAY_KEY, "api_base": _GATEWAY}],
     (_PUBLIC_KEY, "https://api.openai.com/v1")),
    ([{"api_key": _GATEWAY_KEY, "api_base": _GATEWAY}, {"api_key": _PUBLIC_KEY}], _OURS),
    # The first one cannot authenticate, so the next one is used, complete.
    ([{"api_base": "https://other.example/v1"}, {"api_key": _GATEWAY_KEY, "api_base": _GATEWAY}],
     _OURS),
    ([{}, {"api_key": _GATEWAY_KEY, "api_base": _GATEWAY}], _OURS),
], ids=["public-first", "gateway-first", "keyless-gateway-first", "keyless-public-first"])
def test_the_first_usable_entry_wins(models, entries, winner):
    models(*(_entry("gpt-5.4", **fields) for fields in entries))
    primary = _flags(models=["gpt-5.4"]).primary_model
    assert (primary.api_key, primary.api_base) == winner


def test_endpoint_without_a_key_is_treated_as_in_an_ordinary_run(models, monkeypatch):
    models(_entry("gpt-5.4", api_base=_GATEWAY))
    assert _flags(models=["gpt-5.4"]) is None  # No key anywhere.
    monkeypatch.setenv("OPENAI_API_KEY", _PUBLIC_KEY)
    ordinary = config.LLMConfig().primary_model
    selected = _flags(models=["gpt-5.4"]).primary_model
    for item in (ordinary, selected):
        assert (item.api_key, item.api_base) == (_PUBLIC_KEY, _GATEWAY)


def test_model_name_of_no_known_family_uses_its_entry(models):
    models(_entry("acme-large", provider="mistral", api_key=_GATEWAY_KEY))
    primary = _flags(models=["acme-large"]).primary_model
    assert (primary.provider, primary.api_base) == ("mistral", "https://api.mistral.ai/v1")


def test_key_without_an_endpoint_goes_to_its_own_provider():
    pytest.importorskip("openai")
    from core.llm.providers import create_provider
    client = create_provider(config.ModelConfig(
        provider="mistral", model_name="mistral-small-latest", api_key=_PUBLIC_KEY)).client
    assert str(client.base_url).rstrip("/") == "https://api.mistral.ai/v1"


# Traffic -------------------------------------------------------------------

@pytest.fixture
def servers():
    """Local stand-ins for a gateway and for the provider; they record keys."""
    seen: dict[str, list[str]] = {"gateway": [], "public": []}
    running = []

    def start(name):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.do_POST()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                seen[name].append(self.headers.get("Authorization", "").removeprefix("Bearer "))
                body = json.dumps({
                    "id": "x", "object": "chat.completion", "created": 1, "model": "gpt-5.4",
                    "choices": [{"index": 0, "finish_reason": "stop",
                                 "message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }).encode()
                self.send_response(404 if "/v1/v1/" in self.path else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        running.append((server, thread))
        return f"http://127.0.0.1:{server.server_address[1]}"

    try:
        yield start("gateway"), start("public"), seen
    finally:
        for server, thread in running:
            server.shutdown()
            server.server_close()
            thread.join(5)


@pytest.fixture
def dispatcher(servers, monkeypatch):
    """Start the real dispatcher; its OpenAI route leads to the stand-in."""
    from core.llm.dispatcher import client
    from core.llm.dispatcher.auth import CredentialStore, seed_from_config
    from core.llm.dispatcher.server import LLMDispatcher
    from core.llm.model_data import PROVIDER_ENDPOINTS
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setitem(PROVIDER_ENDPOINTS, "openai", servers[1] + "/v1")
    monkeypatch.setattr(client, "_cached_token", None)
    started = []

    def start():
        store = CredentialStore()
        seed_from_config(store)
        running = LLMDispatcher(run_id="entry-endpoint", creds=store, token_budget=20)
        started.append(running)
        running._rules["openai"] = dataclasses.replace(
            running._rules["openai"], upstream_base_url=servers[1])
        socket_path, token = running.allocate_worker(label="test")
        monkeypatch.setenv("RAPTOR_LLM_SOCKET", socket_path)
        monkeypatch.setenv("RAPTOR_LLM_TOKEN_FD", str(token))

    yield start
    for running in started:
        running.shutdown()


def _ask(model_config):
    from core.llm.providers import create_provider
    return create_provider(model_config).generate("hello").content


@pytest.mark.linux_native
@pytest.mark.parametrize("gateway_first", [True, False])
def test_each_key_reaches_only_its_own_server(models, servers, dispatcher, gateway_first):
    pytest.importorskip("openai")
    entries = [_entry("gpt-5.4", api_key=_GATEWAY_KEY, api_base=servers[0] + "/v1"),
               _entry("gpt-5.2", api_key=_PUBLIC_KEY)]
    models(*(entries if gateway_first else reversed(entries)))
    dispatcher()
    assert _ask(_flags(models=["gpt-5.4"]).primary_model) == "ok"
    assert servers[2] == {"gateway": [_GATEWAY_KEY], "public": []}
    assert _ask(_flags(models=["gpt-5.2"]).primary_model) == "ok"
    # A model without an entry uses the dispatcher and the provider's own key.
    assert _ask(config.ModelConfig(provider="openai", model_name="gpt-5.1")) == "ok"
    assert servers[2] == {"gateway": [_GATEWAY_KEY], "public": [_PUBLIC_KEY] * 2}


@pytest.mark.linux_native
def test_gateway_key_is_not_the_providers_key(models, servers, dispatcher):
    pytest.importorskip("openai")
    models(_entry("gpt-5.4", api_key=_GATEWAY_KEY, api_base=servers[0] + "/v1"))
    dispatcher()
    with pytest.raises(Exception, match="503|not configured"):
        _ask(config.ModelConfig(provider="openai", model_name="gpt-5.1"))
    assert servers[2] == {"gateway": [], "public": []}
    assert _ask(config.LLMConfig().primary_model) == "ok"
    assert servers[2] == {"gateway": [_GATEWAY_KEY], "public": []}


@pytest.mark.parametrize("provider", ["openai", "mistral"])
def test_startup_checks_a_key_at_its_own_endpoint(models, servers, monkeypatch, provider):
    pytest.importorskip("requests")
    from core.startup import init
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    models(_entry("m", provider=provider, api_key=_GATEWAY_KEY, api_base=servers[0] + "/v1"))
    _, warnings = init.check_llm()
    assert servers[2]["gateway"] == [_GATEWAY_KEY] and warnings == []


def test_startup_does_not_send_a_gemini_gateway_key_to_google(monkeypatch):
    requests = pytest.importorskip("requests")
    from core.startup import init
    monkeypatch.setattr(requests.Session, "get", lambda *_, **__: pytest.fail("request"))
    assert init._test_key("gemini", _GATEWAY_KEY, _GATEWAY)


@pytest.mark.parametrize("provider, api_base", [
    ("Mistral", "https://api.mistral.ai/v1"), ("acme", None)])
def test_a_key_never_goes_to_openai_for_another_provider(monkeypatch, provider, api_base):
    pytest.importorskip("openai")
    from core.llm.providers import create_provider
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    entry = config.ModelConfig(provider=provider, model_name="m", api_key=_PUBLIC_KEY)
    if api_base:
        assert str(create_provider(entry).client.base_url).rstrip("/") == api_base
    else:
        with pytest.raises(ValueError, match="'acme'.*api_base") as caught:
            create_provider(entry)
        assert _PUBLIC_KEY not in str(caught.value)


def test_without_the_anthropic_sdk_a_gateway_keeps_its_key(monkeypatch):
    pytest.importorskip("openai")
    from core.llm import providers
    real = providers._provider_sdk_available
    monkeypatch.setattr(providers, "_provider_sdk_available",
                        lambda name: name != "ANTHROPIC_SDK_AVAILABLE" and real(name))
    client = providers.create_provider(config.ModelConfig(
        provider="anthropic", model_name="claude-opus-4-6",
        api_key=_GATEWAY_KEY, api_base=_GATEWAY)).client
    assert str(client.base_url).rstrip("/") == _GATEWAY


# Providers that do not use an endpoint --------------------------------------

@pytest.mark.parametrize("entry, remedy", [
    (_entry("claude-opus-4-6", "anthropic"), '"provider": "openai"'),
    ({"model": "claude-opus-4-6"}, '"provider": "openai"'),
    (_entry("gemini-2.5-pro", "gemini"), '"provider": "openai"'),
    (_entry("anthropic.claude-opus-4-6", "bedrock"), "AWS_ENDPOINT_URL_BEDROCK"),
])
@pytest.mark.parametrize("use", ["read", "select", "startup"])
def test_unused_endpoint_stops_before_any_request(models, monkeypatch, entry, remedy, use):
    from core.startup import init
    from core.llm import model_resolution
    monkeypatch.setitem(detection._SDK_AVAILABILITY, "GENAI_SDK_AVAILABLE", True)
    monkeypatch.setattr(model_resolution, "_fetch_inventory", lambda *_: pytest.fail("request"))
    monkeypatch.setattr(init, "_test_key", lambda *_: pytest.fail("request"))
    models(_entry("gpt-5.4", api_key=_PUBLIC_KEY),
           {**entry, "api_key": _GATEWAY_KEY, "api_base": f"https://{_GATEWAY_KEY}.example"})
    if use == "startup":
        lines, (message,) = init.check_llm()
        assert "models.json" in lines[0]
    else:
        with pytest.raises(UnsupportedEndpointError) as caught:
            detection._read_config_models() if use == "read" else _flags(models=["gpt-5.4"])
        message = str(caught.value)
    provider = entry.get("provider", "anthropic")
    assert "entry 2" in message and provider in message and remedy in message
    assert _GATEWAY_KEY not in message


def test_usable_endpoints_are_accepted(monkeypatch):
    monkeypatch.setitem(detection._SDK_AVAILABILITY, "GENAI_SDK_AVAILABLE", False)
    require_usable_endpoints([
        "not an entry", _entry("m", api_base=_GATEWAY), _entry("m", "mistral", api_base=_GATEWAY),
        _entry("m", "anthropic", api_base="https://api.anthropic.com/v1"),
        _entry("m", "gemini", api_base=_GATEWAY),  # Used, as google-genai is missing.
        {"api_base": _GATEWAY, "provider": 3}])


def test_sca_says_why_it_has_no_model(models, caplog):
    from packages.sca.llm import get_llm_client
    models(_entry("claude-opus-4-6", "anthropic", api_key=_GATEWAY_KEY, api_base=_GATEWAY))
    with caplog.at_level("DEBUG"):
        assert get_llm_client() is None
    (record,) = [item for item in caplog.records if item.name == "packages.sca.llm"]
    assert record.levelname == "WARNING" and not record.exc_info
    assert "entry 1" in record.getMessage() and _GATEWAY_KEY not in caplog.text
