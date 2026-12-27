"""Dispatcher availability agrees with public endpoint routing, offline."""

from types import SimpleNamespace

import pytest

from core.llm import config as llm_config
from core.llm.config import ModelConfig
from core.llm.model_data import PROVIDER_ENDPOINTS

PUBLIC = PROVIDER_ENDPOINTS['openai']
CUSTOM = 'https://gateway.example.invalid/v1'


def _session(monkeypatch, socket, token):
    for name in ('RAPTOR_LLM_SOCKET', 'RAPTOR_LLM_TOKEN_FD'):
        monkeypatch.delenv(name, raising=False)
    if socket:
        monkeypatch.setenv('RAPTOR_LLM_SOCKET', '/tmp/inert-dispatcher.sock')
    if token:
        monkeypatch.setenv('RAPTOR_LLM_TOKEN_FD', '7')


@pytest.mark.parametrize('socket,token', [(False, False), (False, True), (True, False), (True, True)])
@pytest.mark.parametrize('base', [None, PUBLIC, PUBLIC + '/', CUSTOM])
@pytest.mark.parametrize('key', [None, 'inert-explicit-key'])
def test_auth_requires_a_usable_route(monkeypatch, socket, token, base, key):
    _session(monkeypatch, socket, token)
    model = ModelConfig(provider='openai', model_name='gpt-5.4', api_base=base, api_key=key)
    expected = bool(key) or (socket and token and base != CUSTOM)
    assert llm_config._entry_auth_resolvable(model) is expected


@pytest.mark.parametrize('provider', ['anthropic', 'gemini'])
@pytest.mark.parametrize('socket,token', [(False, False), (False, True), (True, False), (True, True)])
def test_other_native_provider_availability_is_preserved(monkeypatch, provider, socket, token):
    _session(monkeypatch, socket, token)
    model = ModelConfig(provider=provider, model_name='inert-model')
    assert llm_config._entry_auth_resolvable(model) is (socket and token)


@pytest.mark.parametrize('custom_key', [None, 'inert-explicit-key'])
def test_fallback_selection_excludes_uncredentialed_custom_gateway(monkeypatch, custom_key):
    _session(monkeypatch, True, True)
    for name in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'MISTRAL_API_KEY'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm_config, 'detect_llm_availability',
                        lambda: SimpleNamespace(external_llm=True))
    monkeypatch.setattr(llm_config, '_get_available_ollama_models', lambda: [])
    monkeypatch.setattr(llm_config, '_get_default_primary_model', lambda: None)
    monkeypatch.setattr(llm_config, '_get_configured_models', lambda: [
        {'provider': 'openai', 'model': 'gpt-5.4', 'api_base': PUBLIC},
        {'provider': 'openai', 'model': 'custom-model', 'api_base': CUSTOM, 'api_key': custom_key},
    ])
    models = llm_config._get_default_fallback_models()
    assert [(model.model_name, model.api_base) for model in models] == (
        [('gpt-5.4', PUBLIC), ('custom-model', CUSTOM)] if custom_key else [('gpt-5.4', PUBLIC)])


@pytest.mark.parametrize('base,key,dispatched', [
    (None, None, True), (PUBLIC, None, True), (PUBLIC + '/', None, True),
    (CUSTOM, None, False), (PUBLIC, 'inert-key', False),
    (CUSTOM, 'inert-key', False), (None, 'inert-key', True),
])
@pytest.mark.parametrize('socket', [False, True])
def test_actual_provider_constructor_preserves_transport(monkeypatch, base, key, dispatched, socket):
    import httpx
    import openai
    from core.llm import http_pool, providers
    from core.llm.dispatcher import client as dispatcher_client

    # The SDK reads this when no base is given; the LLM tripwire sets it.
    monkeypatch.delenv('OPENAI_BASE_URL', raising=False)
    _session(monkeypatch, socket, True)
    def no_send(request):
        raise AssertionError('This constructor control must not send requests')
    calls = []
    direct_http = httpx.Client(transport=httpx.MockTransport(no_send), trust_env=False)
    routed_http = httpx.Client(transport=httpx.MockTransport(no_send), trust_env=False)
    routed = openai.OpenAI(api_key='inert-routed', http_client=routed_http)
    def route(*, timeout):
        calls.append(timeout)
        return routed
    monkeypatch.setattr(dispatcher_client, 'make_openai_client', route)
    monkeypatch.setattr(http_pool, 'sdk_http_client', lambda *args, **kwargs: direct_http)
    model = ModelConfig(provider='openai', model_name='gpt-5.4', api_base=base, api_key=key)
    client = None
    try:
        client = providers.OpenAICompatibleProvider(model).client
        if socket and dispatched:
            assert client is routed
            assert calls == [model.timeout]
        else:
            assert client is not routed
            assert calls == []
            assert str(client.base_url).rstrip('/') == (base or PUBLIC).rstrip('/')
            assert client.api_key == (key or 'unused')
    finally:
        if client is not None and client is not routed:
            client.close()
        routed.close()
        direct_http.close()
        routed_http.close()
