"""OpenAI's public endpoint uses the credential dispatcher in keyless workers."""

import pytest

from core.llm.config import ModelConfig
from core.llm.dispatcher import client as dispatcher_client
from core.llm.model_data import PROVIDER_ENDPOINTS
from core.llm.providers import OpenAICompatibleProvider


@pytest.mark.parametrize("api_base", [None, PROVIDER_ENDPOINTS["openai"],
                                           PROVIDER_ENDPOINTS["openai"] + "/"])
def test_public_openai_endpoint_uses_dispatcher(monkeypatch, api_base):
    openai = pytest.importorskip("openai")
    pytest.importorskip("instructor")
    routed = openai.OpenAI(api_key="inert")
    calls = []

    def route(*, timeout):
        calls.append(timeout)
        return routed

    monkeypatch.setenv("RAPTOR_LLM_SOCKET", "/tmp/unused-raptor-test.sock")
    monkeypatch.setattr(dispatcher_client, "make_openai_client", route)
    try:
        model = ModelConfig(provider="openai", model_name="gpt-5",
                            api_base=api_base, api_key=None)
        provider = OpenAICompatibleProvider(model)
        assert provider.client is routed
        assert calls == [model.timeout]
    finally:
        routed.close()
