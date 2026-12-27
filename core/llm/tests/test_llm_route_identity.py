"""Original SDK route and cache identity across same-model configurations."""
from dataclasses import replace
import json

import pytest

pytest.importorskip("openai")

from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")
SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]}


def _close_alternates(bundle):
    for provider in bundle.client.providers.values():
        if provider is not bundle.provider:
            provider.client.close()


def test_original_provider_does_not_reuse_same_model_other_endpoint(sdk_clients):
    b = sdk_clients()
    alternate = replace(b.provider.config, api_base="https://alternate.invalid/v1", api_key="other-inert")
    try:
        provider = b.client._get_provider(alternate)
        assert provider is not b.provider
        b.client.generate("Exact selected endpoint", model_config=alternate)
        request, = b.state["requests"]
        assert request.url.host == "alternate.invalid"
        assert request.headers["authorization"] == "Bearer other-inert"
    finally:
        _close_alternates(b)


def test_identical_model_settings_still_share_original_provider(sdk_clients):
    b = sdk_clients()
    assert b.client._get_provider(replace(b.provider.config)) is b.provider
    assert b.state["requests"] == []


@pytest.mark.parametrize("structured", [False, True], ids=["text", "structured"])
def test_original_response_cache_separates_same_model_endpoints(sdk_clients, structured):
    b = sdk_clients(enable_caching=True)
    def respond(payload):
        host = b.state["requests"][-1].url.host
        message = payload["choices"][0]["message"]
        text = json.dumps({"answer": host})
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = text
        else:
            message["content"] = text
        return payload
    b.state["transform"] = respond
    alternate = replace(b.provider.config, api_base="https://alternate.invalid/v1", api_key="other-inert")
    def generate(config):
        if structured:
            return b.client.generate_structured("Same cache input", SCHEMA, model_config=config).result["answer"]
        return json.loads(b.client.generate("Same cache input", model_config=config).content)["answer"]
    try:
        assert generate(b.provider.config) == "scripted.invalid"
        assert generate(alternate) == "alternate.invalid"
        assert len(b.state["requests"]) == 2
        assert generate(alternate) == "alternate.invalid"
        assert len(b.state["requests"]) == 2
    finally:
        _close_alternates(b)
