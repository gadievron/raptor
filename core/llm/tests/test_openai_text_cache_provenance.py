"""Authenticated text-cache replay retains actual serving identity."""
from dataclasses import replace
import json

import httpx
import pytest

from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tests.test_openai_responses import _response
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


@pytest.mark.parametrize("surface", ["chat_completions", "responses"])
@pytest.mark.parametrize("fallback", [False, True])
def test_original_text_cache_retains_serving_alias_and_snapshot(sdk_clients, surface, fallback):
    b = sdk_clients(enable_caching=True, model_name="gpt-4o", retries=1)
    primary = replace(b.provider.config, openai_api=surface)
    secondary = replace(primary, model_name="gpt-4o-mini")
    b.client.config.enable_fallback = fallback
    b.client.config.fallback_models = [secondary] if fallback else []
    served = secondary if fallback else primary
    snapshot = served.model_name + "-offline-snapshot"
    def respond(value):
        if surface == "responses":
            value = _response("captured")
        value["model"] = snapshot
        return value
    def fail_primary(request):
        if fallback and json.loads(request.content)["model"] == primary.model_name:
            raise httpx.ConnectError("offline primary unavailable", request=request)
    b.state["transform"] = respond
    b.state["handler"] = fail_primary
    try:
        first = b.client.generate("public serving identity", model_config=primary, timeout_retry_cap=0)
        assert first.model == served.model_name and first.resolved_model == snapshot
        pending = b.client.pending_usage_reservations
        before = len(b.state["requests"])
        assert before == (2 if fallback else 1)
        cached = b.client.generate("public serving identity", model_config=primary, timeout_retry_cap=0)
        assert cached.content == first.content and cached.cost == 0
        assert len(b.state["requests"]) == before
        assert cached.model == first.model and cached.provider == first.provider
        assert cached.resolved_model == snapshot
        assert b.client.pending_usage_reservations == pending
    finally:
        _close_alternates(b)
