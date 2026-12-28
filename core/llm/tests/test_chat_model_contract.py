"""Original SDK controls for chat model contract."""
from dataclasses import replace
import json
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.providers import _chat_native_tools_unavailable
from core.llm.tests.test_llm_route_identity import _close_alternates
from core.llm.tests.test_openai_responses import SCHEMA
from core.llm.tool_use import Message, TextBlock, ToolDef
import pytest
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)
pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


@pytest.mark.parametrize("effort", [None, "low"])
def test_sol61_structured_selects_native_schema_in_original_sdk(sdk_clients, effort):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1)
    selected = replace(b.provider.config, reasoning_effort=effort)
    try:
        out = b.client.generate_structured("Extract answer captured", SCHEMA, model_config=selected)
        assert out.result == {"answer": "captured"}
        request, = b.state["requests"]
        body = json.loads(request.content)
        assert body["response_format"]["type"] == "json_schema" and "tools" not in body
        assert body.get("reasoning_effort") == effort
        assert b.client.pending_usage_reservations == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("effort", [None, "low", "none"])
def test_sol61_native_tools_refuse_before_wire_for_all_efforts(sdk_clients, effort):
    b = sdk_clients(model_name="gpt-6.1-sol", retries=1)
    selected = replace(b.provider.config, reasoning_effort=effort)
    try:
        provider = b.client._get_provider(selected)
        assert provider.supports_tool_use() is False
        tools = [ToolDef("echo", "Echo", SCHEMA, lambda args: "unused")]
        with pytest.raises(LLMCallAdmissionRefused) as refused:
            provider.turn([Message("user", [TextBlock("Echo")])], tools, max_retries=0)
        assert "reasoning_effort=none" not in str(refused.value)
        with pytest.raises(LLMCallAdmissionRefused) as refused:
            list(provider.turn_stream([Message("user", [TextBlock("Echo")])], tools, max_retries=0))
        assert "reasoning_effort=none" not in str(refused.value)
        assert b.state["requests"] == []
    finally:
        _close_alternates(b)


@pytest.mark.parametrize("provider,name", [("openai", "gpt-6.1-solar"), ("other", "gpt-6.1-sol")])
def test_capability_correction_is_exact_not_a_name_guess(sdk_clients, provider, name):
    b = sdk_clients()
    assert _chat_native_tools_unavailable(replace(b.provider.config, provider=provider, model_name=name)) is False


@pytest.mark.parametrize("name,effort,expected", [
    ("gpt-6-sol", None, True),
    ("gpt-6-sol", "none", False),
    ("gpt-6-luna", "low", True),
    ("gpt-6-luna", "none", False),
    ("gpt-6.1-sol", "high", True),
    ("gpt-6.1-sol", None, True),
])
def test_native_tool_capability_preserves_legacy_and_exact_contracts(sdk_clients, name, effort, expected):
    b = sdk_clients()
    selected = replace(b.provider.config, model_name=name, reasoning_effort=effort)
    assert _chat_native_tools_unavailable(selected) is expected
