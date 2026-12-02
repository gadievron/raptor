"""Governed structured calls identify every admitted generation."""
import json

from core.llm import prepared_budget
from core.llm.budget_errors import _exception_chain
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

from types import SimpleNamespace
from threading import get_ident

import pytest

from core.llm import telemetry
from core.llm.client import LLMClient
from core.llm.config import LLMConfig, ModelConfig
from core.llm.providers import GeminiProvider, OpenAICompatibleProvider, StructuredResponse
from core.testing.module_state import isolated_module_state


_REAL_SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}},
                "required": ["x"], "additionalProperties": False}


def _capture_original_instructor_and_forbid_fallback(monkeypatch, bundle, kind):
    instructor = bundle.provider.instructor_client
    owner = instructor.chat.completions if kind == "openai" else instructor.messages
    original = owner.create_with_completion
    entries = []

    def capture(**kwargs):
        entries.append(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(owner, "create_with_completion", capture)

    def forbidden(*args, **kwargs):
        pytest.fail("an internal format fallback escaped original admission")
    monkeypatch.setattr(bundle.provider, "_structured_fallback", forbidden)
    return entries


def _assert_original_sdk_schema_failure(caught):
    from instructor.core.exceptions import InstructorRetryException
    wrappers = [error for error in _exception_chain(caught.value)
                if isinstance(error, InstructorRetryException)]
    assert wrappers and all(error.n_attempts == 1 for error in wrappers)
    assert all(error.last_completion is not None for error in wrappers)


def test_no_unadmitted_format_fallback(monkeypatch, tmp_path, sdk_clients):
    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=1, max_calls=1)
    entries = _capture_original_instructor_and_forbid_fallback(monkeypatch, b, "openai")
    # The actual SDK returns answer, not required x: genuine Instructor
    # validation fails after exactly one completed physical generation.
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("No unadmitted format fallback", _REAL_SCHEMA)
    _assert_original_sdk_schema_failure(caught)
    assert len(entries) == len(b.state["requests"]) == b.client._governed_calls == 1
    assert entries[0]["max_retries"] == 0  # Instructor counts retries, not initial wire.
    row, = b.sink.attempt_projection()["attempts"]
    assert row["event"] == "attempt_failed" and row["billing_state"] == "reported"
    assert row["cost_usd"] > 0 and row["attempt_id"]
    assert b.client.reported_spend_usd == pytest.approx(b.provider.total_cost)
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_governed_schema_failure_preserves_identified_usage(monkeypatch, tmp_path, kind, sdk_clients):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=1, max_calls=1)
    entries = _capture_original_instructor_and_forbid_fallback(monkeypatch, b, kind)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Account original completed malformed sample", _REAL_SCHEMA,
                                     accounting_work_id="owned-review")
    _assert_original_sdk_schema_failure(caught)
    assert len(entries) == len(b.state["requests"]) == 1
    assert entries[0]["max_retries"] == 0
    assert b.client._governed_calls == 1 and b.client._governed_tokens == 6
    assert b.provider.total_cost > 0
    assert b.client.reported_spend_usd == pytest.approx(b.provider.total_cost)
    row, = b.sink.attempt_projection()["attempts"]
    assert row["event"] == "attempt_failed" and row["work_id"] == "owned-review"
    assert row["attempt_id"] and row["call_id"] and row["billing_state"] == "reported"
    assert row["tokens_in"] == row["tokens_out"] == 3  # Real SDK fixture usage.
    assert row["cost_usd"] == pytest.approx(b.client.reported_spend_usd)
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}


def test_direct_ungoverned_provider_keeps_format_fallback(monkeypatch):
    provider = OpenAICompatibleProvider(ModelConfig(
        provider="openai", model_name="governed-stub", api_key="inert"))
    calls = []
    def malformed(**kwargs):
        assert "max_retries" not in kwargs
        calls.append("schema")
        raise ValueError("captured malformed completion")
    provider.instructor_client = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create_with_completion=malformed)))
    def fallback(*args, **kwargs):
        calls.append("fallback")
        return StructuredResponse(result={}, raw="{}")
    monkeypatch.setattr(provider, "_structured_fallback", fallback)
    provider.generate_structured("captured", {"type": "object"})
    assert calls == ["schema", "fallback"]


def test_governed_gemini_parse_failure_keeps_usage_without_fallback(monkeypatch, tmp_path):
    pytest.importorskip("google.genai")
    model = ModelConfig(provider="gemini", model_name="governed-stub", api_key="inert")
    provider = GeminiProvider(model)
    calls = []
    def malformed(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(text="invalid captured JSON", candidates=[],
            usage_metadata=SimpleNamespace(prompt_token_count=4,
                candidates_token_count=2, thoughts_token_count=0))
    monkeypatch.setitem(provider._clients, get_ident(), SimpleNamespace(models=SimpleNamespace(
        generate_content=malformed)))
    monkeypatch.setattr(provider, "_calculate_cost_split", lambda *a, **k: 0.25)
    def forbidden(*args, **kwargs):
        pytest.fail("native format fallback escaped admission")
    monkeypatch.setattr(provider, "_structured_fallback", forbidden)
    client = LLMClient(LLMConfig(primary_model=model, enable_caching=False,
        enable_fallback=False, max_retries=1, max_calls_per_scan=1))
    client.providers["scripted"] = provider
    monkeypatch.setattr(client, "_get_provider", lambda _: provider)
    sink = telemetry.TelemetrySink(tmp_path / "attempts.jsonl")
    with isolated_module_state(telemetry, {"_sink": sink}, lock=telemetry._sink_lock):
        with pytest.raises(RuntimeError):
            client.generate_structured("captured", {"type": "object"})
    assert len(calls) == 1 and client._governed_calls == 1
    assert provider.total_cost == pytest.approx(0.25) and client._governed_tokens == 6
    row, = sink.attempt_projection()["attempts"]
    assert row["cost_usd"] == pytest.approx(0.25) and row["billing_state"] == "reported"


def test_outer_retry_has_new_admission_and_identity(monkeypatch, tmp_path, sdk_clients):
    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=2, max_calls=2)
    b.client.config.retry_delay = 0
    entries = _capture_original_instructor_and_forbid_fallback(monkeypatch, b, "openai")
    quotes, preparations, admissions = [], [], []
    original_quote = prepared_budget.quote_prepared_request

    def quote(request, provider, **kwargs):
        value = original_quote(request, provider, **kwargs)
        quotes.append((request, value))
        return value
    monkeypatch.setattr(prepared_budget, "quote_prepared_request", quote)

    def prepare(client, identity):
        assert client is b.client
        preparations.append(dict(identity))

    def admit():
        admissions.append(object())
        return True

    def transform(response):
        payload = {"answer": "first malformed sample"} if len(b.state["requests"]) == 1 else {"x": "captured"}
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        else:
            message["content"] = json.dumps(payload)
        return response
    b.state["transform"] = transform
    result = b.client.generate_structured("Buy a fresh governed sample only after admission", _REAL_SCHEMA,
        timeout_retry_cap=0, accounting_work_id="owned-review",
        accounting_attempt_preparation=prepare, accounting_attempt_admission=admit)
    assert result.result == {"x": "captured"}
    rows = b.sink.attempt_projection()["attempts"]
    assert len(entries) == len(b.state["requests"]) == b.client._governed_calls == len(rows) == 2
    assert all(entry["max_retries"] == 0 for entry in entries)
    assert len(quotes) == len(preparations) == len(admissions) == 2
    assert quotes[0][0] is not quotes[1][0]
    assert all(value.reservation_tokens > 6 and value.reservation_usd > 0 for _, value in quotes)
    assert len({row["attempt_id"] for row in rows}) == 2
    assert {row["attempt_id"] for row in rows} == {row["attempt_id"] for row in preparations}
    assert len({row["call_id"] for row in rows}) == 1
    assert {row["work_id"] for row in rows} == {"owned-review"}
    assert {row["event"] for row in rows} == {"attempt_failed", "call"}
    assert all(row["billing_state"] == "reported" and row["cost_usd"] > 0 for row in rows)
    assert all(row["tokens_in"] == row["tokens_out"] == 3 for row in rows)
    assert sum(row["cost_usd"] for row in rows) == pytest.approx(b.client.reported_spend_usd)
    assert b.provider.total_cost == pytest.approx(b.client.reported_spend_usd)
    assert b.client.reported_spend_usd > result.cost > 0
    assert b.client._governed_tokens == 12
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}


def test_no_instructor_allows_one_initial_json_generation(monkeypatch):
    model = ModelConfig(provider="openai", model_name="governed-stub", api_key="inert")
    provider = OpenAICompatibleProvider(model)
    provider.instructor_client = None
    calls = []
    def fallback(*args, **kwargs):
        assert "_governed_single_attempt" not in kwargs
        calls.append(kwargs)
        return StructuredResponse(result={}, raw="{}")
    monkeypatch.setattr(provider, "_structured_fallback", fallback)
    client = LLMClient(LLMConfig(primary_model=model, enable_caching=False,
        enable_fallback=False, max_retries=1, max_calls_per_scan=1))
    client.providers["scripted"] = provider
    monkeypatch.setattr(client, "_get_provider", lambda _: provider)
    client.generate_structured("captured", {"type": "object"})
    assert len(calls) == client._governed_calls == 1
