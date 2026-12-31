"""Real SDK validation retries consume distinct original prepared attempts; UNRUN."""
import json

import pytest

from instructor.core.exceptions import InstructorRetryException

from core.llm import prepared_budget
from core.llm.budget_errors import LLMCallAdmissionRefused, LLMGovernorExceededError, _exception_chain
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

SCHEMA = {"type": "object", "properties": {
    "answer": {"type": "string"}, "counter_direction": {"type": "string"}},
    "required": ["answer", "counter_direction"], "additionalProperties": False}


def _script(bundle, kind, *, always_invalid=False, after_first=None):
    def transform(response):
        first = len(bundle.state["requests"]) == 1
        payload = {"answer": "captured"}
        if not first and not always_invalid:
            payload["counter_direction"] = "independent counterexample"
        if kind == "openai":
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
        else:
            for block in response["content"]:
                if block["type"] == "tool_use":
                    block["input"] = payload
                elif block["type"] == "text":
                    block["text"] = json.dumps(payload)
        if first and after_first is not None:
            after_first()
        return response
    bundle.state["transform"] = transform


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_invalid_then_valid_uses_new_original_quote_and_durable_attempt(
        sdk_clients, tmp_path, monkeypatch, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    b.client.config.retry_delay = 0
    _script(b, kind)
    quotes, admissions, preparations, events = [], [], [], []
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

    def observe(stage, client, identity, response):
        assert client is b.client
        events.append((stage, dict(identity)))

    result = b.client.generate_structured(
        "Preserve required fields and original governed retry accounting", SCHEMA,
        accounting_work_id="study:structured-retry", accounting_attempt_admission=admit,
        accounting_attempt_preparation=prepare, accounting_attempt_observer=observe)
    assert result.result["counter_direction"] == "independent counterexample"
    assert len(b.state["requests"]) == len(quotes) == len(admissions) == len(preparations) == 2
    assert quotes[0][0] is not quotes[1][0]
    assert len({row["attempt_id"] for row in preparations}) == 2
    assert len({row["call_id"] for row in preparations}) == 1  # Same logical call, new attempts.
    accepted = [row for stage, row in events if stage == "accepted"]
    assert accepted == preparations
    assert b.client.reported_spend_usd > result.cost > 0  # Failed paid sample retained.
    assert b.provider.total_cost == pytest.approx(b.client.reported_spend_usd)
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}
    rows = b.sink.attempt_projection()["attempts"]
    assert len(rows) == 2
    assert {row["attempt_id"] for row in rows} == {row["attempt_id"] for row in accepted}
    assert all(row["billing_state"] == "reported" and row["cost_usd"] > 0 for row in rows)
    assert {row["event"] for row in rows} == {"attempt_failed", "call"}
    for request in b.state["requests"]:
        body = json.loads(request.content)
        model = body["tools"][0]
        parameters = model["function"]["parameters"] if kind == "openai" else model["input_schema"]
        assert "counter_direction" in parameters["required"]


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.parametrize("boundary", ["call-limit", "owner-retired"])
def test_retry_rechecks_original_governor_and_source_validity_before_second_wire(
        sdk_clients, tmp_path, kind, boundary):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2,
                    max_calls=1 if boundary == "call-limit" else 20)
    b.client.config.retry_delay = 0
    current = [True]
    _script(b, kind, after_first=(lambda: current.__setitem__(0, False))
           if boundary == "owner-retired" else None)
    wanted = LLMGovernorExceededError if boundary == "call-limit" else LLMCallAdmissionRefused
    with pytest.raises(wanted):
        b.client.generate_structured("Original retry refusal boundary", SCHEMA,
                                     accounting_attempt_validity=lambda: current[0])
    assert len(b.state["requests"]) == 1
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_configured_one_attempt_does_not_purchase_schema_retry(sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=1)
    _script(b, kind, always_invalid=True)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("One configured attempt only", SCHEMA)
    assert any(isinstance(error, InstructorRetryException) for error in _exception_chain(caught.value))
    assert len(b.state["requests"]) == 1
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_unknown_failed_sample_retains_hold_without_invented_zero(sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=1, usage="missing")
    _script(b, kind, always_invalid=True)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured("Unknown usage is not free", SCHEMA)
    assert any(isinstance(error, InstructorRetryException) for error in _exception_chain(caught.value))
    assert len(b.state["requests"]) == 1
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_tokens"] > 0 and pending["reservation_usd"] > 0
    assert b.client.reported_spend_usd == 0
