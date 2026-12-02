"""UNINSTALLED SOURCE-ONLY control proposal; no execution qualification."""
import json
from dataclasses import replace

import pytest

from core.llm import prepared_budget
from core.llm.budget_errors import LLMCallAdmissionRefused, LLMGovernorExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_actual_described_schema_then_original_call_cap_refuses_without_retry(tmp_path, sdk_clients):
    bundle = sdk_clients(cap=20.0, token_cap=1000000, max_calls=1,
                         retries=3, run_dir=tmp_path / "run")
    events = []
    description = "Return the original captured answer; preserve this field instruction."
    schema = {
        "type": "object",
        "properties": {
            "answer": {"type": ["string", "null"], "description": description},
            "optional_note": {"type": "string", "description": "May be omitted."},
        },
        "required": ["answer"],
    }

    def observe(kind, client, identity, response):
        assert client is bundle.client
        with client._attempt_reservation_store._lock:
            row = dict(client._attempt_reservation_store._rows[identity["attempt_id"]])
        assert row["work_id"] == identity["work_id"]
        assert row["call_id"] == identity["call_id"]
        events.append((kind, dict(identity)))

    result = bundle.client.generate_structured(
        "Owned described-schema governor control", schema, max_tokens=16,
        accounting_attempt_observer=observe,
    )
    assert result is not None
    assert len(bundle.state["requests"]) == 1
    payload = json.loads(bundle.state["requests"][0].content)
    # Actual Instructor OpenAI tool wire, not the input dict or a helper projection.
    parameters = payload["tools"][0]["function"]["parameters"]
    assert parameters["properties"]["answer"]["description"] == description
    assert "answer" in parameters["required"]
    assert "optional_note" not in parameters.get("required", [])
    assert [kind for kind, _ in events] == ["accepted", "response"]
    assert events[0][1] == events[1][1]
    assert not bundle.client.pending_usage_reservations
    paid = bundle.client.reported_spend_usd
    assert paid > 0
    with bundle.client._attempt_reservation_store._lock:
        original_rows = {key: dict(value) for key, value in
                         bundle.client._attempt_reservation_store._rows.items()}

    with pytest.raises(LLMGovernorExceededError, match="call limit"):
        bundle.client.generate_structured(
            "Owned next call must refuse", schema, max_tokens=16,
            accounting_attempt_observer=observe,
        )
    assert len(bundle.state["requests"]) == 1
    assert [kind for kind, _ in events] == ["accepted", "response"]
    assert bundle.client.reported_spend_usd == paid
    assert not bundle.client.pending_usage_reservations
    with bundle.client._attempt_reservation_store._lock:
        assert bundle.client._attempt_reservation_store._rows == original_rows


@pytest.mark.slow
def test_actual_sdk_integer_fallback_price_refuses_before_wire(tmp_path, sdk_clients, monkeypatch):
    bundle = sdk_clients(cap=20.0, token_cap=1000000, max_calls=1,
                         retries=3, run_dir=tmp_path / "integer-rate-run")
    original_config = bundle.client.config.primary_model
    original_values = dict(vars(original_config))
    original_key = f"{original_config.provider}:{original_config.model_name}"
    assert bundle.provider.config is original_config
    assert bundle.client.providers[original_key] is bundle.provider
    chosen_config = replace(original_config,
                            model_name="sdk-unpriced-integer-rate-boundary",
                            cost_per_1k_tokens=10 ** 400)
    chosen_key = f"{chosen_config.provider}:{chosen_config.model_name}"
    assert chosen_key not in bundle.client.providers
    target = None
    primary_error = None
    try:
        bundle.client.config.primary_model = chosen_config
        target = bundle.client.primary_provider
        assert target is not bundle.provider
        assert target.config is chosen_config
        assert bundle.client.config.primary_model is chosen_config
        assert bundle.client.primary_provider is target
        assert bundle.client.providers[chosen_key] is target
        original_quote = prepared_budget.quote_prepared_request
        quote_calls = []
        quote_failures = []

        def observe_quote(*args, **kwargs):
            assert args[1] is target
            assert kwargs["track_cost"] is True
            quote_calls.append((args, dict(kwargs)))
            try:
                return original_quote(*args, **kwargs)
            except LLMCallAdmissionRefused as error:
                quote_failures.append((error, error.__cause__))
                raise

        monkeypatch.setattr(prepared_budget, "quote_prepared_request", observe_quote)
        observations = []

        def observe(kind, client, identity, response):
            observations.append(kind)

        before_requests = tuple(bundle.state["requests"])
        before_spend = bundle.client.reported_spend_usd
        with bundle.client._attempt_reservation_store._lock:
            before_rows = {key: dict(value) for key, value in
                           bundle.client._attempt_reservation_store._rows.items()}
        schema = {"type": "object", "properties": {"answer": {"type": "string"}},
                  "required": ["answer"]}
        with pytest.raises(LLMCallAdmissionRefused, match="model pricing invalid") as refused:
            bundle.client.generate_structured(
                "Owned integer-price boundary", schema, max_tokens=16,
                model_config=chosen_config, accounting_attempt_observer=observe,
            )
        assert len(quote_calls) == 1
        assert len(quote_failures) == 1
        local_refusal, local_cause = quote_failures[0]
        assert isinstance(local_cause, OverflowError)
        assert local_refusal is refused.value
        assert refused.value.__cause__ is None
        assert bundle.client.primary_provider is target
        assert target.config is chosen_config
        assert bundle.client.providers[chosen_key] is target
        assert tuple(bundle.state["requests"]) == before_requests
        assert observations == []
        assert bundle.client.reported_spend_usd == before_spend
        assert not bundle.client.pending_usage_reservations
        with bundle.client._attempt_reservation_store._lock:
            assert bundle.client._attempt_reservation_store._rows == before_rows
        assert bundle.provider.config is original_config
        assert vars(original_config) == original_values
        assert bundle.client.providers[original_key] is bundle.provider
    except BaseException as error:
        primary_error = error
        raise
    finally:
        bundle.client.config.primary_model = original_config
        if target is not None:
            try:
                target.client.close()
            except BaseException as close_error:
                if primary_error is None:
                    raise
                try:
                    primary_error.add_note(
                        "Extra SDK provider cleanup also failed: " + type(close_error).__name__
                    )
                except BaseException:
                    pass
