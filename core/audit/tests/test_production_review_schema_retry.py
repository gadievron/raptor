"""Actual full review schema/default prompt, original SDK/G/ACK and paid repair."""
import json

import pytest

pytest.importorskip("instructor")

from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    actual_row, invoke_actual_processor, closed_optional_metadata as closed_optional_metadata,
)
from core.audit import ordinary_primary_publication as publication, primary_review_input as primary
from core.audit.llm_review import REVIEW_SCHEMA
from core.coverage.ordinary_commit import KEY
from core.llm import client as client_module
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.tests.test_governed_format_retry_reminder import (
    _system, _write_payload, _observe_real_prepared_owners,
)

SENTINEL = "FAILED_COMPLETION_NOT_REPAIR_INSTRUCTIONS"


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.parametrize("direction", ["supports_vuln", "refutes_vuln"])
@pytest.mark.slow
def test_full_schema_missing_direction_repairs_only_in_new_owned_attempt_and_original_G(
        sdk_clients, tmp_path, monkeypatch, kind, direction):
    def retrying(*args, **kwargs):
        return sdk_clients(*args, retries=2, **kwargs)

    model_name = "gpt-4o-mini" if kind == "openai" else "claude-haiku-4-5-20251001"
    with original_native_case(retrying, tmp_path, token_cap=100000,
                              provider_kind=kind, model_name=model_name) as (runtime, config, _ctx, bundle):
        bundle.client.config.retry_delay = 0
        owners, quotes = _observe_real_prepared_owners(monkeypatch)
        bodies = []
        original_wire = bundle.state["handler"]

        def quote_at_wire(request):
            original_wire(request)  # Retain original source/unit/governor assertions.
            assert bundle.client.config.max_cost_per_scan == 0.12
            assert bundle.client.config.max_tokens_per_scan == 100000
            assert bundle.client.config.max_calls_per_scan == 8
            assert bundle.client.config.primary_model.max_tokens == 16
            assert bundle.client.config.max_retries == 2
            assert json.loads(request.content)["model"] == model_name
            assert quotes and 0 < quotes[-1][1].reservation_usd <= bundle.client.config.max_cost_per_scan
            assert 0 < quotes[-1][1].reservation_tokens <= bundle.client.config.max_tokens_per_scan

        bundle.state["handler"] = quote_at_wire

        def reply(response):
            body = json.loads(bundle.state["requests"][-1].content)
            bodies.append(body)
            wire = body["tools"][0]
            schema = wire["function"]["parameters"] if kind == "openai" else wire["input_schema"]
            assert "counter_direction" in schema["required"]
            assert "hypotheses" in schema["required"]
            assert set(schema["properties"]["counter_direction"]["enum"]) == {"supports_vuln", "refutes_vuln"}
            assert "counter_direction" in _system(body)
            payload = {"hypothesis": "", "hypotheses": [], "body": "Original full-schema source reviewed.",
                       "cwe": "", "verdict_rationale": "No defect established in this source.",
                       "counter_hypothesis": "The contrary argument remains conditional on unprovided evidence.",
                       "status": "clean", "reading_list": [], "language_reference_requests": []}
            if len(bodies) == 1:
                payload["body"] += SENTINEL  # Required direction deliberately absent.
                payload.pop("hypotheses")  # October's missing-field failure.
            else:
                assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER in _system(body)
                assert 'Required top-level fields (names only): ["hypothesis", "counter_hypothesis", "counter_direction"' in _system(body)
                payload["counter_direction"] = direction  # Explicit model response, never inferred by production.
            return _write_payload(response, payload)

        def configure(_config, _shared, _gap):
            bundle.state["transform"] = reply

        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle, configure=configure, production_schema=True)
            assert outcome.status == "clean" and result.outcomes == [outcome]
            assert outcome.review_result["counter_direction"] == direction
            assert outcome.review_result["hypotheses"] == []
            assert len(bundle.state["requests"]) == len(bodies) == len(owners) == len(quotes) == 2
            assert len(receipts) == 2 and receipts[0] is receipts[1]
            assert owners[0] is not owners[1] and owners[0].token != owners[1].token
            assert all(owner.admitted and owner._closed.is_set() for owner in owners)
            assert quotes[0][0] is not quotes[1][0]
            users = [[row["content"] for row in body["messages"] if row["role"] == "user"] for body in bodies]
            assert users[0] == users[1]
            assert SENTINEL not in json.dumps(bodies[1])
            assert "Validation Error" not in json.dumps(bodies[1])
            assert bodies[0]["tools"] == bodies[1]["tools"]
            row = actual_row(config)
            completion = primary._require_completion_or_publication(outcome)
            assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
            assert row.body == outcome.body == "Original full-schema source reviewed."
            paid = bundle.client._attempt_reservation_store.reported()
            assert len(paid) == 2 and len({item["attempt_id"] for item in paid}) == 2
            assert all(item["work_id"] == "review:" + receipts[0].owner.pass_id for item in paid)
            assert all(item["beneficiaries"] == [receipts[0].owner.pass_id] for item in paid)
            assert sum(item["cost_usd"] for item in paid) == pytest.approx(bundle.client.reported_spend_usd)
            assert row.review_claims[KEY]["accounting_complete"] is True
            assert row.review_claims[KEY]["new_spend_usd"] == pytest.approx(bundle.client.reported_spend_usd)
            assert bundle.client._attempt_reservation_store.pending() == []
            assert bundle.client.pending_usage_reservations == []
            assert bundle.client._prepared_resource_reservations == {}
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    assert "counter_direction" in REVIEW_SCHEMA["required"]
