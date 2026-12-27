"""Machine-owned format retry stays inside actual SDK/source custody; UNRUN."""
from contextlib import contextmanager
from hashlib import sha256
import json

import httpx
import pytest

pytest.importorskip("instructor")

from core.llm import client as client_module, prepared_admission, prepared_budget
from core.llm.budget_errors import LLMCallAdmissionRefused, LLMGovernorExceededError
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)
from core.llm.tests.test_governed_structured_retry import SCHEMA

SENTINEL = "COMPLETION_ONLY_NEVER_COPY_TO_NEXT_REQUEST"


@pytest.mark.usefixtures("_sdk_main_metadata")
def test_billed_fallback_schema_failure_gets_new_prepared_attempt(
        sdk_clients, tmp_path, monkeypatch):
    from pydantic import BaseModel, ValidationError
    from core.llm.providers import _attach_billed_usage

    class ReviewShape(BaseModel):
        hypotheses: list[str]

    bundle = sdk_clients("openai", run_dir=tmp_path / "run", retries=2)
    bundle.client.config.retry_delay = 0
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    original = bundle.provider.generate_structured
    attempts = 0

    def completed_then_invalid(*args, **kwargs):
        nonlocal attempts
        response = original(*args, **kwargs)
        attempts += 1
        if attempts == 1:
            try:
                ReviewShape.model_validate({"hypothesis": "no concern"})
            except ValidationError as error:
                _attach_billed_usage(
                    error, cost_usd=response.cost,
                    tokens_in=response.input_tokens,
                    tokens_out=response.output_tokens,
                    tokens_total=response.tokens_used,
                    usage_reported=response.usage_reported,
                )
                raise
        return response

    monkeypatch.setattr(bundle.provider, "generate_structured", completed_then_invalid)
    schema = {"type": "object", "properties": {"answer": {"type": "string"}},
              "required": ["answer"]}
    result = bundle.client.generate_structured(
        "Review this source", schema, system_prompt="Return the requested fields")
    assert result.result["answer"] == "captured"
    assert attempts == len(bundle.state["requests"]) == len(owners) == len(quotes) == 2
    assert owners[0].token != owners[1].token
    second = json.loads(bundle.state["requests"][1].content)
    assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER in _system(second)


def _system(body):
    if "system" in body:
        value = body["system"]
        return value if type(value) is str else "\n".join(row["text"] for row in value)
    return "\n".join(row["content"] for row in body["messages"] if row["role"] == "system")


def _write_payload(response, payload):
    if "choices" in response:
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
    return response


def _observe_real_prepared_owners(monkeypatch):
    owners, quotes = [], []
    original_attempt = prepared_admission.prepared_attempt
    original_quote = prepared_budget.quote_prepared_request

    @contextmanager
    def observe(*args, **kwargs):
        with original_attempt(*args, **kwargs) as owner:
            owners.append(owner)
            yield owner
    def quote(request, provider, **kwargs):
        result = original_quote(request, provider, **kwargs)
        quotes.append((request, result))
        return result
    monkeypatch.setattr(prepared_admission, "prepared_attempt", observe)
    monkeypatch.setattr(prepared_budget, "quote_prepared_request", quote)
    return owners, quotes


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_sdk_next_sample_requires_fixed_format_reminder_and_new_quote(
        sdk_clients, tmp_path, monkeypatch, kind):
    b = sdk_clients(kind, run_dir=tmp_path / "run", retries=2)
    b.client.config.retry_delay = 0
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    original_system = "Analyze only the supplied input."
    original_user = "An original source review with immutable user input."
    bodies = []
    preparations = []

    def reply(response):
        body = json.loads(b.state["requests"][-1].content)
        bodies.append(body)
        payload = {"answer": SENTINEL}
        if client_module._STRUCTURED_FORMAT_RETRY_REMINDER in _system(body):
            payload = {"answer": "bounded analysis", "counter_direction": "independent counterexample"}
        return _write_payload(response, payload)
    b.state["transform"] = reply
    result = b.client.generate_structured(original_user, SCHEMA, system_prompt=original_system,
        timeout_retry_cap=0,
        accounting_attempt_preparation=lambda client, identity: preparations.append(dict(identity)))
    assert result.result["counter_direction"] == "independent counterexample"
    assert len(bodies) == len(owners) == len(quotes) == len(preparations) == 2
    assert owners[0] is not owners[1] and owners[0].token != owners[1].token
    assert quotes[0][0] is not quotes[1][0]
    assert all(owner.admitted and owner._closed.is_set() for owner in owners)
    assert all(quote.reservation_tokens > 0 and quote.reservation_usd > 0 for _, quote in quotes)
    for body in bodies:
        assert [row["content"] for row in body["messages"] if row["role"] == "user"] == [original_user]
    assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER not in _system(bodies[0])
    assert _system(bodies[1]) == (_system(bodies[0]) + "\n\n" + client_module._STRUCTURED_FORMAT_RETRY_REMINDER
                                  + '\nRequired top-level fields (names only): ["answer", "counter_direction"].')
    assert SENTINEL not in json.dumps(bodies[1])
    assert "Validation Error" not in json.dumps(bodies[1])
    assert bodies[0]["tools"] == bodies[1]["tools"]
    rows = b.sink.attempt_projection()["attempts"]
    assert len(rows) == 2 and len({row["attempt_id"] for row in rows}) == 2
    assert {row["attempt_id"] for row in rows} == {row["attempt_id"] for row in preparations}
    assert len({row["call_id"] for row in rows}) == 1
    assert {row["event"] for row in rows} == {"attempt_failed", "call"}
    assert all(row["billing_state"] == "reported" and row["cost_usd"] > 0 for row in rows)
    assert b.client.reported_spend_usd > result.cost > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.slow
def test_original_native_user_digest_and_unit_are_current_on_both_real_wires(
        sdk_clients, tmp_path, monkeypatch):
    from core.audit import knowledge_calls, primary_review_input as primary
    from core.audit import knowledge_resume_runtime_hooks as hooks
    from core.audit.tests.test_original_ordinary_source_producer import (
        original_native_case, make_original_source_review)

    def retrying_sdk(*args, **kwargs):
        return sdk_clients(*args, retries=2, **kwargs)
    with original_native_case(retrying_sdk, tmp_path, study_job_call_limit=None) as (runtime, config, ctx, b):
        b.client.config.retry_delay = 0
        owners, quotes = _observe_real_prepared_owners(monkeypatch)
        delivered, wires = [], []
        original_record = primary.record_primary_delivery
        def record(*args, **kwargs):
            value = original_record(*args, **kwargs)
            if value is True:
                delivered.append(args[:3])
            return value
        monkeypatch.setattr(primary, "record_primary_delivery", record)
        original_wire = b.state["handler"]
        controller = hooks.original_controller(runtime)
        def wire(request):
            original_wire(request)
            receipt, actual_ctx, prompt = delivered[0]
            assert primary.native_primary_input(actual_ctx) is receipt
            assert primary._primary_delivery_complete(receipt)
            assert receipt.dispatch_current(actual_ctx)
            body = json.loads(request.content)
            users = [row["content"] for row in body["messages"] if row["role"] == "user"]
            assert users == [prompt]
            assert sha256(prompt.encode()).hexdigest() == receipt.deliveries.rows[0][0]
            key = runtime._gap_key({"file": "unit.py", "name": "caller", "line_start": 3})
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None and issued.lease is receipt.unit_lease
            scope = knowledge_calls._current.get()
            assert scope.preparation_current() and not scope.closed.is_set()
            assert runtime._calls[key] == controller.state.floor(key)["calls"] == len(wires) + 1
            wires.append(body)
        b.state["handler"] = wire
        def reply(response):
            body = json.loads(b.state["requests"][-1].content)
            payload = {"status": "clean", "reading_list": []}
            if client_module._STRUCTURED_FORMAT_RETRY_REMINDER in _system(body):
                payload["body"] = "Bounded original source result."
            return _write_payload(response, payload)
        b.state["transform"] = reply
        selected = runtime.wrap_primary_source_review(make_original_source_review(b.client))
        def actual_unit(gap):
            assert runtime._resume_original_issued_unit(runtime._gap_key(gap)) is not None
            return selected(ctx, config)
        outcome = runtime.wrap_unit(actual_unit)({"file": "unit.py", "name": "caller", "line_start": 3})
        assert outcome is not None and len(wires) == len(owners) == len(quotes) == 2
        assert len(delivered) == 1  # One real original formatting transaction.
        assert owners[0] is not owners[1] and quotes[0][0] is not quotes[1][0]
        assert all(owner.admitted and owner._closed.is_set() for owner in owners)
        assert all(0 < quote.reservation_tokens <= b.client.config.max_tokens_per_scan for _, quote in quotes)
        assert all(0 < quote.reservation_usd <= b.client.config.max_cost_per_scan for _, quote in quotes)
        assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER not in _system(wires[0])
        assert _system(wires[1]) == (_system(wires[0]) + "\n\n" + client_module._STRUCTURED_FORMAT_RETRY_REMINDER
                                    + '\nRequired top-level fields (names only): ["status", "body", "reading_list"].')
        assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize("boundary", ["governor", "source-retired"])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_format_feedback_never_bypasses_next_attempt_admission(
        sdk_clients, tmp_path, boundary):
    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=2,
                    max_calls=1 if boundary == "governor" else 20)
    b.client.config.retry_delay = 0
    current = [True]
    def invalid(response):
        current[0] = False
        return _write_payload(response, {"answer": SENTINEL})
    b.state["transform"] = invalid
    wanted = LLMGovernorExceededError if boundary == "governor" else LLMCallAdmissionRefused
    with pytest.raises(wanted):
        b.client.generate_structured("Strict original admission", SCHEMA,
            accounting_attempt_validity=(lambda: current[0]) if boundary == "source-retired" else None)
    assert len(b.state["requests"]) == 1
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_transport_timeout_does_not_create_format_feedback(sdk_clients, tmp_path):
    b = sdk_clients("openai", run_dir=tmp_path / "run", retries=2)
    def timeout(request):
        assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER not in request.content.decode()
        raise httpx.ReadTimeout("actual transport deadline", request=request)
    b.state["handler"] = timeout
    with pytest.raises(Exception):
        b.client.generate_structured("Transport failure is not output validation", SCHEMA,
                                     timeout_retry_cap=0)
    assert len(b.state["requests"]) == 1
    pending, = b.client.pending_usage_reservations
    assert pending["reservation_usd"] > 0 and pending["reservation_tokens"] > 0
