"""Real JSON-fallback validation samples retain distinct prepared accounting."""

import json

import pytest
from pydantic import ValidationError

from core.llm import client as client_module
from core.llm.budget_errors import (
    LLMBudgetExceededError, LLMCallAdmissionRefused, LLMGovernorExceededError, _exception_chain,
)
from core.llm.tests.test_governed_format_retry_reminder import (
    _observe_real_prepared_owners, _system,
)
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata,
    sdk_clients as sdk_clients,
)

SCHEMA = {
    'type': 'object',
    'properties': {
        'hypotheses': {'type': 'array', 'items': {'type': 'string'}},
        'body': {'type': 'string'},
    },
    'required': ['hypotheses', 'body'],
    'additionalProperties': False,
}
SENTINEL = 'COMPLETION_ONLY_NEVER_COPY_TO_NEXT_REQUEST'


def _fallback(bundle, kind, *, always_invalid=False, after_first=None):
    # Exercise the supported state after Instructor has been disabled. Neither
    # the provider call nor Pydantic validation is wrapped or replaced.
    bundle.provider.instructor_client = None
    bundle.client.config.retry_delay = 0
    def reply(response):
        first = len(bundle.state['requests']) == 1
        body = json.loads(bundle.state['requests'][-1].content)
        assert not body.get('tools')
        payload = {'body': SENTINEL}
        if not first and not always_invalid:
            payload = {'body': 'Bounded source review.', 'hypotheses': []}
        if kind == 'openai':
            response['choices'][0]['message']['content'] = json.dumps(payload)
        else:
            response['content'] = [{'type': 'text', 'text': json.dumps(payload)}]
        if first and after_first is not None:
            after_first()
        return response
    bundle.state['transform'] = reply


@pytest.mark.parametrize('kind', ['openai', 'anthropic'])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_fallback_invalid_then_valid_is_two_paid_owned_samples(
        sdk_clients, tmp_path, monkeypatch, kind):
    b = sdk_clients(kind, run_dir=tmp_path / 'run', retries=2)
    _fallback(b, kind)
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    preparations = []
    prompt, system = 'Review the owned source fixture.', 'Return only declared fields.'
    result = b.client.generate_structured(
        prompt, SCHEMA, system_prompt=system,
        accounting_work_id='test:real-json-fallback',
        accounting_beneficiaries=('owned-review',),
        accounting_attempt_preparation=lambda client, identity: preparations.append(dict(identity)))
    assert result.result == {'hypotheses': [], 'body': 'Bounded source review.'}
    assert b.provider.instructor_client is None
    assert len(b.state['requests']) == len(owners) == len(quotes) == len(preparations) == 2
    assert b.state['transport_entries'] == b.state['transport_returns'] == 2
    assert b.state['transport_failures'] == []
    assert owners[0] is not owners[1] and owners[0].token != owners[1].token
    assert all(owner.admitted and owner._closed.is_set() for owner in owners)
    assert quotes[0][0] is not quotes[1][0]
    bodies = [json.loads(request.content) for request in b.state['requests']]
    assert all(not body.get('tools') for body in bodies)
    assert all([row['content'] for row in body['messages'] if row['role'] == 'user'] == [prompt]
               for body in bodies)
    assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER not in _system(bodies[0])
    assert client_module._STRUCTURED_FORMAT_RETRY_REMINDER in _system(bodies[1])
    assert 'Required top-level fields (names only): ["hypotheses", "body"].' in _system(bodies[1])
    assert SENTINEL not in json.dumps(bodies[1])
    assert 'Validation Error' not in json.dumps(bodies[1])
    rows = b.sink.attempt_projection()['attempts']
    assert len(rows) == 2 and len({row['attempt_id'] for row in rows}) == 2
    assert len({row['call_id'] for row in rows}) == 1
    assert {row['attempt_id'] for row in rows} == {row['attempt_id'] for row in preparations}
    assert {row['event'] for row in rows} == {'attempt_failed', 'call'}
    assert all(row['billing_state'] == 'reported' and row['cost_usd'] > 0 for row in rows)
    reported = b.client._attempt_reservation_store.reported()
    assert len(reported) == 2 and len({row['attempt_id'] for row in reported}) == 2
    assert sum(row['cost_usd'] for row in reported) == pytest.approx(b.client.reported_spend_usd)
    assert sum(row['cost_usd'] for row in rows) == pytest.approx(b.client.reported_spend_usd)
    assert b.provider.total_cost == pytest.approx(b.client.reported_spend_usd)
    assert b.client.reported_spend_usd > result.cost > 0
    assert b.client.pending_usage_reservations == []
    assert b.client._attempt_reservation_store.pending() == []
    assert b.client._prepared_resource_reservations == {}


@pytest.mark.parametrize('kind', ['openai', 'anthropic'])
@pytest.mark.parametrize('boundary', ['call-limit', 'owner-retired', 'token-limit', 'dollar-limit'])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_fallback_respects_next_attempt_terminal_boundary(sdk_clients, tmp_path, kind, boundary):
    b = sdk_clients(kind, run_dir=tmp_path / 'run', retries=2,
                    max_calls=1 if boundary == 'call-limit' else 20)
    current = [True]
    def after_first():
        if boundary == 'owner-retired':
            current[0] = False
        elif boundary == 'token-limit':
            b.client.config.max_tokens_per_scan = 6
        elif boundary == 'dollar-limit':
            b.client.config.max_cost_per_scan = 0
    _fallback(b, kind, after_first=after_first)
    expected = (LLMCallAdmissionRefused if boundary == 'owner-retired' else
                LLMBudgetExceededError if boundary == 'dollar-limit' else LLMGovernorExceededError)
    with pytest.raises(expected):
        b.client.generate_structured('Owned terminal boundary', SCHEMA,
                                     accounting_attempt_validity=lambda: current[0])
    assert len(b.state['requests']) == 1
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}
    assert b.client._attempt_reservation_store.gap is None


@pytest.mark.parametrize('kind', ['openai', 'anthropic'])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_fallback_one_attempt_does_not_buy_another_sample(sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / 'run', retries=1)
    _fallback(b, kind, always_invalid=True)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured('One owned sample', SCHEMA)
    assert any(isinstance(error, ValidationError) for error in _exception_chain(caught.value))
    assert len(b.state['requests']) == 1
    assert b.client.reported_spend_usd > 0
    assert b.client.pending_usage_reservations == []
    assert b.client._prepared_resource_reservations == {}


@pytest.mark.parametrize('kind', ['openai', 'anthropic'])
@pytest.mark.usefixtures("_sdk_main_metadata")
def test_real_fallback_unknown_usage_keeps_hold_without_retry(sdk_clients, tmp_path, kind):
    b = sdk_clients(kind, run_dir=tmp_path / 'run', retries=2, usage='missing')
    _fallback(b, kind, always_invalid=True)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured('Unknown paid sample remains unresolved', SCHEMA)
    assert any(isinstance(error, ValidationError) for error in _exception_chain(caught.value))
    assert len(b.state['requests']) == 1
    pending, = b.client.pending_usage_reservations
    assert pending['reservation_tokens'] > 0 and pending['reservation_usd'] > 0
    assert b.client.reported_spend_usd == 0
