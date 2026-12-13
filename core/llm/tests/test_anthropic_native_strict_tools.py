"""Real SDK/Instructor/MockTransport native-envelope and accounting controls.

Mocks prove actual SDK wire and original accounting custody, not server grammar
quality or support on any unselected transport.
"""
from copy import deepcopy
from hashlib import sha256
import json

import httpx
import pytest

pytest.importorskip("instructor")
pytest.importorskip("anthropic")

from core.audit.caller_review_context import register_caller_context_requests
from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.llm_review import REVIEW_SCHEMA, REVIEW_SCHEMA_BLIND
from core.llm import client as client_module
from core.llm.anthropic_strict_tools import (
    NativeStrictSchemaUnavailable, project_strict_schema, wire_response_model,
)
from core.llm.budget_errors import (
    LLMCallAdmissionRefused, LLMGovernorExceededError, _exception_chain,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.tests.test_governed_structured_retry import SCHEMA
from core.llm.tests.test_governed_format_retry_reminder import (
    _observe_real_prepared_owners, _write_payload,
)


def _direct(sdk_clients, tmp_path, **kwargs):
    # Original real SDK fixture constructs official Anthropic Messages. Its
    # test-only api_base metadata is removed BEFORE any owner/dispatch; the
    # actual client's base_url must still be the official endpoint. All wire
    # traffic stays on the fixture's MockTransport, with an inert credential.
    b = sdk_clients('anthropic', model_name='claude-haiku-4-5-20251001',
                    run_dir=tmp_path / 'run', **kwargs)
    assert str(b.provider.client.base_url).rstrip('/') == 'https://api.anthropic.com'
    b.provider.config.api_base = None
    b.client.config.retry_delay = 0
    return b


def _reply(b, payload):
    b.state['transform'] = lambda response: _write_payload(response, payload)


def _system_text(body):
    value = body['system']
    return value if isinstance(value, str) else ''.join(row['text'] for row in value)


def _minimal(schema):
    if 'enum' in schema:
        return schema['enum'][0]
    kind = schema.get('type')
    if kind == 'object':
        return {key: _minimal(schema['properties'][key]) for key in schema.get('required', [])}
    if kind == 'array':
        return []
    return {'string': 'bounded', 'integer': 1, 'number': 1.0,
            'boolean': False, 'null': None}[kind]



def _encode(value, schema, json_optionals=None):
    if json_optionals is None:
        json_optionals = project_strict_schema(schema).json_optionals
    if schema.get('type') == 'object':
        required = schema.get('required', [])
        result = {key: _encode(value[key], child, json_optionals)
                  for key, child in schema['properties'].items()
                  if key in required and key in value}
        optional = set(schema['properties']) - set(required)
        if json_optionals:
            if optional:
                result['__raptor_optional_json'] = json.dumps(
                    {key: value[key] for key in optional if key in value})
        else:
            result.update({key: [_encode(value[key], schema['properties'][key], False)]
                           if key in value else [] for key in optional})
        return result
    if schema.get('type') == 'array':
        return [_encode(row, schema['items'], json_optionals) for row in value]
    return value


def test_real_sdk_strict_envelope_is_exact_original_prepared_quote(sdk_clients, tmp_path, monkeypatch):
    b = _direct(sdk_clients, tmp_path, retries=1)
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    original = deepcopy(SCHEMA)
    _reply(b, {'answer': 'bounded', 'counter_direction': 'independent counterexample'})
    result = b.client.generate_structured('UNCHANGED_SOURCE_USER', SCHEMA)
    assert result.result['counter_direction'] == 'independent counterexample'
    request, = b.state['requests']
    body = json.loads(request.content)
    tool, = body['tools']
    assert tool['strict'] is True
    system = body['system']
    assert 'machine presence arrays' in (system if isinstance(system, str) else json.dumps(system))
    projection = project_strict_schema(SCHEMA)
    assert tool['input_schema'] == json.loads(projection.wire_json)
    assert set(tool['input_schema']['required']) == set(SCHEMA['required'])
    assert tool['input_schema']['additionalProperties'] is False
    assert [row['content'] for row in body['messages'] if row['role'] == 'user'] == ['UNCHANGED_SOURCE_USER']
    assert original == SCHEMA
    assert len(owners) == len(quotes) == 1
    prepared, quote = quotes[0]
    assert prepared.content == request.content
    assert owners[0].admitted and owners[0]._closed.is_set()
    assert quote.reservation_tokens > 0 and quote.reservation_usd > 0
    row, = b.sink.attempt_projection()['attempts']
    assert row['billing_state'] == 'reported' and row['cost_usd'] > 0
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize('schema,payload', [
    ({'type': 'object', 'properties': {'n': {'type': 'integer', 'minimum': 0}},
      'required': ['n']}, {'n': 1}),
    ({'type': 'object', 'properties': {'map': {'type': 'object', 'additionalProperties': True}},
      'required': ['map']}, {'map': {'original': 'value'}}),
    ({'type': 'object', 'properties': {'rows': {'type': 'array', 'maxItems': 4,
       'items': {'type': 'string'}}}}, {'rows': ['one']}),
])
def test_unsupported_native_contract_preserves_one_original_validated_attempt(
        sdk_clients, tmp_path, schema, payload):
    b = _direct(sdk_clients, tmp_path, retries=1)
    original = deepcopy(schema)
    # The strict projector still refuses unsupported contracts unchanged.
    with pytest.raises(NativeStrictSchemaUnavailable):
        project_strict_schema(schema)
    assert not b.state['requests'] and b.client.reported_spend_usd == 0
    _reply(b, payload)
    result = b.client.generate_structured('Original compatible route', schema)
    assert result.result == payload and original == schema
    request, = b.state['requests']
    assert json.loads(request.content)['tools'][0].get('strict') is not True
    assert b.client.reported_spend_usd > 0 and not b.client.pending_usage_reservations


def test_original_blind_projection_and_registrar_keep_cap_and_valid_siblings(sdk_clients, tmp_path):
    b = _direct(sdk_clients, tmp_path, retries=1, token_cap=65536)
    original = deepcopy(REVIEW_SCHEMA_BLIND)
    payload = _minimal(REVIEW_SCHEMA_BLIND)
    def row(line, function):
        return {'file': 'caller.py', 'function': function, 'line_start': line,
                'reason': 'Does this observed caller preserve the bound?'}
    payload['caller_context_requests'] = [row(-1, 'bad'), row(1, 'one'),
        row(True, 'bool_is_not_integer'), row(2, 'two'), row(3, 'over_cap')]
    _reply(b, _encode(payload, REVIEW_SCHEMA_BLIND))
    result = b.client.generate_structured('Original source only', REVIEW_SCHEMA_BLIND)
    wire = json.loads(b.state['requests'][0].content)['tools'][0]
    assert wire['strict'] is True
    callers = wire['input_schema']['properties']['__raptor_optional_json']
    assert callers['type'] == 'string'
    original_caller_contract = REVIEW_SCHEMA_BLIND['properties']['caller_context_requests']
    assert json.dumps(original_caller_contract, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':')) in _system_text(json.loads(b.state['requests'][0].content))
    # Deliberately malformed mock strict output still reaches the ORIGINAL
    # raw-value registrar. Native grammar is not the local authority.
    assert result.result['caller_context_requests'][0]['line_start'] == -1
    assert result.result['caller_context_requests'][2]['line_start'] is True
    origin = KnowledgeOrigin('owned', 'callee.py', 'callee', 1, 2, None)
    batch = register_caller_context_requests(result.result, origin)
    assert [request.caller_function for request in batch.accepted] == ['one', 'two']
    assert [rejection.reason for rejection in batch.rejected] == [
        'request_limit', 'invalid_request_fields', 'invalid_request_fields']
    assert sum(r.count for r in batch.rejected if r.reason == 'request_limit') == 1
    assert all(request.origin is origin for request in batch.accepted)
    assert REVIEW_SCHEMA_BLIND == original


def test_native_strict_malformed_response_still_requires_new_owner_and_quote(
        sdk_clients, tmp_path, monkeypatch):
    b = _direct(sdk_clients, tmp_path, retries=2)
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    def response(value):
        payload = {'answer': 'bounded'}
        if len(b.state['requests']) == 2:
            payload['counter_direction'] = 'independent counterexample'
        return _write_payload(value, payload)
    b.state['transform'] = response
    result = b.client.generate_structured('Original source', SCHEMA, timeout_retry_cap=0)
    assert result.result['counter_direction'] == 'independent counterexample'
    assert len(b.state['requests']) == len(owners) == len(quotes) == 2
    assert owners[0] is not owners[1] and owners[0].token != owners[1].token
    assert all(json.loads(r.content)['tools'][0]['strict'] is True for r in b.state['requests'])
    assert all(owner.admitted and owner._closed.is_set() for owner in owners)
    rows = b.sink.attempt_projection()['attempts']
    assert len(rows) == 2 and len({r['attempt_id'] for r in rows}) == 2
    assert {r['event'] for r in rows} == {'call', 'attempt_failed'}
    assert all(r['billing_state'] == 'reported' and r['cost_usd'] > 0 for r in rows)
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize('boundary', ['governor', 'source-retired'])
def test_strict_wire_never_bypasses_fresh_attempt_currentness(sdk_clients, tmp_path, boundary):
    b = _direct(sdk_clients, tmp_path, retries=2, max_calls=1 if boundary == 'governor' else 20)
    current = [True]
    def invalid(response):
        current[0] = False
        return _write_payload(response, {'answer': 'missing required field'})
    b.state['transform'] = invalid
    wanted = LLMGovernorExceededError if boundary == 'governor' else LLMCallAdmissionRefused
    with pytest.raises(wanted):
        b.client.generate_structured('Exact current source', SCHEMA,
            accounting_attempt_validity=(lambda: current[0]) if boundary == 'source-retired' else None)
    assert len(b.state['requests']) == 1
    assert json.loads(b.state['requests'][0].content)['tools'][0]['strict'] is True
    assert b.client.reported_spend_usd > 0 and not b.client.pending_usage_reservations


@pytest.mark.parametrize('stop', ['refusal', 'max_tokens'])
def test_native_refusal_or_truncation_keeps_terminal_paid_boundary(sdk_clients, tmp_path, stop):
    b = _direct(sdk_clients, tmp_path, retries=2)
    def stopped(response):
        response['stop_reason'] = stop
        response['content'] = []
        return response
    b.state['transform'] = stopped
    with pytest.raises(Exception):
        b.client.generate_structured('No fallback paid resend', SCHEMA, timeout_retry_cap=0)
    assert len(b.state['requests']) == 1
    assert json.loads(b.state['requests'][0].content)['tools'][0]['strict'] is True
    assert b.client.reported_spend_usd > 0


def test_http400_native_schema_rejection_retains_unknown_invoice_hold(sdk_clients, tmp_path, monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    from core.llm import http_pool
    wire = []
    def reject(request):
        wire.append(request)
        return httpx.Response(400, request=request, json={
            'type': 'error', 'error': {'type': 'invalid_request_error', 'message': 'schema rejected'}})
    transport = httpx.MockTransport(reject)
    monkeypatch.setattr(http_pool, '_keepalive_transport_and_mounts', lambda **kwargs: (transport, {}))
    b = _direct(sdk_clients, tmp_path, retries=2)
    with pytest.raises(Exception) as caught:
        b.client.generate_structured('Native compilation rejection', SCHEMA, timeout_retry_cap=0)
    assert any(isinstance(e, anthropic.BadRequestError) for e in _exception_chain(caught.value))
    assert len(wire) == 1
    assert json.loads(wire[0].content)['tools'][0]['strict'] is True
    assert b.client.reported_spend_usd == 0
    hold, = b.client.pending_usage_reservations
    assert hold['reservation_usd'] > 0 and hold['reservation_tokens'] > 0


def test_nonselected_custom_metadata_keeps_original_non_native_route(sdk_clients, tmp_path):
    b = sdk_clients('anthropic', model_name='claude-haiku-4-5-20251001',
                    run_dir=tmp_path / 'run', retries=1)
    assert b.provider.config.api_base  # Intentional custom-route metadata.
    _reply(b, {'answer': 'bounded', 'counter_direction': 'independent counterexample'})
    b.client.generate_structured('Unselected custom route', SCHEMA)
    assert json.loads(b.state['requests'][0].content)['tools'][0].get('strict') is not True


@pytest.mark.parametrize('original', [REVIEW_SCHEMA, REVIEW_SCHEMA_BLIND])
def test_full_review_optional_contract_is_structural_and_lossless(sdk_clients, tmp_path, original):
    snapshot = deepcopy(original)
    projection = project_strict_schema(original)
    wire_schema = json.loads(projection.wire_json)
    def closed(node):
        if node.get('type') == 'object':
            assert node['additionalProperties'] is False
            assert set(node['required']) == set(node['properties'])
            for field in node['properties'].values():
                closed(field)
        elif node.get('type') == 'array':
            closed(node['items'])
    closed(wire_schema)
    assert projection.optional_paths
    assert projection.original_sha256 != projection.wire_sha256
    b = _direct(sdk_clients, tmp_path, retries=1, token_cap=65536)
    payload = _minimal(original)
    _reply(b, _encode(payload, original))
    result = b.client.generate_structured('Exact original source and required fields', original)
    assert result.result['counter_direction'] == payload['counter_direction']
    assert result.result['status'] == payload['status']
    body = json.loads(b.state['requests'][0].content)
    assert body['tools'][0]['input_schema'] == wire_schema
    assert original == snapshot


def test_presence_slots_distinguish_omitted_null_and_value_without_defaulting_required():
    from pydantic import ValidationError
    from core.llm.providers import _dict_schema_to_pydantic
    original = {'type': 'object', 'properties': {
        'required': {'type': 'string', 'enum': ['exact']},
        'nullable': {'type': ['string', 'null']},
        'plain': {'type': 'string'},
    }, 'required': ['required']}
    model = _dict_schema_to_pydantic(original)
    wire_model = wire_response_model(model, project_strict_schema(original))
    absent = wire_model.model_validate({'required': 'exact', 'nullable': [], 'plain': []})
    null = wire_model.model_validate({'required': 'exact', 'nullable': [None], 'plain': []})
    present = wire_model.model_validate({'required': 'exact', 'nullable': ['value'], 'plain': ['text']})
    assert 'nullable' not in absent.model_fields_set and 'nullable' in null.model_fields_set
    assert null.nullable is None and present.nullable == 'value' and present.plain == 'text'
    for payload in (
        {'nullable': [], 'plain': []},
        {'required': 'wrong enum', 'nullable': [], 'plain': []},
        {'required': 'exact', 'plain': []},
        {'required': 'exact', 'nullable': [], 'plain': [None]},
        {'required': 'exact', 'nullable': [], 'plain': ['a', 'b']},
    ):
        with pytest.raises(ValidationError):
            wire_model.model_validate(payload)
    assert model.model_json_schema() != wire_model.model_json_schema()
    assert model.model_validate({'required': 'exact'}).model_dump() == absent.model_dump()


def test_bad_presence_length_is_genuine_completed_sdk_failure_with_fresh_quote(
        sdk_clients, tmp_path, monkeypatch):
    from instructor.core.exceptions import InstructorRetryException
    original = {'type': 'object', 'properties': {'required': {'type': 'string'},
                'optional': {'type': 'string'}}, 'required': ['required']}
    b = _direct(sdk_clients, tmp_path, retries=2)
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    decisions = []
    classify = client_module._is_response_shape_failure
    def observe(error):
        answer = classify(error)
        decisions.append((error, answer))
        return answer
    monkeypatch.setattr(client_module, '_is_response_shape_failure', observe)
    def response(value):
        return _write_payload(value, {'required': 'kept',
            'optional': ['a', 'b'] if len(b.state['requests']) == 1 else ['one']})
    b.state['transform'] = response
    result = b.client.generate_structured('Source unchanged', original, timeout_retry_cap=0)
    assert result.result == {'required': 'kept', 'optional': 'one'}
    errors = [e for e, answer in decisions if isinstance(e, InstructorRetryException) and answer]
    assert errors and all(e.n_attempts == 1 and e.last_completion is not None for e in errors)
    assert len(b.state['requests']) == len(owners) == len(quotes) == 2
    assert owners[0] is not owners[1]
    rows = b.sink.attempt_projection()['attempts']
    assert {r['event'] for r in rows} == {'attempt_failed', 'call'}
    assert all(r['billing_state'] == 'reported' and r['cost_usd'] > 0 for r in rows)


def test_native_strict_missing_usage_keeps_original_unknown_hold(sdk_clients, tmp_path):
    b = _direct(sdk_clients, tmp_path, usage='missing')
    _reply(b, {'answer': 'kept', 'counter_direction': 'independent'})
    result = b.client.generate_structured('Original usage custody', SCHEMA)
    assert result.usage_reported is False and result.cost == 0
    hold, = b.client.pending_usage_reservations
    assert hold['reservation_tokens'] > 0 and hold['reservation_usd'] > 0
    assert hold['outcome_event'] == 'call'


@pytest.mark.parametrize('production_schema', [False, True], ids=['source-only', 'full-production-review'])
def test_native_original_source_unit_formatter_quote_and_user_digest(
        sdk_clients, tmp_path, monkeypatch, production_schema):
    from core.audit import primary_review_input as primary
    from core.audit.tests.test_original_ordinary_source_producer import (
        original_native_case, make_original_source_review)
    def direct_factory(*args, **kwargs):
        kwargs.pop('model_name', None)
        b = sdk_clients('anthropic', model_name='claude-haiku-4-5-20251001', **kwargs)
        b.provider.config.api_base = None
        return b
    with original_native_case(direct_factory, tmp_path,
                              token_cap=131072 if production_schema else 30000) as (runtime, config, ctx, b):
        owners, quotes = _observe_real_prepared_owners(monkeypatch)
        delivered = []
        record = primary.record_primary_delivery
        def original_record(*args, **kwargs):
            value = record(*args, **kwargs)
            if value is True:
                delivered.append(args[:3])
            return value
        monkeypatch.setattr(primary, 'record_primary_delivery', original_record)
        bounded = b.state['handler']
        def wire(request):
            bounded(request)
            receipt, actual_ctx, prompt = delivered[0]
            assert primary.native_primary_input(actual_ctx) is receipt
            assert primary._primary_delivery_complete(receipt) and receipt.dispatch_current(actual_ctx)
            body = json.loads(request.content)
            assert body['tools'][0]['strict'] is True
            assert [r['content'] for r in body['messages'] if r['role'] == 'user'] == [prompt]
            assert sha256(prompt.encode()).hexdigest() == receipt.deliveries.rows[0][0]
            issued = runtime._resume_original_issued_unit(runtime._gap_key(ctx))
            assert issued is not None and issued.lease is receipt.unit_lease
        b.state['handler'] = wire
        if production_schema:
            from core.audit.llm_review import make_review_fn
            _reply(b, _encode(_minimal(REVIEW_SCHEMA), REVIEW_SCHEMA))
            review = make_review_fn(b.client, escalate_clean=False)
        else:
            _reply(b, {'status': 'clean', 'body': 'Original source only.', 'reading_list': []})
            review = make_original_source_review(b.client)
        selected = runtime.wrap_primary_source_review(review)
        def unit(gap):
            assert runtime._resume_original_issued_unit(runtime._gap_key(gap)) is not None
            return selected(ctx, config)
        result = runtime.wrap_unit(unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        assert result is not None and len(b.state['requests']) == len(owners) == len(quotes) == 1
        assert len(delivered) == 1 and owners[0].admitted
        assert not b.client.pending_usage_reservations


def test_missing_optional_instructor_keeps_original_validated_fallback(sdk_clients, tmp_path):
    b = _direct(sdk_clients, tmp_path, retries=1)
    b.provider.instructor_client = None
    _reply(b, {'answer': 'bounded', 'counter_direction': 'independent counterexample'})
    result = b.client.generate_structured('Original optional-parser behavior', SCHEMA)
    assert result.result['counter_direction'] == 'independent counterexample'
    request, = b.state['requests']
    assert not any(tool.get('strict') is True for tool in json.loads(request.content).get('tools', []))
    assert b.client.reported_spend_usd > 0 and not b.client.pending_usage_reservations


def _withdrawal_schema(base):
    from core.audit.llm_review import _CLAIM_WITHDRAWALS_SCHEMA
    schema = deepcopy(base)
    schema['properties']['claim_withdrawals'] = deepcopy(_CLAIM_WITHDRAWALS_SCHEMA)
    return schema


@pytest.mark.parametrize('base', [REVIEW_SCHEMA, REVIEW_SCHEMA_BLIND])
def test_actual_rereview_schema_remains_native_without_changing_original_contract(
        sdk_clients, tmp_path, base):
    schema = _withdrawal_schema(base)
    snapshot = deepcopy(schema)
    b = _direct(sdk_clients, tmp_path, token_cap=65536)
    _reply(b, _encode(_minimal(schema), schema))
    result = b.client.generate_structured('Original re-review schema', schema)
    assert result.result['counter_direction'] in ('supports_vuln', 'refutes_vuln')
    request, = b.state['requests']
    tool = json.loads(request.content)['tools'][0]
    assert tool['strict'] is True and schema == snapshot
    claims = tool['input_schema']['properties']['__raptor_optional_json']
    assert 'maxItems' not in claims
    assert claims['type'] == 'string'
    assert json.dumps(schema['properties']['claim_withdrawals'], sort_keys=True,
                      ensure_ascii=True, separators=(',', ':')) in _system_text(json.loads(request.content))
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize('fault', ['valid', 'too-many', 'long-premise', 'long-reason', 'too-many-anchors', 'no-anchors'])
def test_native_rereview_keeps_original_withdrawal_bounds_and_no_proof_authority(
        sdk_clients, tmp_path, fault):
    from core.audit.tests.test_claim_withdrawal import case, evaluate
    definition, fragment, proposal = case()
    if fault == 'long-premise': proposal['corrected_premise'] = 'x' * 1025
    if fault == 'long-reason': proposal['reason'] = 'x' * 2049
    if fault == 'too-many-anchors': proposal['source_anchors'] *= 9
    if fault == 'no-anchors': proposal['source_anchors'] = []
    proposals = [proposal] * (33 if fault == 'too-many' else 1)
    schema = _withdrawal_schema(REVIEW_SCHEMA)
    payload = _minimal(schema)
    payload['claim_withdrawals'] = proposals
    b = _direct(sdk_clients, tmp_path, token_cap=65536)
    _reply(b, _encode(payload, schema))
    response = b.client.generate_structured('Exact delivered claims and source fragment', schema)
    result = evaluate(response.result['claim_withdrawals'], [definition], fragment)
    request, = b.state['requests']
    assert json.loads(request.content)['tools'][0]['strict'] is True
    if fault == 'valid':
        accepted, = result['accepted']
        assert accepted['adjudication'] == 'model_withdrawn'
        assert 'refuted' not in accepted and 'receipts' not in accepted
        assert result['rejected'] == []
    else:
        assert result['accepted'] == [] and result['rejected']
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize('raw', ['{', '{"a":1,"a":2}', 'NaN', '[1,' ])
def test_audited_compact_optional_json_refuses_malformed_values(raw):
    from pydantic import ValidationError
    from core.llm.providers import _dict_schema_to_pydantic
    projection = project_strict_schema(REVIEW_SCHEMA)
    model = wire_response_model(_dict_schema_to_pydantic(REVIEW_SCHEMA), projection)
    value = _encode(_minimal(REVIEW_SCHEMA), REVIEW_SCHEMA)
    value['__raptor_optional_json'] = raw
    with pytest.raises(ValidationError):
        model.model_validate(value)


def test_audited_wire_grammar_has_no_nested_optional_request_expansion():
    projection = project_strict_schema(REVIEW_SCHEMA)
    wire = json.loads(projection.wire_json)
    assert projection.json_optionals
    assert set(wire['properties']) == set(REVIEW_SCHEMA['required']) | {'__raptor_optional_json'}
    assert wire['properties']['__raptor_optional_json']['type'] == 'string'
    # Required counter fields remain grammar-enforced, never JSON-text slots.
    assert wire['properties']['counter_direction'] == REVIEW_SCHEMA['properties']['counter_direction']


def test_compact_nonnullable_optional_cannot_turn_null_into_omission():
    from pydantic import ValidationError
    from core.llm.providers import _dict_schema_to_pydantic
    projection = project_strict_schema(REVIEW_SCHEMA)
    model = wire_response_model(_dict_schema_to_pydantic(REVIEW_SCHEMA), projection)
    value = _encode(_minimal(REVIEW_SCHEMA), REVIEW_SCHEMA)
    value['__raptor_optional_json'] = '{"caller_context_requests":null}'
    with pytest.raises(ValidationError):
        model.model_validate(value)


@pytest.mark.parametrize('extra', [{'status': 'clean'}, {'invented': True}])
def test_optional_transport_cannot_reissue_required_or_foreign_fields(extra):
    from pydantic import ValidationError
    from core.llm.providers import _dict_schema_to_pydantic
    projection = project_strict_schema(REVIEW_SCHEMA)
    model = wire_response_model(_dict_schema_to_pydantic(REVIEW_SCHEMA), projection)
    value = _encode(_minimal(REVIEW_SCHEMA), REVIEW_SCHEMA)
    value['__raptor_optional_json'] = json.dumps(extra)
    with pytest.raises(ValidationError):
        model.model_validate(value)


def test_nested_required_hypothesis_preserves_original_optional_types():
    from core.llm.providers import _dict_schema_to_pydantic
    from pydantic import ValidationError
    original = REVIEW_SCHEMA['properties']['hypotheses']['items']
    payload = _minimal(REVIEW_SCHEMA)
    hypothesis = _minimal(original)
    hypothesis['counter_scope'] = 'local'
    payload['hypotheses'] = [hypothesis]
    projection = project_strict_schema(REVIEW_SCHEMA)
    model = wire_response_model(_dict_schema_to_pydantic(REVIEW_SCHEMA), projection)
    wire = _encode(payload, REVIEW_SCHEMA)
    assert json.loads(wire['hypotheses'][0]['__raptor_optional_json'])['counter_scope'] == 'local'
    assert model.model_validate(wire).hypotheses[0].counter_scope == 'local'
    wire['hypotheses'][0]['__raptor_optional_json'] = '{"counter_scope":"invented"}'
    with pytest.raises(ValidationError):
        model.model_validate(wire)


def test_managed_anthropic_strict_uses_original_prepared_owner_and_quote(
        sdk_clients, tmp_path, monkeypatch):
    b = _direct(sdk_clients, tmp_path, retries=1)
    # The fixture remains MockTransport; selecting the managed SDK URL must
    # preserve the same original prepared admission and completed accounting.
    b.provider.client.base_url = 'http://_/anthropic'
    monkeypatch.setenv('RAPTOR_LLM_SOCKET', str(tmp_path / 'fixture-only.sock'))
    owners, quotes = _observe_real_prepared_owners(monkeypatch)
    _reply(b, {'answer': 'bounded', 'counter_direction': 'independent counterexample'})
    result = b.client.generate_structured('MANAGED_SOURCE_UNCHANGED', SCHEMA)
    request, = b.state['requests']
    body = json.loads(request.content)
    tool, = body['tools']
    assert tool['strict'] is True
    assert tool['input_schema'] == json.loads(project_strict_schema(SCHEMA).wire_json)
    assert 'counter_direction' in tool['input_schema']['required']
    assert result.result['counter_direction'] == 'independent counterexample'
    prepared, quote = quotes[0]
    assert len(owners) == len(quotes) == 1
    assert prepared.content == request.content
    assert quote.reservation_usd > 0 and quote.reservation_tokens > 0
    assert owners[0].admitted and owners[0]._closed.is_set()
    assert b.client.pending_usage_reservations == []


@pytest.mark.parametrize('route', ['http://_/bedrock/mantle', 'https://custom.invalid'])
def test_managed_native_strict_excludes_other_sdk_routes(
        sdk_clients, tmp_path, monkeypatch, route):
    b = _direct(sdk_clients, tmp_path, retries=1)
    b.provider.client.base_url = route
    monkeypatch.setenv('RAPTOR_LLM_SOCKET', str(tmp_path / 'fixture-only.sock'))
    _reply(b, {'answer': 'bounded', 'counter_direction': 'original validator'})
    from core.llm.anthropic_strict_tools import native_haiku_surface
    import anthropic
    assert not native_haiku_surface(b.provider, anthropic)
    if route == 'http://_/bedrock/mantle':
        # An Anthropic provider cannot acquire a Bedrock prepared route.
        with pytest.raises(LLMCallAdmissionRefused, match='unsupported route'):
            b.client.generate_structured('CUSTOM_ROUTE', SCHEMA)
        assert b.state['requests'] == []
    else:
        b.client.generate_structured('CUSTOM_ROUTE', SCHEMA)
        request, = b.state['requests']
        assert 'strict' not in json.loads(request.content)['tools'][0]


@pytest.mark.parametrize('base,withdrawals,expected_hash', [
    (REVIEW_SCHEMA, False, 'fe1a7539c562565a6cac0a65773d30e0475a42a27ce61fd61873fa152dfff53a'),
    (REVIEW_SCHEMA_BLIND, False, 'a03b21c4e851b607860d0257b566a777e083eae4a45502d675e2aeca1f1a3a7c'),
    (REVIEW_SCHEMA, True, '393771eeae5d7b47ba95acdb074d7342dabaf8f67148edd36fa28eae211d893b'),
    (REVIEW_SCHEMA_BLIND, True, '8e0611656820f92d441df1748c00f7d871feee25c77d4673ca20cdf7e2143b4b'),
])
def test_current_declared_review_variants_match_reviewed_transport_manifest(
        base, withdrawals, expected_hash):
    from core.llm.anthropic_strict_tools import _AUDITED_REVIEW_SCHEMAS
    schema = _withdrawal_schema(base) if withdrawals else deepcopy(base)
    before = deepcopy(schema)
    projection = project_strict_schema(schema)
    assert projection.original_sha256 == expected_hash
    assert expected_hash in _AUDITED_REVIEW_SCHEMAS
    assert len(_AUDITED_REVIEW_SCHEMAS) == 4
    assert projection.json_optionals and schema == before
    assert len(projection.projected_bounds) == (7 if withdrawals else 3)
    assert json.loads(projection.original_json) == schema


@pytest.mark.parametrize('mutation', ['description', 'caller-bound'])
def test_foreign_review_mutation_cannot_inherit_reviewed_transport_proof(mutation):
    schema = deepcopy(REVIEW_SCHEMA)
    if mutation == 'description':
        schema['properties']['status']['description'] += ' Foreign unreviewed contract.'
    else:
        schema['properties']['caller_context_requests']['maxItems'] = 5
    before = deepcopy(schema)
    with pytest.raises(NativeStrictSchemaUnavailable, match='original owner proof'):
        project_strict_schema(schema)
    assert schema == before


@pytest.mark.parametrize('base,withdrawals,previous_hash', [
    (REVIEW_SCHEMA, False, '95ecf7248039cc4b9a4427e488bd0c0f476ef72b254787cab590e879963d9596'),
    (REVIEW_SCHEMA_BLIND, False, 'f734da6c34654a4111701dc7eb8f1a6ddec3bb939ad5f9fedfd042d989dfce53'),
    (REVIEW_SCHEMA, True, '4314661413ce42a852bee22f528076e79cb3b5d1ccc41dc0ad74229039a777bd'),
    (REVIEW_SCHEMA_BLIND, True, 'bce66fad121c782f5ccd669788077b2af20fd4106a1510547daed72c9490bcbe'),
])
def test_previous_review_contract_accounts_for_priority_and_array_guidance(base,withdrawals,previous_hash):
    schema=_withdrawal_schema(base) if withdrawals else deepcopy(base)
    priority=schema['properties']['reading_list']['items']['properties']['priority']
    assert priority['type']=='string' and set(priority)=={'type','description'}
    # Restore the previous optional enum and required-array wording. The
    # previous whole-contract digest then checks every other node and bound.
    schema['properties']['reading_list']['items']['properties']['priority']={
        'type':'string','enum':['critical','high','normal','low']}
    assert ('This field is required. Return an empty array if no '
            'hypotheses were considered.') in schema['properties']['hypotheses']['description']
    schema['properties']['hypotheses']['description'] = (
        schema['properties']['hypotheses']['description'].replace(
            'This field is required. Return an empty array if no hypotheses were considered.',
            'Do not generate empty arrays — omit if no hypotheses.'))
    import hashlib
    encoded=json.dumps(schema,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)
    assert hashlib.sha256(encoded.encode('ascii')).hexdigest()==previous_hash


@pytest.mark.parametrize('field,value',[('maxLength',32),('enum',['critical','high','normal','low'])])
def test_foreign_optional_priority_constraints_do_not_gain_owner_proof(field,value):
    schema=deepcopy(REVIEW_SCHEMA)
    schema['properties']['reading_list']['items']['properties']['priority'][field]=value
    before=deepcopy(schema)
    with pytest.raises(NativeStrictSchemaUnavailable,match='original owner proof'):
        project_strict_schema(schema)
    assert schema==before
