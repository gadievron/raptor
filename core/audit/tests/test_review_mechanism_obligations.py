"""Default guidance reaches the actual native source review without new authority."""

import json

import pytest

from core.audit.llm_review import REVIEW_SCHEMA, REVIEW_SCHEMA_BLIND, make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_anthropic_native_strict_tools import _encode, _minimal, _reply, _system_text
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize('deepen', [False, True], ids=['blind', 'deepen'])
@pytest.mark.parametrize('request_source', [False, True], ids=['no-request', 'explicit-source-request'])
def test_original_native_prompt_keeps_independent_premises_and_explicit_source_requests(
        sdk_clients, tmp_path, deepen, request_source):
    def actual_direct_factory(*args, **kwargs):
        kwargs.pop('model_name', None)
        bundle = sdk_clients('anthropic', model_name='claude-haiku-4-5-20251001', **kwargs)
        bundle.provider.config.api_base = None
        return bundle

    # The configured controlled SDK model retains its explicit16-token wire
    # cap. The original deepen producer conservatively quotes the published
    # 65536-token model envelope plus prompt/schema input before dispatch;
    # reservation headroom is not a request to increase the actual wire cap.
    token_cap = 80000
    quoted_output_envelope = 65536 if deepen else 16
    with original_native_case(actual_direct_factory, tmp_path, token_cap=token_cap,
                              study_job_call_limit=None) as (runtime, config, ctx, bundle):
        ctx['deepen'] = deepen
        schema = REVIEW_SCHEMA if deepen else REVIEW_SCHEMA_BLIND
        payload = _minimal(schema)
        payload.update(status='clean', body='No concrete defect in supplied implementation.',
                       hypothesis='', hypotheses=[], counter_hypothesis='',
                       counter_direction='refutes_vuln', verdict_rationale='No surviving concern.')
        if 'verdict_rationale' not in schema['properties']:
            payload.pop('verdict_rationale')
        if request_source:
            payload['reading_list'] = [dict(subject='foo_t', resolution='identifier',
                context='Understand the observed target declaration used by caller.', priority='normal')]
        _reply(bundle, _encode(payload, schema))
        review = make_review_fn(bundle.client, schema=REVIEW_SCHEMA,
                                blind_schema=REVIEW_SCHEMA_BLIND, escalate_clean=False,
                                model_name=bundle.client.config.primary_model.model_name)
        selected = runtime.wrap_primary_source_review(review)
        def unit(gap):
            issued = runtime._resume_original_issued_unit(runtime._gap_key(gap))
            assert issued is not None
            return selected(ctx, config)
        result = runtime.wrap_unit(unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        assert result.status == 'clean'  # Guidance never manufactures a positive.
        wire, = bundle.state['requests']
        body = json.loads(wire.content)
        assert body["max_tokens"] == bundle.client.config.primary_model.max_tokens == 16
        quoted_tokens, = bundle.state["original_source_quote_tokens"]
        assert quoted_output_envelope < quoted_tokens <= token_cap
        assert bundle.client.config.primary_model.max_tokens == 16
        system = _system_text(body)
        assert 'Missing information proves neither safety nor a bug' in system
        assert 'Refuting one mechanism does not refute another' in system
        assert 'Bind each lock, RCU read-side scope and reference count to the exact resource' in system
        assert 'Rejecting an incorrect detector trace does not establish whole-object safety' in system
        assert 'do not invent either a lifetime guarantee or a defect' in system
        assert 'RETURN-VALUE DOMAINS: Check every return path' in system
        assert 'an explicitly supported sentinel convention is not by itself a bug' in system
        assert 'relevant bounded source rather than assuming safety or exploitability' in system
        assert 'Allocating a descriptor or container does not establish allocation or copying' in system
        assert 'rather than assuming a deep copy' in system
        assert 'A copy separates only the bytes actually copied on the executed branch' in system
        assert 'Deliberately chosen external input is not by itself caller misuse' in system
        assert 'Do not turn caller validation or missing code into a study subject' not in system
        # Original optional field schema travels in the system contract,
        # while the compact native grammar carries one JSON presence slot.
        assert REVIEW_SCHEMA['properties']['reading_list']['description'] in system
        assert '__raptor_optional_json' in body['tools'][0]['input_schema']['properties']
        assert 'An arithmetic bound does not establish writable ownership' in system
        assert 'An observed target-source callee identifier is also eligible' in system
        assert 'the correct verdict is clean, not finding' not in system
        assert body['tools'][0]['strict'] is True
        assert bundle.client.config.max_tokens_per_scan == token_cap
        assert bundle.client.config.max_cost_per_scan == 0.12
        assert bundle.client.config.primary_model.max_tokens == 16
        assert not bundle.client.pending_usage_reservations
        requests = list(runtime._requests.values())
        assert len(requests) == int(request_source)
        if request_source:
            request, = requests
            assert request.kind == 'target_study'
            assert request.subject == 'foo_t'
            assert request.origin.file == 'unit.py'
            assert request.origin.source_identity is not None
        assert runtime.study_jobs_enabled is False
