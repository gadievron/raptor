"""Prompt/schema consistency via real SDK MockTransport; no model-quality claim."""
import json

import pytest
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


SYNTHETIC_CONTEXTS = [
    ('unit.c', 'quantity', 'unsigned long quantity(int n) { return n; }',
     'A representation conversion and a separate multiplication are different candidate mechanisms.'),
    ('unit.php', 'recordSize',
     'function recordSize($input, $db) { $db->exec("SELECT item FROM items WHERE size=" . strlen($input)); }',
     'The query expression must be assessed separately from an unsupported authorization allegation.'),
]


@pytest.mark.parametrize('file,function,source,body', SYNTHETIC_CONTEXTS)
@pytest.mark.parametrize('status', ['clean', 'suspicious'])
def test_primary_mechanism_schema_and_prompt_reach_sdk_without_reclassification(
        sdk_clients, tmp_path, file, function, source, body, status):
    target, out = tmp_path / 'target', tmp_path / 'run'
    target.mkdir(); out.mkdir()
    # The class is controlled response metadata, deliberately independent of
    # the synthetic source. Its unchanged transport is the assertion, never
    # an expected diagnosis or a claim that the class fits this program.
    supplied = {'status':status, 'cwe':'CWE-20', 'body':body,
        'hypothesis':'Controlled primary claim for transport regression.',
        'hypotheses':[{'mechanism':'Controlled primary claim for transport regression.', 'confidence':'high'}],
        'verdict_rationale':'Controlled response; evidence and classification are not adjudicated here.',
        'counter_hypothesis':'', 'counter_direction':'refutes_vuln',
        'reading_list':[], 'language_reference_requests':[], 'caller_context_requests':[]}
    bundle = sdk_clients('anthropic', run_dir=out, cap=2, max_calls=1,
        token_cap=300000, model_name='claude-haiku-4-5-20251001', max_output_tokens=8192)
    captured = []
    def wire(request):
        captured.append(json.loads(request.content))  # body only, never headers
    def transform(response):
        for block in response['content']:
            if block['type'] == 'tool_use': block['input'] = supplied.copy()
            elif block['type'] == 'text': block['text'] = json.dumps(supplied)
        return response
    bundle.state['handler'], bundle.state['transform'] = wire, transform
    ctx = {'file':file, 'function':function, 'line_start':1, 'line_end':1,
           'source':source}
    outcome = make_review_fn(bundle.client)(ctx, OrchestratorConfig(target_path=target,out_dir=out))
    request, = captured
    assert request['model'] == 'claude-haiku-4-5-20251001'
    tool, = request['tools']
    cwe_description = tool['input_schema']['properties']['cwe']['description']
    assert 'primary hypothesis' in cwe_description
    assert 'prevented or refuted mechanism must not lend' in cwe_description
    assert 'arithmetic in a calculation and a representation conversion' in cwe_description
    system = request.get('system', '')
    if isinstance(system, list):
        system = '\n'.join(part.get('text','') for part in system)
    assert 'PRIMARY MECHANISM CONSISTENCY' in system
    assert 'new allegation needs its own supported requirement and violation' in system
    assert 'declaring caller responsibility does not establish a downstream validation check' in system
    assert 'nor a taxonomy choice establishes a defect' in system
    user_text = json.dumps(request['messages'])
    assert function in user_text  # actual context formatter reached SDK
    assert outcome.review_result['cwe'] == supplied['cwe']
    assert outcome.review_result['status'] == status and outcome.status == status
    assert outcome.review_result['hypothesis'] == supplied['hypothesis']
    assert outcome.review_result['body'] == supplied['body']
    store = bundle.client._attempt_reservation_store
    assert store.pending() == [] and store.gap is None
    reported, = store.reported()
    assert reported['call_class'] == 'review'
