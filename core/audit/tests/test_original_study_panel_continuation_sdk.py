"""UNRUN original source-study -> native panel -> durable G/report controls.

Only optional detector DATA is suppressed. Original study dispatch, SDK input
receiver, formatter, material binding, allocator, workers, native members,
collector, journal, final CAS and real close execute unchanged when admitted.
"""
from collections import Counter
from contextlib import ExitStack
from copy import copy
import hashlib
import json
import re
import sys
import threading
from time import monotonic
from types import FunctionType

import pytest

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as producer
from core.audit import original_panel_handoff as panel
from core.audit import primary_review_input as primary
from core.audit.llm_review import make_review_fn, REVIEW_SCHEMA
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.audit.run_lock import acquire_run_lock
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('semantic_cap', [None, 2], ids=['physical-only', 'semantic2'])
@pytest.mark.parametrize('fault', [None, 'changed-status', 'clean-return', 'null-return', 'ihv', 'stronger-prior', 'mixed-history',
    'copy-reservation', 'copy-handoff', 'copy-packet', 'copy-main-outcome',
    'copy-work-item', 'context-copy', 'copy-dispatch',
    'policy-drift', 'source-after-ACK', 'owner-after-ACK', 'material-final',
    'counter-stage', 'counter-ACK', 'unknown-usage', 'partial-unknown',
    'postprocess-cancel', 'publication-cancel', 'commit-cancel', 'cost-mutation'])
def test_original_study_answer_reaches_reserved_native_panel_and_report(
        tmp_path, monkeypatch, sdk_clients, semantic_cap, fault, failure_variant=None, control_variant=None):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS', '1024')
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    target = tmp_path / 'target'
    out = tmp_path / 'out'
    target.mkdir()
    stronger = fault in ('stronger-prior', 'mixed-history')
    function_line = 5 if stronger else 3
    code = ('class foo_t:\n    pass\ndef g():\n    return 1\ndef f():\n    g()\n    return foo_t()\n' if stronger else
        'class foo_t:\n    pass\ndef f():\n    return foo_t()\n')
    if control_variant=='unrelated-publication':
        code+='\ndef unrelated():\n    return 0\n'
    (target / 'unit.py').write_text(code)
    inventory = {'target_path': str(target), 'files': [{'path': 'unit.py',
        'sha256': hashlib.sha256((target / 'unit.py').read_bytes()).hexdigest(),
        'language': 'python', 'items': [{'kind': 'function', 'name': 'f',
            'line_start': function_line, 'line_end': function_line + (2 if stronger else 1), 'sloc': 3 if stronger else 2},
            {'kind': 'class', 'name': 'foo_t', 'line_start': 1, 'line_end': 2, 'sloc': 2}]}]}
    checklist = {'target_path': str(target), 'files': [{**inventory['files'][0],
        'items': inventory['files'][0]['items'][:1]}]}
    if control_variant=='unrelated-publication':
        other={'kind':'function','name':'unrelated','line_start':6,'line_end':7,'sloc':2}
        inventory['files'][0]['items'].append(other)
        checklist['files'][0]['items'].append(other)
    save_checklist(out, checklist)
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
        'checkpoint_io_timeout_s': 30.0})
    lock = acquire_run_lock(out, 'original sourced study panel')
    assert lock is not None
    calls = Counter()
    observed = {}
    receipts = []
    native_returns = []
    local = threading.local()
    protected = KeyboardInterrupt('original study publication cancellation')
    secondary = KeyboardInterrupt('original secondary study retention cancellation')
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    terminal=LLMBudgetExceededError('actual original study governor cause')
    if failure_variant is not None:
        from core.audit import original_study_failure_data as failure_data
    count_lock = threading.Lock()
    study_prepared=threading.Event();unrelated_published=threading.Event()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=65000, model_name=MODEL)
        def wire(request):
            body = json.loads(request.content)
            properties = body['tools'][0]['function']['parameters']['properties']
            text = '\n'.join(str(row.get('content', '')) for row in body['messages'])
            active_receipt=primary._active_primary.get()
            kind = ('study' if 'subject_answers' in properties else
                'unrelated' if active_receipt is not None and active_receipt.owner.occurrence[1]=='unrelated' else
                'continuation' if active_receipt is not None and observed.get('reservation') is not None
                    and active_receipt.owner.pass_id==observed['reservation'].packet.pass_id else 'initial')
            local.kind = kind
            local.text = text
            with count_lock:
                calls[kind] += 1
                local.ordinal = calls[kind]
            if kind == 'study':
                assert 'class foo_t' in text
                assert body.get('stream') in (None, False)
                token=observed['source_dispatch']
                runtime=observed['dispatch_runtime']
                assert runtime.original_ordinary_study_dispatch_current(observed['dispatch_requests'],token)
                with bundle.client._stats_lock:
                    active=tuple(bundle.client._prepared_resource_reservations)
                rows=[row for row in bundle.client._attempt_reservation_store.pending()
                    if row['attempt_id'] in active and row['work_id']==token.lease_id]
                assert len(rows)==1 and 0<rows[0]['reservation_tokens']<=65000
                assert 0<=rows[0]['reservation_usd']<=.12
                assert (runtime._study_jobs is None) is (semantic_cap is None)
            else:
                receipt = primary._active_primary.get()
                assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
                receipts.append(receipt)
            if kind=='unrelated' and control_variant=='unrelated-publication':
                assert study_prepared.wait(120),'actual study continuation was not prepared'
            if kind=='continuation':
                assert ('Concatenation and formatted strings construct text' in text
                    if control_variant=='reference-only' else 'Actual bound study declaration' in text)
            if kind == 'continuation' and (fault == 'unknown-usage'
                    or fault == 'partial-unknown' and local.ordinal == 2):
                bundle.state['usage'] = 'missing'
        def transform(response):
            if local.kind == 'study':
                request_ids = list(dict.fromkeys(re.findall(r'"request_id"\s*:\s*"([^"]+)"', local.text)))
                material_ids = list(dict.fromkeys(re.findall(r'"material_id"\s*:\s*"([^"]+)"', local.text)))
                assert request_ids and material_ids
                observed['study_request_ids'] = set(request_ids)
                payload = {'subject_answers': [{'request_id': request_id, 'status': 'partial',
                    'explanation': 'Actual bound study declaration explains construction; callers remain unknown.',
                    'reason': 'No target correctness or safety proof.', 'material_ids': material_ids}
                    for request_id in request_ids]}
            else:
                later = local.kind == 'continuation'
                clean = (local.kind=='unrelated' or later and fault in ('clean-return', 'null-return', 'stronger-prior', 'mixed-history') or not later and fault == 'changed-status')
                payload = {'status': 'clean' if clean else 'suspicious',
                    'body': ('' if later and fault == 'null-return' else
                        'Actual study continuation; no safety proof.' if later else 'Prior concern requires declaration.'),
                    'hypothesis': '' if clean else 'return value from g is discarded' if stronger else 'construction does not establish caller validation',
                    'reading_list': [] if later else [{'subject': 'foo_t', 'context': 'construction'}]}
            if control_variant=='reference-only':
                payload['reading_list']=[]
                payload['language_reference_requests']=[] if local.kind=='continuation' else [
                    {'topic':'string composition','entry_id':'python.string-composition',
                     'needed_for':'Interpret the supplied source-language operation; no target safety proof.'}]
                if local.kind=='continuation':payload['body']='Actual reference continuation; no safety proof.'
            if local.kind=='unrelated':
                payload.update(body='Independent actual unrelated review.',reading_list=[],hypothesis='')
            if stronger:
                payload['language_reference_requests'] = []
            if stronger and local.kind == 'initial':
                payload['cwe'] = 'CWE-252'
                if fault == 'mixed-history':
                    payload['hypotheses'] = [
                        {'mechanism': 'return value from g is discarded', 'cwe': 'CWE-252', 'confidence': 'high'},
                        {'mechanism': 'construction does not establish caller validation', 'cwe': 'CWE-20', 'confidence': 'medium'}]
            if fault == 'mixed-history' and local.kind == 'continuation':
                from core.audit.review_claims import read_history
                history=read_history(observed['prior'].review_result['review_claims'])
                claims=[row for intake in history['intakes'] for row in intake['claims']]
                reference=next(row['reference'] for row in claims
                    if row['hypothesis']['mechanism']=='construction does not establish caller validation')
                fragment=re.search(r'Source fragment:\*\* ([a-f0-9]{32})',local.text)
                assert fragment is not None and reference['revision_id'] in local.text
                payload['claim_withdrawals']=[{'claim_id':reference['claim_id'],
                    'revision_id':reference['revision_id'],'corrected_premise':'Withdraw only unsupported construction concern.',
                    'reason':'The independently supported return handling claim remains.',
                    'source_anchors':[{'fragment_id':fragment.group(1),'line_start':function_line,
                        'line_end':function_line+2}],'remaining_unknowns':[]}]
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return response
        bundle.state['handler'] = wire
        bundle.state['transform'] = transform
        schema = {**SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status': {'type': 'string', 'enum': ['clean', 'suspicious']},
            'hypothesis': {'type': 'string'},
            'hypotheses': REVIEW_SCHEMA['properties']['hypotheses'],
            'cwe': REVIEW_SCHEMA['properties']['cwe'],
            'language_reference_requests': REVIEW_SCHEMA['properties']['language_reference_requests']}}
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory,
            models=[MODEL], multi_model=False, review_passes=2, profile='deployed',
            max_workers=2 if control_variant=='unrelated-publication' else 1, resume=False, batch_sloc_threshold=0,
            prefilter=False, prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, immediate_verify=fault == 'ihv' or stronger, sweep_validate_findings=False,
            deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, study_job_call_limit=semantic_cap, max_seconds=600)
        checker_calls = []
        if config.immediate_verify:
            monkeypatch.setattr(orch, '_get_llm_client', lambda *a: None)
            monkeypatch.setattr(orch, '_gather_library_candidates', lambda *a: [])
            monkeypatch.setattr(orch, '_correlated_mech_detector_tool', lambda *a: None)
            monkeypatch.setattr(orch, '_try_bound_ihv_synthesis', lambda *a, **k: None)
            if stronger:
                from core.audit.sweep import SweepResult
                supported = tmp_path / 'supported-return.yaml'
                supported.write_text('rules: []\n# scripted checker transport\n')
                unverified = tmp_path / 'unverified-construction.yaml'
                unverified.write_text('rules: []\n# scripted inconclusive transport\n')
                monkeypatch.setattr(orch, '_hypothesis_to_tool_chain', lambda hypothesis, *a, **k:
                    [{'type': 'semgrep', 'config': {'rule': str(supported if 'return value from g' in hypothesis else unverified)}}])
                def checker(**kwargs):
                    confirmed = kwargs['rule_config'] == str(supported)
                    checker_calls.append(confirmed)
                    return SweepResult(tool='semgrep', file_path=kwargs['file_path'],
                        function_name=kwargs['function_name'], outcome='confirmed' if confirmed else 'inconclusive',
                        rule_id='original-study-scripted-checker-transport', matches=[{'line': function_line}] if confirmed else [])
                monkeypatch.setattr(orch, 'run_semgrep_sweep', checker)
            else:
                monkeypatch.setattr(orch, '_hypothesis_to_tool_chain', lambda *a, **k: [])
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        config.run_deadline_monotonic = monotonic() + 600
        review = make_review_fn(bundle.client, model_name=MODEL, schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            escalate_clean=False, original_review_passes=2)
        config.review_fns_by_model = {MODEL: review}
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        from core.coverage import ordinary_commit
        from core.audit import executor as actual_executor
        original_profile = sys.getprofile()
        original_threads = threading.getprofile()
        def observe(frame, event, value):
            if failure_variant is not None:
                if (event=='return' and frame.f_code is failure_data._ACCESS.__code__
                        and frame.f_locals.get('action')=='retain' and value is not None):
                    # PY_UNWIND is reported as return(None): a refused original
                    # issuance did not return a receipt. A successful retain
                    # returns precisely its original seven-field row.
                    assert type(value) is tuple and len(value)==7
                    assert value is frame.f_locals['row']
                    observed['failure_receipt_issued']=True
                    result=observed['result'];prior=observed['prior']
                    assert failure_data.original_study_failure_snapshot(result,config,prior) is not None
                    with pytest.raises(primary.SourceFoundationUnavailable):
                        g.require_original_completion_or_publication(prior)
                    if failure_variant=='receipt-copy':
                        cells=dict(zip(failure_data._ACCESS.__code__.co_freevars,
                            (cell.cell_contents for cell in failure_data._ACCESS.__closure__)))
                        original=cells['retained'][id(prior)]
                        copied=tuple(list(original))
                        assert copied is not original and copied==original
                        cells['retained'][id(prior)]=copied
                        try:
                            assert failure_data.original_study_failure_snapshot(result,config,prior) is None
                            observed['copied_receipt_denied']=True
                        finally:cells['retained'][id(prior)]=original
                    if failure_variant=='persistence-cancel' and 'secondary' not in observed:
                        observed['secondary']=secondary
                        raise secondary
                if (event=='return' and frame.f_code is failure_data._SEAL[7][0][2].__code__):
                    parent=frame.f_back
                    if parent is not None and parent.f_code is failure_data.retain_original_study_failure.__code__:
                        assert failure_data.original_study_failure_snapshot(
                            observed['result'],config,observed['prior']) is None
                        observed['durable_before_issue_denied']=True
                        if failure_variant=='before-issue-copy':
                            cells=dict(zip(failure_data._ACCESS.__code__.co_freevars,
                                (cell.cell_contents for cell in failure_data._ACCESS.__closure__)))
                            # Even an equal-looking private-table row lacks the
                            # independently issued receipt identity.
                            guessed=(parent.f_locals['issued'],parent.f_locals['returned'],
                                parent.f_locals['error'],parent.f_locals['snapshot'],
                                parent.f_locals['payload'],parent.f_locals['expected'],parent.f_locals['ack'])
                            cells['retained'][id(observed['prior'])]=guessed
                            try:
                                assert failure_data.original_study_failure_snapshot(
                                    observed['result'],config,observed['prior']) is None
                                observed['preissue_denied']=True
                            finally:cells['retained'].pop(id(observed['prior']))
                        if failure_variant=='retention-secondary-cancel' and 'secondary' not in observed:
                            observed['secondary']=secondary
                            raise secondary
            if (event=='call' and frame.f_code is AuditKnowledgeRuntime.close.__code__
                    and failure_variant in ('close-selected-cell','close-namespace')
                    and frame.f_locals.get('self') is observed.get('runtime') and 'close_poison' not in observed):
                assert observed.get('failure_receipt_issued') is True
                if failure_variant=='close-selected-cell':
                    cells=dict(zip(AuditKnowledgeRuntime.close.__code__.co_freevars,AuditKnowledgeRuntime.close.__closure__))
                    cell=cells['study_failure_cleanup_custody']
                    observed['close_poison']=(cell,cell.cell_contents)
                    cell.cell_contents=False
                else:
                    original=g._STUDY_FAILURE_CUSTODY
                    del g._STUDY_FAILURE_CUSTODY
                    observed['close_poison']=original
            if (event=='return' and frame.f_code is AuditKnowledgeRuntime.close.__code__
                    and frame.f_locals.get('self') is observed.get('runtime')
                    and 'close_poison' in observed and 'close_restored' not in observed):
                observed['study_close_revoked']=all(not mapping for mapping in failure_data._CUSTODY[1:])
                try:
                    assert observed['study_close_revoked'] is True
                finally:
                    if failure_variant=='close-selected-cell':
                        cell,original=observed['close_poison'];cell.cell_contents=original
                    else:g._STUDY_FAILURE_CUSTODY=observed['close_poison']
                    observed['close_restored']=True
            if (failure_variant=='post-reader-prior-mutation' and event=='return'
                    and frame.f_code is failure_data._observed_frontier.__code__
                    and frame.f_back is not None and frame.f_back.f_code is failure_data.retain_original_study_failure.__code__
                    and 'expected' in frame.f_back.f_locals and 'late_prior_mutation' not in observed):
                observed['prior'].body+=' changed after last journal reader'
                observed['late_prior_mutation']=True
            if (failure_variant=='post-reader-prior-mutation' and event=='call'
                    and frame.f_code is AuditKnowledgeRuntime.close.__code__
                    and frame.f_locals.get('self') is observed.get('runtime')):
                assert observed.get('failure_receipt_issued') is not True
                assert not failure_data._CUSTODY[3] and not failure_data._CUSTODY[4]
                assert observed['prior'].body==observed['prior_material'][0]+' changed after last journal reader'
                observed['prior'].body=observed['prior_material'][0]
                observed['late_prior_no_receipt']=True
            if (event=='return' and frame.f_code is actual_executor._is_budget_stop.__code__
                    and value is True and failure_variant is not None):
                observed['actual_budget_stop']=frame.f_locals['exc']
            if (event=='return' and frame.f_code is orch._tally_outcome.__code__
                    and control_variant=='unrelated-publication'
                    and frame.f_locals['outcome'].function=='unrelated'):
                other=frame.f_locals['outcome'];current=frame.f_locals['result']
                assert study_prepared.is_set() and calls['continuation']==0
                assert observed.get('unrelated_ACK') is True
                assert any(row is other for row in current.outcomes)
                assert g.require_original_completion_or_publication(other) is not None
                unrelated_published.set()
            if event == 'return' and frame.f_code is AuditKnowledgeRuntime.begin_original_ordinary_source_dispatch.__code__:
                if value[0] is not None:
                    observed['source_dispatch'] = value[0]
                    observed['dispatch_requests'] = frame.f_locals['requests']
                    observed['dispatch_runtime'] = frame.f_locals['self']
            if event == 'return' and frame.f_code is panel.capture_original_member_return.__code__ and value is True:
                native_returns.append(frame.f_locals['receipt'])
            if event == 'return' and frame.f_code is producer.capture_original_caller_reservation.__code__:
                reservation = frame.f_locals['reservation']
                if id(reservation) in producer._SCHEDULED:
                    observed['runtime'] = frame.f_locals['runtime']
                    observed['reservation'] = reservation
                    assert frame.f_locals['required_calls'] == 2
                    if control_variant in ('counterfeit-fail','counterfeit-complete') or fault == 'policy-drift':
                        allocation = frame.f_back
                        assert allocation is not None
                        assert allocation.f_code is AuditKnowledgeRuntime._reserve_cycle.__code__
                        assert allocation.f_globals is AuditKnowledgeRuntime._reserve_cycle.__globals__
                        assert allocation.f_locals['self'] is frame.f_locals['runtime']
                        assert allocation.f_locals['reservation'] is reservation
                        assert allocation.f_locals['required_calls'] == frame.f_locals['required_calls']
                        cycle = allocation.f_locals['cycle']
                    if control_variant in ('counterfeit-fail','counterfeit-complete'):
                        runtime=frame.f_locals['runtime']
                        original=producer._SCHEDULED[id(reservation)]
                        started=cycle.started
                        copied=copy(reservation)
                        if control_variant=='counterfeit-fail':
                            assert runtime.fail(copied,'counterfeit terminal') is False
                        else:
                            assert runtime.complete(copied,{}) is False
                        assert producer._SCHEDULED[id(reservation)] is original
                        assert producer._SCHEDULED_PINS[id(reservation)] is original
                        assert cycle.started==started==1
                        observed['counterfeit_terminal_denied']=True
                    if fault == 'policy-drift':
                        cycle.max_model_calls += 1
                        observed['fault'] = fault
            if event == 'return' and frame.f_code is producer.prepare_original_caller_panel.__code__ and value is not None:
                observed['handoff'] = value
                observed['prior'] = frame.f_locals['prior']
                observed['prior_material'] = (observed['prior'].body, observed['prior'].hypothesis)
                observed['result'] = frame.f_locals['result']
                if control_variant=='unrelated-publication':
                    study_prepared.set()
                    assert unrelated_published.wait(120),'unrelated genuine publication blocked by study preparation'
                    observed['unrelated_published_while_study_prepared']=True
            if event == 'call' and frame.f_code is producer.prepare_original_caller_panel.__code__:
                observed['result'] = frame.f_locals['result']
                observed['prior'] = frame.f_locals['prior']
                observed['prior_material'] = (observed['prior'].body, observed['prior'].hypothesis)
                if fault == 'copy-reservation':
                    frame.f_locals['reservation'] = copy(frame.f_locals['reservation'])
                    observed['fault'] = fault
            if event == 'call' and frame.f_code is producer._WORKER_CODE and fault == 'copy-work-item':
                frame.f_locals['item'] = tuple(list(frame.f_locals['item']))
                observed['fault'] = fault
            if event == 'call' and frame.f_code is producer.bind_original_context_panel_worker.__code__ and fault == 'context-copy':
                frame.f_back.f_locals['ctx'] = dict(frame.f_back.f_locals['ctx'])
                observed['fault'] = fault
            if event == 'call' and frame.f_code is producer.invoke_original_caller_panel.__code__:
                handoff = frame.f_locals['value']
                if handoff is not None and fault == 'copy-dispatch':
                    dispatch = frame.f_locals['dispatch']
                    frame.f_locals['dispatch'] = FunctionType(dispatch.__code__, dispatch.__globals__,
                        dispatch.__name__, dispatch.__defaults__, dispatch.__closure__)
                    observed['fault'] = fault
                if handoff is not None and fault == 'copy-handoff':
                    frame.f_locals['value'] = copy(handoff)
                    observed['fault'] = fault
                if handoff is not None and fault == 'copy-packet':
                    object.__setattr__(handoff.reservation, 'packet', copy(handoff.reservation.packet))
                    observed['fault'] = fault
            if event == 'call' and frame.f_code is producer._MainProcessing.__enter__.__code__:
                processing = frame.f_locals['self']
                if processing.value is not None:
                    if fault == 'copy-main-outcome':
                        processing.outcome = copy(processing.outcome)
                        observed['fault'] = fault
                    if fault == 'postprocess-cancel':
                        observed['fault'] = fault
                        raise protected
            if event == 'return' and frame.f_code is g.original_live_acknowledged.__code__ and value is True:
                if (control_variant=='unrelated-publication'
                        and frame.f_locals['outcome'].function=='unrelated'):
                    observed['unrelated_ACK']=True
                parent = frame.f_back
                if parent is not None and parent.f_code is producer.publish_original_caller_panel.__code__:
                    observed['ACK'] = True
                    if failure_variant in ('budget-after-ACK','clean-budget-after-ACK'):
                        observed['failure_variant_hit']=True
                        raise OSError('owned original study callback') from terminal
                    if failure_variant=='task-budget-context':
                        observed['failure_variant_hit']=True
                        raise LLMCallAdmissionRefused('actual task not admitted') from terminal
                    if failure_variant=='schema-budget-text':
                        observed['failure_variant_hit']=True
                        raise RuntimeError('budget exceeded in a model field') from json.JSONDecodeError('budget exceeded','{}',0)
                    if fault == 'source-after-ACK':
                        with (target / 'unit.py').open('a') as stream:
                            stream.write('# source changed after genuine ACK\n')
                        observed['fault'] = fault
                    if fault == 'owner-after-ACK':
                        data = parent.f_locals['data']
                        owner = g._g_read(parent.f_locals['ticket'], 'receipt').owner
                        newer = owner.registry.begin(observed['reservation'].origin, 'f' * 32, config)
                        observed['newer'] = newer
                        observed['registry'] = owner.registry
                        observed['occurrence'] = data['occurrence']
                        observed['fault'] = fault
            if event == 'return' and frame.f_code is producer._original_counter_functions.__code__ and observed.get('ACK'):
                parent = frame.f_back
                if parent is not None and parent.f_code is producer.publish_original_caller_panel.__code__ and 'fault' not in observed:
                    handoff = observed['handoff']
                    if control_variant=='config-model-final':
                        config.models[0]=MODEL+'-late-metadata-change'
                        observed['final_policy_denied']=True
                        observed['fault']=control_variant
                        return
                    if control_variant=='semantic-policy-final':
                        config.study_job_call_limit=2 if semantic_cap is None else None
                        observed['final_policy_denied']=True
                        observed['fault']=control_variant
                        return
                    if fault == 'material-final':
                        parent.f_locals['candidate'].body += ' altered at final policy return'
                    elif fault == 'counter-stage':
                        handoff.stage = 'retired'
                    elif fault == 'counter-ACK':
                        handoff.historical_ack = tuple(list(handoff.historical_ack))
                    elif fault == 'cost-mutation':
                        parent.f_locals['candidate'].cost_usd += 1
                    else:
                        return
                    observed['fault'] = fault
            if event == 'return' and frame.f_code is ordinary_commit.write_original_commit.__code__:
                if (fault == 'publication-cancel' and frame.f_locals.get('value', {}).get('disposition')
                        == 'actual-original-study-panel-continuation'):
                    observed['fault'] = fault
                    raise protected
            if event == 'return' and frame.f_code is producer.publish_original_caller_panel.__code__ and value is not None:
                observed['publication'] = value
                if fault == 'commit-cancel' and value == 'published':
                    observed['fault'] = fault
                    raise protected
        from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
        targets = [
            (AuditKnowledgeRuntime.begin_original_ordinary_source_dispatch.__code__, ('call', 'return')),
            (AuditKnowledgeRuntime.close.__code__, ('call', 'return')),
            (actual_executor._is_budget_stop.__code__, ('call', 'return')),
            (g.original_live_acknowledged.__code__, ('call', 'return')),
            (orch._tally_outcome.__code__, ('call', 'return')),
            (ordinary_commit.write_original_commit.__code__, ('call', 'return')),
            (panel.capture_original_member_return.__code__, ('call', 'return')),
            (producer._MainProcessing.__enter__.__code__, ('call', 'return')),
            (producer._WORKER_CODE, ('call', 'return')),
            (producer._original_counter_functions.__code__, ('call', 'return')),
            (producer.bind_original_context_panel_worker.__code__, ('call', 'return')),
            (producer.capture_original_caller_reservation.__code__, ('call', 'return')),
            (producer.invoke_original_caller_panel.__code__, ('call', 'return')),
            (producer.prepare_original_caller_panel.__code__, ('call', 'return')),
            (producer.publish_original_caller_panel.__code__, ('call', 'return')),
        ]
        if failure_variant is not None:
            targets.extend((code, ('call', 'return')) for code in (
                failure_data._ACCESS.__code__,
                failure_data._observed_frontier.__code__,
                failure_data.retain_original_study_failure.__code__,
                g._CALLER_PANEL_RETAINED_CUSTODY[3][2].__code__,
            ))
        unique_targets = {}
        for code, events in targets:
            unique_targets[code] = events
        original_trace = sys.gettrace()
        prepare_code = producer.prepare_original_caller_panel.__code__
        def trace_prepare(frame, event, value):
            previous = original_trace(frame, event, value) if original_trace is not None else None
            if frame.f_code is not prepare_code:
                return previous
            def local_trace(current, kind, detail):
                nonlocal previous
                if kind == 'exception':
                    observed['prepare_exception'] = detail
                if previous is not None:
                    previous = previous(current, kind, detail)
                return local_trace
            return local_trace
        observer = TargetedFrameObserver(observe, tuple(unique_targets.items()), all_threads=True)
        observer.start()
        if fault == 'copy-reservation':
            sys.settrace(trace_prepare)
        try:
            with isolated_audit_shutdown(orch):
                if failure_variant in ('budget-after-ACK','clean-budget-after-ACK','task-budget-context','schema-budget-text'):
                    result=orch.run_orchestrator(config,review)
                elif fault in ('postprocess-cancel', 'publication-cancel', 'commit-cancel'):
                    with pytest.raises(KeyboardInterrupt) as caught:
                        orch.run_orchestrator(config, review)
                    assert caught.value is protected
                    result = observed['result']
                elif control_variant in ('config-model-final','semantic-policy-final'):
                    with pytest.raises(primary.SourceFoundationUnavailable) as final_policy_error:
                        orch.run_orchestrator(config,review)
                    # pytest's match() joins diagnostic notes to the message.
                    # Require the exact original exception argument instead,
                    # and admit only the known unavailable-report diagnostic.
                    error=final_policy_error.value
                    assert BaseException.args.__get__(error,type(error)) == (
                        'original_ordinary_G_completion_or_publication_unavailable',)
                    raw_error=BaseException.__dict__['__dict__'].__get__(error,type(error))
                    notes=dict.get(raw_error,'__notes__',())
                    assert type(notes) in (list,tuple) and all(type(note) is str for note in notes)
                    assert tuple(notes) in ((),('Original study failure report unavailable: ValueError',))
                    result=observed['result']
                elif fault in ('counter-stage', 'counter-ACK'):
                    with pytest.raises(primary.SourceFoundationUnavailable,
                            match='^original_ordinary_G_completion_or_publication_unavailable$'):
                        orch.run_orchestrator(config, review)
                    result = observed['result']
                elif fault == 'copy-reservation':
                    result = orch.run_orchestrator(config, review)
                    exception_type, exception, traceback = observed['prepare_exception']
                    assert exception_type is ValueError and type(exception) is ValueError
                    assert exception.args == ('original_caller_panel_reservation_not_current_source',)
                    assert traceback.tb_frame.f_code is prepare_code
                    del traceback
                elif fault == 'policy-drift':
                    with pytest.raises(ValueError, match='^original_caller_panel_reservation_not_issued$'):
                        orch.run_orchestrator(config, review)
                    result = observed['result']
                else:
                    result = orch.run_orchestrator(config, review)
        finally:
            if fault == 'copy-reservation':
                sys.settrace(original_trace)
            observer.close()
            assert sys.getprofile() is original_profile
            assert threading.getprofile() is original_threads
        store = bundle.client._attempt_reservation_store
        runtime = observed['runtime']
        assert runtime._closed and not runtime._active and not runtime._active_units
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert not producer._ISSUED and not producer._HANDOFF_PINS and not producer._SCHEDULED
        assert not producer._SCHEDULED_PINS and not producer._CALLER_SESSIONS
        assert not producer._CALLER_SESSION_PINS and not producer._RETAINED_RECEIPTS
        assert calls['initial'] == 2 and calls['study'] == (0 if control_variant=='reference-only' else 1)
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        def assert_only_the_first_assessment_counts(*, unadopted):
            assert result.terminated_by == 'complete' and not result.environment_fault
            assert result.outcomes == [observed['prior']]
            assert result.reviewed == result.suspicious == 1 and result.errors == 0
            assert (observed['prior'].body, observed['prior'].hypothesis) == observed['prior_material']
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            from core.audit.report import generate_report
            kept = generate_report(out, target_path=target)['returned_panel_assessments']
            assert json.loads((out / 'findings-graded.json').read_text())['returned_panel_assessments'] == kept
            assert kept['flags']['current_source_authority'] is False
            assert not kept.get('selected_generations')
            assert len(kept['records']) == 2 and len(kept['unadopted']) == unadopted
        if control_variant in ('config-model-final','semantic-policy-final'):
            assert observed['final_policy_denied'] and observed['ACK']
            assert observed['publication']=='committed_review_not_selected'
            assert calls==Counter(initial=2,study=1,continuation=2)
            assert len(bundle.state['requests'])==len(store.reported())==5 and not store.pending()
            assert result.outcomes==[observed['prior']]
            assert (observed['prior'].body,observed['prior'].hypothesis)==observed['prior_material']
            with pytest.raises(primary.SourceFoundationUnavailable):g.require_original_completion_or_publication(observed['prior'])
            return
        if control_variant=='reference-only':
            assert calls==Counter(initial=2,continuation=2)
            assert len(bundle.state['requests'])==len(store.reported())==4 and not store.pending()
            assert len(native_returns)==4 and not any(row.kind=='target_study' for row in runtime.requests())
            selected,=result.outcomes
            assert selected is not observed['prior']
            from core.audit.report import generate_report
            report=generate_report(out,target_path=target)
            assert len(report['returned_panel_assessments']['records'])==4
            assert report['returned_panel_assessments']['unadopted']==[]
            assert selected.review_result['review_claims'][ordinary_commit.KEY]['disposition']=='actual-original-study-panel-continuation'
            completed,=[event for event in runtime.events() if event.get('event')=='continuation_completed']
            assert set(completed['delivered_request_ids'])=={answer.request_id for answer in observed['reservation'].packet.references}
            return
        if control_variant=='unrelated-publication':
            assert observed['unrelated_published_while_study_prepared']
            assert calls==Counter(initial=2,unrelated=2,study=1,continuation=2)
            assert len(bundle.state['requests'])==len(store.reported())==7 and not store.pending()
            assert len(native_returns)==6 and result.reviewed==2
            f=next(row for row in result.outcomes if row.function=='f')
            other=next(row for row in result.outcomes if row.function=='unrelated')
            assert other.status=='clean' and f.status=='suspicious'
            assert f is not observed['prior']
            from core.audit.report import generate_report
            report=generate_report(out,target_path=target)
            assert len(report['returned_panel_assessments']['records'])==6
            assert len(report['returned_panel_assessments']['selected_generations'])==2
            assert report['returned_panel_assessments']['unadopted']==[]
            return
        if control_variant in ('counterfeit-fail','counterfeit-complete'):
            assert observed['counterfeit_terminal_denied']
        if failure_variant is not None:
            assert calls==Counter(initial=2,study=1,continuation=2)
            assert len(bundle.state['requests'])==len(store.reported())==5 and not store.pending()
            assert len(native_returns)==4 and result.outcomes==[observed['prior']]
            assert (observed['prior'].body,observed['prior'].hypothesis)==observed['prior_material']
            assert all(not mapping for mapping in failure_data._CUSTODY[1:])
            assert failure_data.original_study_failure_snapshot(result,config,observed['prior']) is None
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            if failure_variant=='post-reader-prior-mutation':
                assert observed['late_prior_mutation'] and observed['late_prior_no_receipt']
                assert observed.get('failure_receipt_issued') is not True
                return
            if failure_variant=='retention-secondary-cancel':
                assert observed.get('failure_receipt_issued') is not True
                assert observed.get('secondary') is secondary
                assert any('KeyboardInterrupt' in note for note in protected.__notes__)
                return
            assert observed['failure_receipt_issued'] and observed['durable_before_issue_denied']
            if failure_variant in ('close-selected-cell','close-namespace'):
                assert observed['close_restored'] and observed['study_close_revoked'] is True
            if failure_variant=='receipt-copy':assert observed['copied_receipt_denied']
            if failure_variant=='before-issue-copy':assert observed['preissue_denied']
            if failure_variant=='persistence-cancel':
                assert observed['secondary'] is secondary
                assert any('KeyboardInterrupt' in note for note in protected.__notes__)
            from core.audit.report import generate_report
            report=generate_report(out,target_path=target)
            block=report['returned_panel_assessments']
            retained,=block['retained_dispositions']
            assert retained['role']=='original-study-retained-historical-DATA'
            assert retained['reason']==('original_study_known_work_failed_after_ACK'
                if observed.get('ACK') else 'original_study_known_work_failed_before_ACK')
            assert all(value is False for value in retained['flags'].values())
            assert len(block['records'])==2 and len(block['unadopted'])==2
            assert {row['body'] for row in block['records']}=={'Prior concern requires declaration.'}
            binding,=block['publication_bindings']
            descriptor=observed['prior'].review_result['review_claims'][ordinary_commit.KEY]
            assert binding['commit_id']==descriptor['commit_id']
            from core.coverage.journal import require_complete_entries
            rows=require_complete_entries(out)
            admitted=[row for row in rows if ordinary_commit.has_descriptor(row)
                and ordinary_commit.row_admitted(row,out_dir=out)]
            assert len(admitted)==(2 if observed.get('ACK') else 1)
            if failure_variant in ('budget-after-ACK','clean-budget-after-ACK'):
                assert observed['failure_variant_hit'] and observed.get('actual_budget_stop') is not None
                assert result.terminated_by=='llm_budget_exceeded'
            elif failure_variant in ('task-budget-context','schema-budget-text'):
                assert observed['failure_variant_hit'] and 'actual_budget_stop' not in observed
                assert result.terminated_by=='complete'
            if failure_variant=='clean-budget-after-ACK':
                assert observed['prior'].status=='clean'
                # Shared DATA-only row selector must pick this exact signed
                # prior, while retaining the fresh paid ACK as advisory.
                assert report['stats']['clean']==1 and report['stats'].get('suspicious',0)==0
            return
        if fault in ('unknown-usage', 'partial-unknown'):
            assert store.pending()
            assert len(store.reported()) == (3 if fault == 'unknown-usage' else 4)
            assert observed.get('publication') != 'published'
            return
        assert not store.pending()
        if fault in ('copy-reservation', 'copy-handoff', 'copy-packet', 'policy-drift',
                'copy-work-item', 'context-copy', 'copy-dispatch'):
            assert observed['fault'] == fault and calls['continuation'] == 0
            assert len(bundle.state['requests']) == len(store.reported()) == 3
            if fault == 'copy-reservation':
                assert_only_the_first_assessment_counts(unadopted=0)
            return
        assert calls['continuation'] == 2
        assert len(bundle.state['requests']) == len(store.reported()) == 5
        assert len(native_returns) == 4
        if observed.get('ACK') or fault == 'commit-cancel':
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import has_descriptor, row_admitted
            rows = require_complete_entries(out)
            assert sum(has_descriptor(row) and row_admitted(row,out_dir=out) for row in rows) == 2
        if fault in ('copy-main-outcome', 'postprocess-cancel', 'publication-cancel',
                'counter-stage', 'counter-ACK', 'material-final', 'cost-mutation'):
            assert observed['fault'] == fault and result.outcomes == [observed['prior']]
            assert (observed['prior'].body, observed['prior'].hypothesis) == observed['prior_material']
            if fault in ('copy-main-outcome', 'material-final', 'cost-mutation'):
                # The altered second assessment is never selected. The audit
                # keeps the first one and still finishes with its report.
                assert observed.get('publication') == (
                    None if fault == 'copy-main-outcome' else 'committed_review_not_selected')
                assert_only_the_first_assessment_counts(unadopted=2)
            return
        from core.audit.report import generate_report
        report = generate_report(out, target_path=target)
        block = report['returned_panel_assessments']
        assert block['flags']['current_source_authority'] is False
        if fault in ('source-after-ACK', 'owner-after-ACK'):
            assert observed['ACK'] and result.outcomes == [observed['prior']]
            assert len(block['records']) == 2 and len(block['unadopted']) == 2
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            if fault == 'owner-after-ACK':
                assert observed['registry'].current[observed['occurrence']] is observed['newer']
            return
        selected, = result.outcomes
        assert selected is not observed['prior']
        from core.coverage.ordinary_commit import KEY
        assert selected.review_result['review_claims'][KEY]['disposition'] == 'actual-original-study-panel-continuation'
        assert len(block['records']) == 4 and block['unadopted'] == []
        assert len({row['generation'] for row in block['records']}) == 2
        assert len(block['selected_generations']) == 1
        if fault == 'commit-cancel':
            # Stopped by the operator before the final report was written.
            # The published second assessment stays selected on disk.
            assert not (out / 'findings-graded.json').exists()
            assert not [event for event in runtime.events() if event.get('event') == 'continuation_completed']
            assert (selected.body, selected.hypothesis) == observed['prior_material']
            return
        saved = json.loads((out / 'findings-graded.json').read_text())
        assert saved['returned_panel_assessments'] == block
        trace = json.loads((out / 'knowledge-results.json').read_text())
        completed, = [event for event in runtime.events() if event.get('event') == 'continuation_completed']
        assert set(completed['delivered_request_ids']) == observed['study_request_ids']
        assert {row['file'] for row in selected.review_result['review_claims']['source_inputs']['sources']} == {'unit.py'}
        assert trace['units'][0]['cycle']['started'] == 1
        if fault == 'ihv' or stronger:
            from core.audit.record import load_verified_audit_log
            audit_rows=load_verified_audit_log(out)
            assert any(row.get('action')=='ihv_claim_observations' and row.get('claim_revisions') for row in audit_rows)
        if stronger:
            assert checker_calls and any(checker_calls)
            assert selected.evidence_tool == observed['prior'].evidence_tool
            assert orch._is_verification_evidence_for_gate(selected)
            if fault == 'mixed-history':
                event=next(row for row in audit_rows if row.get('action')=='study_reassessment')
                assert event['prior_retained'] and event['model_withdrawal']['reason']=='prior_mechanical_support'
                assert len(event['model_withdrawal']['accepted'])==1
        if fault == 'changed-status':
            assert selected.status == 'suspicious' and result.clean == 0
        else:
            assert (selected.body, selected.hypothesis) == observed['prior_material']
