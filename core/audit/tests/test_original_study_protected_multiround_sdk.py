"""UNRUN original source-study -> native panel -> durable G/report controls.

Only optional detector DATA is suppressed. Original study dispatch, SDK input
receiver, formatter, material binding, allocator, workers, native members,
collector, journal, final CAS and real close execute unchanged when admitted.
"""
from collections import Counter
from contextlib import ExitStack
from copy import copy
import json
import re
import sys
import threading
from time import monotonic
from types import FunctionType

import pytest

from core.audit.tests._original_study_allowance import STUDY_PANEL_STRESS_MAX_SECONDS

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as producer
from core.audit import original_panel_handoff as panel
from core.audit import primary_review_input as primary
from core.audit import original_study_failure_data as study_failure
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
@pytest.mark.parametrize('width,cross,fault,unit_limit',[
    (3,False,'two-study-rounds',11),(4,False,'two-study-rounds',14),
    (16,False,'two-study-rounds',50),(3,True,'two-study-rounds',11),
    (4,True,'two-study-rounds',14),(16,True,'two-study-rounds',50),
    (4,False,'protected-member-budget',9),(4,True,'protected-member-budget',9),
    (16,False,'protected-member-budget',33),
    (4,False,'protected-member-cancel',9),
    (3,False,'all-unknown',7),(4,True,'all-unknown',9),
    (16,False,'all-unknown',33),(16,True,'all-unknown',33),
    (4,False,'all-unknown-owner-copy',9),
])
@pytest.mark.parametrize('semantic_cap_mode',[None,'explicit'])
def test_actual_study_protected_history_and_two_rounds(
        tmp_path,monkeypatch,sdk_clients,width,cross,fault,unit_limit,semantic_cap_mode,
        billing_jit_window=None,billing_jit_mutation=None):
    two_rounds=fault=='two-study-rounds'
    expected_calls=3*width+2 if two_rounds else 2*width+1
    semantic_cap=None if semantic_cap_mode is None else expected_calls
    configured_models=['gpt-4o-mini','gpt-4o','gpt-4.1-mini','gpt-4.1',
        'gpt-5-mini','gpt-5-nano','gpt-5','gpt-5-pro',
        'gpt-5.1','gpt-5.2','gpt-5.2-pro','gpt-5.4',
        'gpt-5.4-mini','gpt-5.4-pro','gpt-5.5','gpt-5.6-luna'][:width] if cross else [MODEL]
    known_members_returned=threading.Event()
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS', '1024')
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    target = tmp_path / 'target'
    out = tmp_path / 'out'
    target.mkdir()
    stronger = fault in ('stronger-prior', 'mixed-history')
    function_line = 5 if stronger or two_rounds else 3
    code = ('class foo_t:\n    pass\ndef g():\n    return 1\ndef f():\n    g()\n    return foo_t()\n' if stronger else
        'class foo_t:\n    pass\ndef f():\n    return foo_t()\n')
    if two_rounds:
        code='class foo_t:\n    pass\nclass bar_t:\n    pass\ndef f():\n    return foo_t()\n'
    (target / 'unit.py').write_text(code)
    inventory = {'target_path': str(target), 'files': [{'path': 'unit.py',
        'language': 'python', 'items': [{'kind': 'function', 'name': 'f',
            'line_start': function_line, 'line_end': function_line + (2 if stronger else 1), 'sloc': 3 if stronger else 2},
            {'kind': 'class', 'name': 'foo_t', 'line_start': 1, 'line_end': 2, 'sloc': 2}]}]}
    if two_rounds:
        inventory['files'][0]['items'].append({'kind':'class','name':'bar_t','line_start':3,'line_end':4,'sloc':2})
    checklist = {'target_path': str(target), 'files': [{**inventory['files'][0],
        'items': inventory['files'][0]['items'][:1]}]}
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
    protected = KeyboardInterrupt('original study native member cancellation')
    from core.llm.budget_errors import LLMBudgetExceededError
    protected_budget=LLMBudgetExceededError('original study native member governed stop')
    count_lock = threading.Lock()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=expected_calls, token_cap=500000, cap=10.0, model_name=MODEL, additional_model_names=configured_models[1:])
        def wire(request):
            body = json.loads(request.content)
            properties = body['tools'][0]['function']['parameters']['properties']
            text = '\n'.join(str(row.get('content', '')) for row in body['messages'])
            kind = ('study' if 'subject_answers' in properties else
                'continuation' if 'Actual bound study declaration' in text else 'initial')
            local.kind = kind
            local.text = text
            with count_lock:
                calls[kind] += 1
                local.ordinal = calls[kind]
            if kind == 'study':
                assert ('class bar_t' if two_rounds and local.ordinal==2 else 'class foo_t') in text
                assert body.get('stream') in (None, False)
                token=observed['source_dispatch']
                runtime=observed['dispatch_runtime']
                assert runtime.original_ordinary_study_dispatch_current(observed['dispatch_requests'],token)
                with bundle.client._stats_lock:
                    active=tuple(bundle.client._prepared_resource_reservations)
                rows=[row for row in bundle.client._attempt_reservation_store.pending()
                    if row['attempt_id'] in active and row['work_id']==token.lease_id]
                assert len(rows)==1 and 0<rows[0]['reservation_tokens']<=500000
                assert 0<=rows[0]['reservation_usd']<=10.0
                assert (runtime._study_jobs is None) is (semantic_cap is None)
            else:
                receipt = primary._active_primary.get()
                assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
                receipts.append(receipt)
            if kind=='continuation' and (fault in ('partial-unknown','protected-member-budget','protected-member-cancel')) and local.ordinal==width:
                # The original preceding native members really return and
                # persist before the final actual SDK response lacks usage.
                assert known_members_returned.wait(30)

        def transform(response):
            if local.kind == 'study':
                request_ids = list(dict.fromkeys(re.findall(r'"request_id"\s*:\s*"([^"]+)"', local.text)))
                material_ids = list(dict.fromkeys(re.findall(r'"material_id"\s*:\s*"([^"]+)"', local.text)))
                assert request_ids and material_ids
                observed['study_request_ids'] = set(request_ids)
                observed.setdefault('study_batches',[]).append(set(request_ids))
                payload = {'subject_answers': [{'request_id': request_id, 'status': 'partial',
                    'explanation': 'Actual bound study declaration explains construction; callers remain unknown.',
                    'reason': 'No target correctness or safety proof.', 'material_ids': material_ids}
                    for request_id in request_ids]}
            else:
                later = local.kind == 'continuation'
                clean = later and fault in ('clean-return', 'null-return', 'stronger-prior', 'mixed-history') or not later and fault == 'changed-status'
                payload = {'status': 'clean' if clean else 'suspicious',
                    'body': ('' if later and fault == 'null-return' else
                        'Actual study continuation; no safety proof.' if later else 'Prior concern requires declaration.'),
                    'hypothesis': '' if clean else 'return value from g is discarded' if stronger else 'construction does not establish caller validation',
                    'reading_list': [] if later else [{'subject': 'foo_t', 'context': 'construction'}]}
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
            if two_rounds and local.kind=='continuation' and local.ordinal<=width:
                payload['reading_list']=[{'subject':'bar_t','context':'second actual declaration'}]
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            if local.kind=='continuation' and (str(fault).startswith('all-unknown') or fault=='partial-unknown' and local.ordinal==width):
                response['usage']=None
            return response
        bundle.state['handler'] = wire
        bundle.state['transform'] = transform
        schema = {**SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status': {'type': 'string', 'enum': ['clean', 'suspicious']},
            'hypothesis': {'type': 'string'},
            'hypotheses': REVIEW_SCHEMA['properties']['hypotheses'],
            'cwe': REVIEW_SCHEMA['properties']['cwe']}}
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=inventory,
            models=configured_models, multi_model=cross, review_passes=width,
            unit_model_call_limit=unit_limit, profile='deployed',
            max_workers=1, resume=False, batch_sloc_threshold=0,
            prefilter=False, prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, immediate_verify=fault == 'ihv' or stronger, sweep_validate_findings=False,
            deepen_suspicious=False, max_refinements=0, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, joern_overrides={'enabled': False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, study_job_call_limit=semantic_cap, max_seconds=STUDY_PANEL_STRESS_MAX_SECONDS)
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
        config.run_deadline_monotonic = monotonic() + STUDY_PANEL_STRESS_MAX_SECONDS
        review = make_review_fn(bundle.client, model_name=MODEL, schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            escalate_clean=False, original_review_passes=width if not cross else 1)
        config.review_fns_by_model = {model:(review if model==MODEL else make_review_fn(
            bundle.client,model_name=model,schema=schema,escalate_clean=False,
            system_prompt='Inspect supplied source; return bounded source-test JSON.')) for model in configured_models}
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        from core.coverage import ordinary_commit
        original_profile = sys.getprofile()
        original_threads = threading.getprofile()
        billing_reader=study_failure._SEAL[9]
        original_billing_code=billing_reader[2].__code__
        original_billing_defaults=billing_reader[2].__defaults__
        foreign_billing_calls=[]
        monkeypatch.setitem(billing_reader[0],'_study_billing_foreign_calls',foreign_billing_calls)
        foreign_namespace={}
        exec("def foreign(owner,config):\n    globals()['_study_billing_foreign_calls'].append(1)\n    raise AssertionError('foreign billing reader executed')\n",foreign_namespace)
        foreign_billing=FunctionType(foreign_namespace['foreign'].__code__,billing_reader[0])
        jit_targets={'capture':study_failure.capture_original_study_partial_failure.__code__,
            'billing':study_failure.original_study_partial_known_billing.__code__,
            'history':study_failure._partial_failure_view.__code__}
        def observe(frame, event, value):
            if (billing_jit_window is not None and event=='return'
                    and frame.f_code is study_failure._partial_views_current.__code__
                    and value is True and frame.f_back is not None
                    and frame.f_back.f_code is jit_targets[billing_jit_window]
                    and not observed.get('billing_jit_injected')):
                assert calls['initial']==width and calls['study']==1
                assert len(native_returns)==2*width-1
                observed['billing_jit_injected']=True
                observed['billing_jit_pending']=sorted(row['attempt_id'] for row in bundle.client._attempt_reservation_store.pending())
                assert len(observed['billing_jit_pending'])==1
                if billing_jit_mutation=='code':billing_reader[2].__code__=foreign_billing.__code__
                elif billing_jit_mutation=='defaults':billing_reader[2].__defaults__=(object(),)
                else:billing_reader[0][billing_reader[1]]=foreign_billing
            if (event=='call' and observed.get('billing_jit_injected')
                    and frame.f_code is original_billing_code):
                observed['billing_reader_calls_after_injection']=observed.get('billing_reader_calls_after_injection',0)+1
            if event=='return' and frame.f_code is study_failure.capture_original_study_partial_terminal.__code__ and fault=='all-unknown-owner-copy':
                receipt=frame.f_locals['receipt']
                object.__setattr__(receipt,'owner',copy(receipt.owner))
                observed['owner_copy_refusal']=True
            if event=='return' and frame.f_code is study_failure.capture_original_study_partial_failure.__code__ and str(fault).startswith('all-unknown'):
                observed['pending_at_failure']=sorted(row['attempt_id'] for row in bundle.client._attempt_reservation_store.pending())
            if event=='call' and frame.f_code is study_failure.original_study_partial_known_billing.__code__:
                observed['actual_terminal']=frame.f_locals['error']
            if (event=='return' and frame.f_code is study_failure.capture_original_study_partial_failure.__code__
                    and str(fault).startswith('partial-deny-')):
                handoff=frame.f_locals['value']
                if fault=='partial-deny-unit-copy':handoff.unit=copy(handoff.unit)
                elif fault=='partial-deny-prior-change':observed['prior'].body+=' changed after actual partial seal'
                else:config.unit_model_call_limit+=1
                observed['denied_fault']=fault
            if event=='return' and frame.f_code is AuditKnowledgeRuntime.__init__.__code__:
                observed['runtime']=frame.f_locals['self']
            if event == 'return' and frame.f_code is AuditKnowledgeRuntime.begin_original_ordinary_source_dispatch.__code__:
                if value[0] is not None:
                    observed['source_dispatch'] = value[0]
                    observed['dispatch_requests'] = frame.f_locals['requests']
                    observed['dispatch_runtime'] = frame.f_locals['self']
            if event == 'return' and frame.f_code is panel.capture_original_member_return.__code__ and value is True:
                native_returns.append(frame.f_locals['receipt'])
                if local.kind=='continuation' and len(native_returns)==2*width-1:
                    known_members_returned.set()
                if local.kind=='continuation' and fault in ('protected-member-budget','protected-member-cancel') and local.ordinal==width:
                    observed['fault']=fault
                    raise protected_budget if fault=='protected-member-budget' else protected
                if local.kind=='continuation' and (fault=='partial-after-return' or str(fault).startswith('partial-deny-')) and local.ordinal==width:
                    observed['fault']=fault
                    raise ValueError('original native member stopped after genuine returned body')
            if event == 'return' and frame.f_code is producer.capture_original_caller_reservation.__code__:
                reservation = frame.f_locals['reservation']
                if id(reservation) in producer._SCHEDULED:
                    observed['runtime'] = frame.f_locals['runtime']
                    observed['reservation'] = reservation
                    assert frame.f_locals['required_calls'] == width
                    if fault == 'policy-drift':
                        frame.f_locals['cycle'].max_model_calls += 1
                        observed['fault'] = fault
            if event == 'return' and frame.f_code is producer.prepare_original_caller_panel.__code__ and value is not None:
                observed['handoff'] = value
                observed['prior'] = frame.f_locals['prior']
                observed['prior_material'] = (observed['prior'].body, observed['prior'].hypothesis)
                observed['result'] = frame.f_locals['result']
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
                parent = frame.f_back
                if parent is not None and parent.f_code is producer.publish_original_caller_panel.__code__:
                    observed['ACK'] = True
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
                    if fault == 'material-final':
                        parent.f_locals['candidate'].body += ' altered at final policy return'
                    elif fault == 'unit-policy-final':
                        config.unit_model_call_limit+=1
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
        targeted_observer=None
        try:
            # JIT-only adaptation: preserve the original profile route for every
            # other case, prior handlers, or unsupported all-thread monitoring.
            if (billing_jit_window is not None and original_profile is None
                    and original_threads is None):
                from core.audit.tests._targeted_frame_observer import (
                    AllThreadMonitoringUnavailable, TargetedFrameObserver,
                )
                observer_codes=(study_failure._partial_views_current.__code__,
                    original_billing_code,
                    study_failure.capture_original_study_partial_terminal.__code__,
                    study_failure.capture_original_study_partial_failure.__code__,
                    study_failure.original_study_partial_known_billing.__code__,
                    AuditKnowledgeRuntime.__init__.__code__,
                    AuditKnowledgeRuntime.begin_original_ordinary_source_dispatch.__code__,
                    panel.capture_original_member_return.__code__,
                    producer.capture_original_caller_reservation.__code__,
                    producer.prepare_original_caller_panel.__code__,
                    producer._WORKER_CODE,
                    producer.bind_original_context_panel_worker.__code__,
                    producer.invoke_original_caller_panel.__code__,
                    producer._MainProcessing.__enter__.__code__,
                    g.original_live_acknowledged.__code__,
                    producer._original_counter_functions.__code__,
                    ordinary_commit.write_original_commit.__code__,
                    producer.publish_original_caller_panel.__code__,)
                observer_codes=tuple({id(code):code for code in observer_codes}.values())
                targeted_observer=TargetedFrameObserver(
                    observe,tuple((code,{'call','return'}) for code in observer_codes),
                    all_threads=True,
                )
                try:targeted_observer.start()
                except AllThreadMonitoringUnavailable:targeted_observer=None
            if targeted_observer is None:
                sys.setprofile(observe)
                threading.setprofile(observe)
            with isolated_audit_shutdown(orch):
                if billing_jit_window is not None:
                    with pytest.raises(primary.SourceFoundationUnavailable):
                        orch.run_orchestrator(config,review)
                    result=observed['result']
                elif fault=='all-unknown-owner-copy':
                    with pytest.raises(primary.SourceFoundationUnavailable):
                        orch.run_orchestrator(config,review)
                    result=observed['result']
                elif fault=='protected-member-cancel':
                    with pytest.raises(KeyboardInterrupt) as caught:
                        orch.run_orchestrator(config,review)
                    assert caught.value is protected and observed['actual_terminal'] is protected
                    result=observed['result']
                elif fault in ('postprocess-cancel', 'publication-cancel', 'commit-cancel'):
                    with pytest.raises(KeyboardInterrupt) as caught:
                        orch.run_orchestrator(config, review)
                    assert caught.value is protected
                    result = observed['result']
                elif fault in ('counter-stage', 'counter-ACK', 'material-final', 'cost-mutation','unit-policy-final'):
                    with pytest.raises(primary.SourceFoundationUnavailable,
                            match='^original_ordinary_G_completion_or_publication_unavailable$'):
                        orch.run_orchestrator(config, review)
                    result = observed['result']
                elif fault in ('copy-reservation', 'policy-drift'):
                    message = ('original_caller_panel_reservation_not_current_source' if fault == 'copy-reservation'
                        else 'original_caller_panel_reservation_not_issued')
                    with pytest.raises(ValueError, match='^' + message + '$'):
                        orch.run_orchestrator(config, review)
                    result = observed['result']
                elif fault == 'copy-main-outcome':
                    with pytest.raises(ValueError, match='^original_caller_panel_main_return_changed$'):
                        orch.run_orchestrator(config, review)
                    result = observed['result']
                else:
                    result = orch.run_orchestrator(config, review)
        finally:
            observer_primary=sys.exception()
            observer_cleanup_errors=[]
            if targeted_observer is not None:
                try:targeted_observer.close()
                except BaseException as error:observer_cleanup_errors.append(error)
            try:sys.setprofile(original_profile)
            except BaseException as error:observer_cleanup_errors.append(error)
            try:threading.setprofile(original_threads)
            except BaseException as error:observer_cleanup_errors.append(error)
            try:billing_reader[2].__code__=original_billing_code
            except BaseException as error:observer_cleanup_errors.append(error)
            try:billing_reader[2].__defaults__=original_billing_defaults
            except BaseException as error:observer_cleanup_errors.append(error)
            try:billing_reader[0][billing_reader[1]]=billing_reader[2]
            except BaseException as error:observer_cleanup_errors.append(error)
            if observer_primary is None and observer_cleanup_errors:
                raise observer_cleanup_errors[0]
        store = bundle.client._attempt_reservation_store
        runtime = observed['runtime']
        assert runtime._closed and not runtime._active and not runtime._active_units
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert not producer._ISSUED and not producer._HANDOFF_PINS and not producer._SCHEDULED
        assert not producer._SCHEDULED_PINS and not producer._CALLER_SESSIONS
        assert not producer._CALLER_SESSION_PINS and not producer._RETAINED_RECEIPTS
        assert calls['initial']==width and calls['study']==(2 if two_rounds else 1)
        if billing_jit_window is not None:
            assert observed['billing_jit_injected']
            assert foreign_billing_calls==[]
            assert observed.get('billing_reader_calls_after_injection',0)==0
            assert sorted(row['attempt_id'] for row in store.pending())==observed['billing_jit_pending']
            assert len(store.reported())==2*width and len(native_returns)==2*width-1
            assert 0<result.total_cost_usd<=bundle.client.reported_spend_usd+1e-12
            assert result.outcomes==[observed['prior']]
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import row_admitted,has_descriptor
            assert len([row for row in require_complete_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)])==1
            from core.audit.assessment_record import load_returned_panel_assessments
            history=load_returned_panel_assessments(out)
            assert not history.get('retained_dispositions')
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            return
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        if fault=='all-unknown-owner-copy':
            assert observed['owner_copy_refusal'] and store.pending()
            assert sorted(row['attempt_id'] for row in store.pending())==observed['pending_at_failure']
            from core.audit.assessment_record import load_returned_panel_assessments
            history=load_returned_panel_assessments(out)
            assert not any(row['reason']=='original_study_partial_work_failed_before_ACK' for row in history.get('retained_dispositions',[]))
            return
        if not two_rounds:
            if fault=='all-unknown':
                assert 1<=calls['continuation']<=width
                assert len(bundle.state['requests'])==width+1+calls['continuation']
            else:
                assert calls['continuation']==width and len(bundle.state['requests'])==expected_calls
            assert result.outcomes==[observed['prior']]
            if fault=='all-unknown':
                assert store.pending() and len(native_returns)==width
                assert sorted(row['attempt_id'] for row in store.pending())==observed['pending_at_failure']
                actual_known=[row for row in store.reported() if row.get('outcome_event')=='call']
                assert len(actual_known)==width+1
                assert all(row['cost_usd']==0 for row in store.reported() if row.get('outcome_event')!='call')
                unknown_trace=json.loads((out/'knowledge-results.json').read_text())
                assert unknown_trace['units'][0]['all_model_calls'] is None
            elif fault=='partial-unknown':
                assert len(store.pending())==1 and len(store.reported())==2*width
                assert len(native_returns)==2*width-1
                unknown_trace=json.loads((out/'knowledge-results.json').read_text())
                assert unknown_trace['units'][0]['all_model_calls'] is None
            else:
                assert not store.pending() and len(store.reported())==expected_calls
                assert len(native_returns)==2*width
            if fault=='protected-member-budget':
                assert observed['actual_terminal'] is protected_budget
                assert result.terminated_by=='llm_budget_exceeded'
            from core.audit.report import generate_report,write_report,write_markdown_report
            report=generate_report(out,target_path=target)
            disk=json.loads(write_report(report,out).read_text())
            markdown=write_markdown_report(report,out).read_text()
            block=report['returned_panel_assessments']
            assert disk['returned_panel_assessments']==block
            assert len(block['records'])==width
            expected_members=0 if fault=='all-unknown' else width-1 if fault=='partial-unknown' else width
            assert len(block['unadopted'])==expected_members
            if fault=='partial-unknown':
                partial,=block['partial_generations']
                assert partial['billing_complete'] is False
                assert partial['missing_member_billing']=='not-reconstructed'
                assert partial['grants_aggregate_acknowledgement'] is False
            assert all(row['source_inputs'] and 'Actual study continuation' in row['body'] for row in block['unadopted'])
            disposition,=block['retained_dispositions']
            assert disposition['reason']=='original_study_partial_work_failed_before_ACK'
            assert disposition['flags']['current_source_authority'] is False
            if fault=='all-unknown':assert disposition['fresh_known_spend_usd']==0
            if fault!='all-unknown':assert 'Actual study continuation' in markdown
            assert 'does not establish a complete aggregate or complete billing' in markdown
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import row_admitted,has_descriptor
            assert len([row for row in require_complete_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)])==1
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            return
        assert calls['continuation'] == 2*width
        assert len(bundle.state['requests']) == len(store.reported()) == expected_calls
        assert len(native_returns) == 3*width
        if observed.get('ACK') or fault == 'commit-cancel':
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import has_descriptor, row_admitted
            rows = require_complete_entries(out)
            assert sum(has_descriptor(row) and row_admitted(row,out_dir=out) for row in rows) == 3
        if fault in ('copy-main-outcome', 'postprocess-cancel', 'publication-cancel',
                'counter-stage', 'counter-ACK', 'material-final', 'cost-mutation','unit-policy-final'):
            assert observed['fault'] == fault and result.outcomes == [observed['prior']]
            assert (observed['prior'].body, observed['prior'].hypothesis) == observed['prior_material']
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
        assert len(block['records']) == 3*width and block['unadopted'] == []
        assert len({row['generation'] for row in block['records']}) == 3
        assert all(row['configured_width']==width for row in block['records'])
        assert {json.loads(request.content)['model'] for request in bundle.state['requests']}==set(configured_models)
        assert block['partial_generations']==[]
        assert len(block['selected_generations']) == 1
        saved = json.loads((out / 'findings-graded.json').read_text())
        assert saved['returned_panel_assessments'] == block
        trace = json.loads((out / 'knowledge-results.json').read_text())
        completed=[event for event in runtime.events() if event.get('event') == 'continuation_completed']
        assert len(completed)==2 and len(observed['study_batches'])==2
        assert [set(event['delivered_request_ids']) for event in completed]==observed['study_batches']
        assert observed['study_batches'][0].isdisjoint(observed['study_batches'][1])
        assert set(completed[-1]['delivered_request_ids'])==observed['study_request_ids']
        assert {row['file'] for row in selected.review_result['review_claims']['source_inputs']['sources']} == {'unit.py'}
        assert trace['units'][0]['cycle']['started'] == 2
        assert trace['units'][0]['all_model_calls']==expected_calls
        from core.audit.record import load_verified_audit_log
        snapshots=[event['panel_history'] for event in load_verified_audit_log(out)
            if event.get('action')=='original_panel_canonical_selection_snapshot']
        assert len(snapshots[-1]['committed_generations'])==3
        from core.coverage.journal import require_complete_entries
        from core.coverage.ordinary_commit import row_admitted,has_descriptor,descriptor
        admitted=[row for row in require_complete_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)]
        assert len(admitted)==3
        assert max(len(descriptor(row)['contributors']) for row in admitted)==3*width
        assert runtime._policy['max_model_calls']==unit_limit
        assert unit_limit==3*width+2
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
