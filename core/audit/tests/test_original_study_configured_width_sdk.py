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
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver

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


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('width,cross,fault,unit_limit', [
    (3,False,None,7),(4,False,None,9),(16,False,None,33),
    (3,True,None,7),(4,True,None,9),(16,True,None,33),
    (3,False,'cycle-exhausted',6),(4,False,'cycle-exhausted',6),
    (4,True,'cycle-exhausted',6),
    (4,False,'partial-unknown',9),(4,True,'partial-unknown',9),
    (16,False,'partial-unknown',33),
    (4,False,'partial-after-return',9),(4,True,'partial-after-return',9),
    (4,False,'policy-drift',9),(4,False,'unit-policy-final',9),
    (4,False,'copy-reservation',9),
    (4,False,'partial-deny-unit-copy',9),(4,False,'partial-deny-prior-change',9),
    (4,False,'partial-deny-governor-change',9),
])
@pytest.mark.parametrize('semantic_cap_mode',[None,'explicit'])
def test_original_configured_study_width_and_partial_history(
        tmp_path,monkeypatch,sdk_clients,width,cross,fault,unit_limit,semantic_cap_mode):
    semantic_cap=None if semantic_cap_mode is None else 2*width+1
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
    function_line = 5 if stronger else 3
    code = ('class foo_t:\n    pass\ndef g():\n    return 1\ndef f():\n    g()\n    return foo_t()\n' if stronger else
        'class foo_t:\n    pass\ndef f():\n    return foo_t()\n')
    (target / 'unit.py').write_text(code)
    inventory = {'target_path': str(target), 'files': [{'path': 'unit.py',
        'language': 'python', 'items': [{'kind': 'function', 'name': 'f',
            'line_start': function_line, 'line_end': function_line + (2 if stronger else 1), 'sloc': 3 if stronger else 2},
            {'kind': 'class', 'name': 'foo_t', 'line_start': 1, 'line_end': 2, 'sloc': 2}]}]}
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
    protected = KeyboardInterrupt('original study publication cancellation')
    count_lock = threading.Lock()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_clients(run_dir=out, max_calls=2*width+1, token_cap=500000, cap=10.0, model_name=MODEL, additional_model_names=configured_models[1:])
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
                assert 'class foo_t' in text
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
            if kind=='continuation' and (fault in ('partial-unknown','partial-after-return') or str(fault).startswith('partial-deny-')) and local.ordinal==width:
                # The original preceding native members really return and
                # persist before the final actual SDK response lacks usage.
                assert known_members_returned.wait(30)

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
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            if local.kind=='continuation' and fault=='partial-unknown' and local.ordinal==width:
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
        observer_codes = {id(code): code for code in (
            study_failure.capture_original_study_partial_failure.__code__,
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
            producer.publish_original_caller_panel.__code__,
        )}
        def observe(frame, event, value):
            if event not in ('call', 'return') or id(frame.f_code) not in observer_codes:
                return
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
                        allocation = frame.f_back
                        assert allocation is not None
                        assert allocation.f_code is AuditKnowledgeRuntime._reserve_cycle.__code__
                        assert allocation.f_locals['reservation'] is reservation
                        allocation.f_locals['cycle'].max_model_calls += 1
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
        original_trace = sys.gettrace()
        prepare_code = producer.prepare_original_caller_panel.__code__
        def trace_prepare(frame, event, value):
            previous = original_trace(frame, event, value) if original_trace is not None else None
            if frame.f_code is not prepare_code:
                return previous
            def local_trace(current, kind, detail):
                nonlocal previous
                if kind == 'exception' and fault == 'copy-reservation':
                    observed['prepare_exception'] = detail
                if previous is not None:
                    previous = previous(current, kind, detail)
                return local_trace
            return local_trace
        if fault == 'copy-reservation':
            sys.settrace(trace_prepare)
        observer = TargetedFrameObserver(
            observe, tuple((code, {'call', 'return'}) for code in observer_codes.values()), all_threads=True)
        observer.start()
        try:
            with isolated_audit_shutdown(orch):
                if str(fault).startswith('partial-deny-'):
                    with pytest.raises(primary.SourceFoundationUnavailable):
                        orch.run_orchestrator(config,review)
                    result=observed['result']
                elif fault in ('postprocess-cancel', 'publication-cancel', 'commit-cancel'):
                    with pytest.raises(KeyboardInterrupt) as caught:
                        orch.run_orchestrator(config, review)
                    assert caught.value is protected
                    result = observed['result']
                elif fault in ('counter-stage', 'counter-ACK', 'material-final', 'cost-mutation','unit-policy-final'):
                    with pytest.raises(primary.SourceFoundationUnavailable) as final_error:
                        orch.run_orchestrator(config, review)
                    # match() would also compare diagnostic notes.
                    assert final_error.value.args == ('original_ordinary_G_completion_or_publication_unavailable',)
                    assert tuple(getattr(final_error.value, '__notes__', ())) in (
                        (), ('Original study failure report unavailable: ValueError',))
                    result = observed['result']
                elif fault == 'copy-reservation':
                    result = orch.run_orchestrator(config, review)
                    exception_type, exception, traceback = observed['prepare_exception']
                    assert exception_type is ValueError and type(exception) is ValueError
                    assert exception.args == ('original_caller_panel_reservation_not_current_source',)
                    assert traceback.tb_frame.f_code is prepare_code
                    del traceback
                elif fault == 'policy-drift':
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
            if fault == 'copy-reservation':
                sys.settrace(original_trace)
            observer.close()
        store = bundle.client._attempt_reservation_store
        runtime = observed['runtime']
        assert runtime._closed and not runtime._active and not runtime._active_units
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert not producer._ISSUED and not producer._HANDOFF_PINS and not producer._SCHEDULED
        assert not producer._SCHEDULED_PINS and not producer._CALLER_SESSIONS
        assert not producer._CALLER_SESSION_PINS and not producer._RETAINED_RECEIPTS
        assert calls['initial'] == width and calls['study'] == 1
        if fault=='cycle-exhausted':
            assert calls['continuation']==0 and not store.pending()
            assert len(store.reported())==width+1
            assert runtime._policy['max_model_calls']==6
            assert not observed.get('handoff')
            return
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        if str(fault).startswith('partial-deny-'):
            assert observed['denied_fault']==fault and calls['continuation']==width
            assert not store.pending() and len(store.reported())==2*width+1
            assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
            from core.audit.assessment_record import load_returned_panel_assessments
            history=load_returned_panel_assessments(out)
            assert not any(row['reason']=='original_study_partial_work_failed_before_ACK'
                for row in history.get('retained_dispositions',[]))
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            return
        if fault=='partial-after-return':
            assert observed['fault']==fault and calls['continuation']==width
            assert not store.pending() and len(store.reported())==2*width+1
            from core.audit.assessment_record import load_returned_panel_assessments
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import row_admitted,has_descriptor
            history=load_returned_panel_assessments(out)
            unadopted=history['unadopted']
            assert len(unadopted)==width
            assert all('Actual study continuation' in row['body'] for row in unadopted)
            assert all(row['source_inputs'] for row in unadopted)
            assert len([row for row in require_complete_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)])==1
            assert result.outcomes==[observed['prior']]
            from core.audit.report import generate_report,write_markdown_report
            report=generate_report(out,target_path=target)
            saved=json.loads((out/'findings-graded.json').read_text())
            assert saved['returned_panel_assessments']==report['returned_panel_assessments']
            selected=report['returned_panel_assessments']
            assert len(selected['records'])==width and len(selected['unadopted'])==width
            disposition,=selected['retained_dispositions']
            assert disposition['reason']=='original_study_partial_work_failed_before_ACK'
            assert disposition['flags']['current_source_authority'] is False
            assert disposition['fresh_known_spend_usd']==pytest.approx(sum(row['cost_usd'] for row in unadopted))
            markdown=write_markdown_report(report,out).read_text()
            assert 'Actual study continuation' in markdown
            assert 'does not establish a complete aggregate or complete billing' in markdown
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            return
        if fault in ('unknown-usage', 'partial-unknown'):
            assert store.pending()
            assert calls['continuation']==width and len(store.pending())==1
            assert len(store.reported())==2*width
            assert observed.get('publication') != 'published'
            from core.audit.report import generate_report,write_markdown_report
            report=generate_report(out,target_path=target)
            saved=json.loads((out/'findings-graded.json').read_text())
            assert saved['returned_panel_assessments']==report['returned_panel_assessments']
            disposition,=report['returned_panel_assessments']['retained_dispositions']
            assert disposition['reason']=='original_study_partial_work_failed_before_ACK'
            assert disposition['flags']['current_source_authority'] is False
            assert 'does not establish a complete aggregate or complete billing' in write_markdown_report(report,out).read_text()
            trace=json.loads((out/'knowledge-results.json').read_text())
            assert trace['units'][0]['all_model_calls'] is None
            from core.audit.assessment_record import load_returned_panel_assessments
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import row_admitted,has_descriptor
            history=load_returned_panel_assessments(out)
            partial,=history['partial_generations']
            assert partial['configured_width']==width
            assert len(partial['returned_record_ids'])==width-1
            assert partial['billing_complete'] is False and partial['grants_aggregate_acknowledgement'] is False
            assert partial['current_source_authority'] is False
            members=[row for row in history['unadopted'] if row['record_id'] in partial['returned_record_ids']]
            assert len(members)==width-1 and all('Actual study continuation' in row['body'] for row in members)
            assert all(row['source_inputs'] for row in members)
            assert partial['known_returned_cost_usd']==pytest.approx(sum(row['cost_usd'] for row in members))
            assert len([row for row in require_complete_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)])==1
            assert result.outcomes==[observed['prior']]
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(observed['prior'])
            return
        assert not store.pending()
        if fault in ('copy-reservation', 'copy-handoff', 'copy-packet', 'policy-drift',
                'copy-work-item', 'context-copy', 'copy-dispatch'):
            assert observed['fault'] == fault and calls['continuation'] == 0
            assert len(bundle.state['requests']) == len(store.reported()) == width+1
            return
        assert calls['continuation'] == width
        assert len(bundle.state['requests']) == len(store.reported()) == 2*width+1
        assert len(native_returns) == 2*width
        if observed.get('ACK') or fault == 'commit-cancel':
            from core.coverage.journal import require_complete_entries
            from core.coverage.ordinary_commit import has_descriptor, row_admitted
            rows = require_complete_entries(out)
            assert sum(has_descriptor(row) and row_admitted(row,out_dir=out) for row in rows) == 2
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
        assert len(block['records']) == 2*width and block['unadopted'] == []
        assert len({row['generation'] for row in block['records']}) == 2
        assert all(row['configured_width']==width for row in block['records'])
        assert {json.loads(request.content)['model'] for request in bundle.state['requests']}==set(configured_models)
        assert block['partial_generations']==[]
        assert len(block['selected_generations']) == 1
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


@pytest.mark.parametrize('invalid',[None,False,True,0,-1,1.5,'9'])
def test_unit_model_call_limit_rejects_nonpositive_or_noninteger(tmp_path,invalid):
    from core.audit.pipeline import AuditPipelineOpts
    with pytest.raises(ValueError,match='^unit_model_call_limit must be a positive integer$'):
        AuditPipelineOpts(target_path=tmp_path,unit_model_call_limit=invalid)
    with pytest.raises(ValueError,match='^unit_model_call_limit must be a positive integer$'):
        orch.OrchestratorConfig(target_path=tmp_path,out_dir=tmp_path/'out',unit_model_call_limit=invalid)


@pytest.mark.parametrize('width',[0,-1,True,2.0])
def test_original_panel_factory_refuses_invalid_configured_width(sdk_clients,tmp_path,width):
    bundle=sdk_clients(run_dir=tmp_path/'out',model_name=MODEL)
    with pytest.raises(ValueError,match='^ordinary_native_factory_review_passes$'):
        make_review_fn(bundle.client,model_name=MODEL,original_review_passes=width)
    assert bundle.state['requests']==[]
    assert bundle.client._attempt_reservation_store.reported()==[]
    assert bundle.client._attempt_reservation_store.pending()==[]
