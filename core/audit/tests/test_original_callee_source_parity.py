"""UNRUN: actual original cross-file source/callee/scalar histories.

Only original SDK HTTP JSON and optional detector availability are fixtures.
Original units, owners, receipts, reservations, G/WAL/ACK and reports execute.
"""
from contextlib import ExitStack
import json
import re
import sys
from time import monotonic

import pytest

from core.audit import orchestrator as orch, original_callee_continuation as callee
from core.audit import ordinary_primary_publication as g, primary_review_input as primary
from core.audit.listed_source import CHANGED_DURING_AUDIT
from core.audit.llm_review import make_review_fn, REVIEW_SCHEMA
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.coverage import journal
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
@pytest.mark.parametrize('scenario', ['crossfile-followup','complete-body','two-rounds','scalar-first',
    'contributor-source-before-wire','prior-source-before-wire','contributor-source-after-WAL',
    'withdraw-valid','withdraw-wrong-claim','withdraw-wrong-revision',
    'withdraw-stale-fragment','withdraw-remaining-unknowns','history-copy-ready-receipt',
    'history-reactivate-after-delegate','history-replace-map-after-delegate',
    'withdraw-default-mixed-boundary','history-copy-ready-receipt-after-WAL',
    'history-reactivate-after-delegate-after-WAL','history-replace-map-after-delegate-after-WAL','history-joint-worker-after-WAL'])
def test_original_crossfile_callee_scalar_and_bounded_rounds(
        tmp_path,monkeypatch,sdk_clients,caplog,scenario):
    joint_worker=scenario=='history-joint-worker-after-WAL'
    post_WAL_control=scenario.endswith('-after-WAL') and scenario.startswith('history-')
    if post_WAL_control:scenario=scenario.removesuffix('-after-WAL')
    copied_history=scenario=='history-copy-ready-receipt'
    history_runtime_fault=scenario if scenario in (
        'history-reactivate-after-delegate','history-replace-map-after-delegate') else None
    retention_negative=copied_history or history_runtime_fault is not None or joint_worker
    if retention_negative:
        scenario=('contributor-source-after-WAL' if post_WAL_control else 'contributor-source-before-wire')
    qualified_mixed=scenario=='withdraw-default-mixed-boundary'
    target,out=tmp_path/'target',tmp_path/'out';target.mkdir()
    (target/'callee.py').write_text('def leaf(n):\n    return n + 1\n')
    (target/'caller.py').write_text('def caller(n):\n    return leaf(n)\n')
    (target/'upstream.py').write_text('def upstream(n):\n    return caller(n)\n')
    if qualified_mixed:
        # A real parser-derived parameter-to-system flow conflicts with the
        # scripted clean model claim. No fabricated disagreement/packet.
        for filename in ('callee.py','caller.py','upstream.py'):
            (target/filename).unlink()
        (target/'callee.c').write_text('int leaf(char *n) {\n    return 0; }\n')
        (target/'caller.c').write_text('int caller(char *n) {\n    return system(n); }\n')
        (target/'upstream.c').write_text('int upstream(char *n) {\n    return caller(n); }\n')
    inventory={'target_path':str(target),'files':[
        {'path':file,'language':'c' if qualified_mixed else 'python','items':[{'kind':'function','name':name,
            'line_start':1,'line_end':2,'sloc':2,'pinned':True,'force_review':True}]}
        for file,name in ([('callee.c','leaf'),('caller.c','caller')] if qualified_mixed
            else [('callee.py','leaf'),('caller.py','caller')])]}
    save_checklist(out,inventory)
    # The review checklist has two selected subjects. The genuine caller
    # resolver separately needs the parser inventory of the supplied upstream
    # source, as in the original cross-file fixture; this is not a third review.
    source_inventory={**inventory,'files':[*inventory['files'],
        {'path':'upstream.c' if qualified_mixed else 'upstream.py','language':'c' if qualified_mixed else 'python','items':[{'kind':'function',
            'name':'upstream','line_start':1,'line_end':2,'sloc':2}]}]}
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),'checkpoint_io_timeout_s':30.})
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *args,**kwargs:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *args,**kwargs:({},None))
    lock=acquire_run_lock(out,'original crossfile source parity')
    assert lock is not None and lock.held
    receipts=[];seen={};saved_calls={};scope_rows=[];controller_kwargs={}
    callee_calls=[];scalar_calls=[];refreshes=[];observer_errors=[]
    body='Actual returned callee model concern remains advisory. END-CALLEE-PARITY'
    if scenario=='complete-body':body='Unverified input bound. '*500+'END-CALLEE-PARITY'
    # The C prompt of the mixed case alone reserves about 32000 tokens.
    token_cap=65000 if scenario=='complete-body' else 45000 if qualified_mixed else 30000
    output_limit=4096 if scenario=='complete-body' else 16
    withdrawal=scenario.startswith('withdraw-')
    mixed_boundary=scenario=='withdraw-default-mixed-boundary'
    class MixedScalarBoundaryObserved(BaseException):
        pass
    mixed_stop=MixedScalarBoundaryObserved('observed actual unsupported mixed scalar packet')
    if mixed_boundary:
        # The audit no longer offers a disagreement section with this re-review,
        # because the original runtime declines such a packet. Offer it here, so
        # that the decline itself stays tested.
        from core.audit import knowledge_resume_normal,ready_review_context
        collect_frames=ready_review_context.collect_ready_review_frames
        def collect_with_every_section(*args,**kwargs):
            with monkeypatch.context() as patched:
                patched.setattr(knowledge_resume_normal,'original_normal_runtime',lambda config:None)
                return collect_frames(*args,**kwargs)
        monkeypatch.setattr(ready_review_context,'collect_ready_review_frames',collect_with_every_section)
    if withdrawal and not mixed_boundary:
        # Original a5 publication-unit profile: retain actual IHV intake and
        # aggregation while optional static/tool/synthesis workers are absent.
        # This is intentionally not default-engine integration qualification;
        # scalar admission, native SDK/unit/source/G/fees/report paths are real.
        from core.audit.tests.test_conditional_archive_original_oracles import native_intake_without_engines
        native_intake_without_engines(monkeypatch)
    rendered=[]
    drift=scenario in ('contributor-source-before-wire','prior-source-before-wire',
        'contributor-source-after-WAL')
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=token_cap,usage='known',retries=1,
            model_name='gpt-4o-mini',max_output_tokens=output_limit)
        assert bundle.client.config.max_cost_per_scan==.12
        original_estimator=bundle.provider.estimate_tokens
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
            assert not receipt.unit_lease.closed.is_set()
            prompt=json.loads(request.content)
            assert 'subject_answers' not in prompt['tools'][0]['function']['parameters']['properties']
        bundle.state['handler']=wire
        def response(value):
            receipt=receipts[-1];ctx=receipt.context
            if receipt.origin.function=='leaf':
                concern=(scenario!='scalar-first' or bool(refreshes)) and not withdrawal
                payload={'status':'suspicious' if concern else 'clean',
                    'body':'Fresh callee concern '+str(len(refreshes)) if concern else 'Initial callee clean.',
                    'hypothesis':'leaf input bound unresolved' if concern else '', 'reading_list':[]}
            elif ctx.get('callee_contract_violation') is not None:
                callee_calls.append(receipt)
                payload={'status':'suspicious' if scenario=='complete-body' else 'clean',
                    'body':body,'hypothesis':'caller may miss the input bound' if scenario=='complete-body' else '',
                    'reading_list':[], 'relies_on':[{'callee':'leaf','file':'callee.py','line_start':1,
                        'assumption':'leaf validates the input'}]}
                if scenario=='crossfile-followup':
                    payload['caller_context_requests']=[{'file':'upstream.py','function':'upstream',
                        'line_start':1,'reason':'Inspect the supplied actual caller code.'}]
            elif 'Requested caller-context code' in str(json.loads(bundle.state['requests'][-1].content)):
                scalar_calls.append(receipt)
                assert 'return caller(n)' in str(json.loads(bundle.state['requests'][-1].content))
                payload={'status':'suspicious' if scenario=='crossfile-followup' else 'clean',
                    'body':'Actual supplied upstream code. END-SCALAR-PARITY',
                    'hypothesis':'caller premise remains unresolved' if scenario=='crossfile-followup' else '',
                    'reading_list':[], 'relies_on':[{'callee':'leaf','file':'callee.py','line_start':1,
                        'assumption':'leaf validates the input'}], 'caller_context_requests':[]}
                if withdrawal:
                    from core.audit.review_claims import read_history
                    histories=[]
                    # The JSON transport escapes newlines; read the actual
                    # decoded message text, never a fabricated history DTO.
                    request=json.loads(bundle.state['requests'][-1].content)
                    texts=[message.get('content','') for message in request['messages']
                        if type(message) is dict and type(message.get('content')) is str]
                    prompt='\n'.join(texts)
                    section=prompt.split('### Prior claim identities (historical, unverified statements)',1)[1]
                    for line in section.splitlines():
                        if not line.startswith('{'):continue
                        try:raw=json.loads(line)
                        except ValueError:continue
                        history=read_history(raw)
                        if history is not None:histories.append(history)
                    history,=histories
                    definitions=[row for intake in history['intakes'] for row in intake['claims']]
                    definition,=definitions;reference=definition['reference']
                    fragment=re.search(r'Source fragment:\*\* ([a-f0-9]{32})',prompt).group(1)
                    proposal={name:reference[name] for name in ('claim_id','revision_id')}
                    proposal.update(corrected_premise='I withdraw my earlier unsupported caller premise.',
                        reason='Model reassessment of supplied code only; no checker or caller guarantee.',
                        source_anchors=[{'fragment_id':fragment,'line_start':1,'line_end':1}],
                        remaining_unknowns=[])
                    if scenario=='withdraw-wrong-claim':proposal['claim_id']='f'*32
                    elif scenario=='withdraw-wrong-revision':proposal['revision_id']='f'*32
                    elif scenario=='withdraw-stale-fragment':proposal['source_anchors'][0]['fragment_id']='f'*32
                    elif scenario=='withdraw-remaining-unknowns':proposal['remaining_unknowns']=['A guarantee remains unknown']
                    assert reference['claim_id']!='f'*32 and reference['revision_id']!='f'*32 and fragment!='f'*32
                    rendered.append((reference,fragment))
                    payload['claim_withdrawals']=[proposal]
            else:
                payload={'status':'clean','body':'Initial provisional caller.', 'reading_list':[],
                    'relies_on':[{'callee':'leaf','file':'callee.py','line_start':1,
                        'assumption':'leaf validates the input'}]}
                if withdrawal:
                    # This is a pure caller-context model withdrawal, not a
                    # conditional callee guarantee. Keep real IHV hypothesis /
                    # CWE intake, while avoiding an unrelated external offer.
                    payload.pop('relies_on')
                    payload.update(status='suspicious',body='Unsupported original caller premise.',
                        hypothesis='The supplied caller may lack a required input bound.',cwe='CWE-20')
                    if qualified_mixed:
                        payload.update(status='clean',body='Model claims supplied caller is clean.',hypothesis='')
                if scenario=='scalar-first' or withdrawal:
                    payload['caller_context_requests']=[{'file':'upstream.c' if qualified_mixed else 'upstream.py','function':'upstream',
                        'line_start':1,'reason':'Inspect the supplied caller before callee review.'}]
            encoded=json.dumps(payload)
            value['choices'][0]['message']['tool_calls'][0]['function']['arguments']=encoded
            if scenario=='complete-body':
                prompt_tokens=original_estimator(bundle.state['requests'][-1].content.decode())
                completion_tokens=original_estimator(encoded)
                assert 0<prompt_tokens and 0<completion_tokens<=output_limit
                if ctx.get('callee_contract_violation') is not None:assert completion_tokens>2000
                value['usage']={'prompt_tokens':prompt_tokens,'completion_tokens':completion_tokens,
                    'total_tokens':prompt_tokens+completion_tokens}
            return value
        bundle.state['transform']=response
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{**SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            **{key:REVIEW_SCHEMA['properties'][key] for key in ('relies_on','caller_context_requests')},
            'status':{'type':'string','enum':['clean','suspicious','finding']},'hypothesis':{'type':'string'}}}
        if withdrawal:
            # Withdrawal must target a genuine pipeline ClaimRevision. Enable
            # actual initial IHV intake below; never fabricate IDs in a prompt.
            schema['properties']['cwe']=REVIEW_SCHEMA['properties']['cwe']
        reviewer=make_review_fn(bundle.client,schema=schema,
            system_prompt='Inspect actual supplied source; return bounded model judgment.',escalate_clean=False)
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=source_inventory,
            max_workers=1,review_passes=1,resume=False,batch_sloc_threshold=0,prefilter=False,
            prefilter_skip=False,triage=False,vendored_triage=False,validate=False,immediate_verify=withdrawal,
            sweep_validate_findings=False,deepen_suspicious=False,max_refinements=0,clean_check=False,
            adversarial=False,enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,
            iris=False,sage_recall=False,domain_model_import=False,dynamic_validation=False,
            library_replay=False,cross_run_import=False,annotations_read=False,
            llm_budget_client=bundle.client,max_seconds=600)
        config._knowledge_checkpoint_requirement='required';config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        original_profile=sys.getprofile()
        review_code=orch.review_one_function.__code__
        controller_code=orch._callee_contract_requeue.__code__
        publish_code=callee.publish_original_callee.__code__
        invoke_code=callee.invoke_original_callee.__code__
        # The actual original method code is available before factory calls;
        # no fake pending debit or controller state is installed.
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        debit_code=AuditKnowledgeRuntime._prepare_client_debit.__code__
        history_code=callee._callee_historical_DATA_access.__code__
        from core.audit import ordinary_generation_transition as transitions
        join_code=transitions._join_source_scope.__code__
        history_getter_code=g._original_callee_bound.__code__
        protected_code=g._protected.__code__
        callee_run_code=callee.run_original_callee.__code__
        worker_touches=[]
        class ForeignWorker:
            @property
            def __code__(self):
                worker_touches.append(True)
                raise AssertionError("foreign worker code property executed")
        from core.coverage.ordinary_commit import predecessor_admitted
        history_predecessor_code=predecessor_admitted.__code__
        from core.audit import original_source_continuation as original_scalar
        scalar_prepare_code=original_scalar.prepare_original_scalar.__code__
        # Temporary diagnostic: actual producer RETURN values, no re-evaluation.
        from core.audit.ready_review_context import prepare_ready_disagreement_contexts
        disagreement_code=orch._check_layer_disagreement.__code__
        ready_disagreement_code=prepare_ready_disagreement_contexts.__code__
        disagreement_diagnostic=[]
        def diagnostic_value(item,depth=0):
            if depth>6:return {'type':type(item).__name__}
            if item is None or type(item) in (bool,int,float):return item
            if type(item) is str:return item[:12000]
            if type(item) in (tuple,list):return [diagnostic_value(child,depth+1) for child in item[:32]]
            if type(item) is dict and all(type(key) is str for key in item):
                return {key:diagnostic_value(child,depth+1) for key,child in list(dict.items(item))[:32]}
            return {'type':type(item).__name__}
        watched={review_code,controller_code,publish_code,invoke_code,debit_code,
            history_code,history_getter_code,join_code,protected_code,history_predecessor_code,scalar_prepare_code,disagreement_code,ready_disagreement_code}
        def refresh_leaf():
            fields=saved_calls['leaf'];runtime=fields['knowledge_runtime']
            gap={**fields['gap'],'force_review':True}
            refreshes.append(len(refreshes)+1)
            def original_force(item):
                return orch.review_one_function(item,fields['shared'],config,fields['review_fn'],fields['result'],
                    knowledge_runtime=runtime,start_time=fields['start_time'],collector=fields['collector'],
                    reviewed_outcomes=fields['reviewed_outcomes'],audit_log=fields['audit_log'])
            return runtime.wrap_unit(original_force)(gap)
        def rerun_callee():
            fields=controller_kwargs
            return orch._callee_contract_requeue(fields['result'],config,fields['review_fn'],
                **{name:fields[name] for name in ('checklist','context_map','fuzz_coverage','evidence_index',
                    'knowledge_runtime','discovered_evidence','start_time','ready_joern_gaps',
                    'ready_live_sinks','ready_disagreements','processing_inputs')})
        def checked(frame,event,value):
            if (event=='return' and frame.f_code is join_code and value is not None
                    and (withdrawal or scenario=='crossfile-followup')):
                from core.audit.review_claims import read_history
                fields=frame.f_locals
                actual=fields['outcome'];fresh=fields['fresh']
                history=read_history(actual.review_result['review_claims'])
                assert history is not None
                if scenario=='withdraw-valid':
                    assert actual is fresh
                    assert history['review'] is not None
                    assert history['withdrawal_decisions']['admissible'] is True
                    assert history['assessment_basis']=='model_judgment_withdrawal'
                    from core.audit.assessment_basis import read_assessment_basis
                    basis=read_assessment_basis(history,pass_id=history['review']['origin']['pass_id'],status=actual.status)
                    assert basis is not None and basis['basis']=='model_judgment_withdrawal'
                elif scenario=='crossfile-followup' and actual is fresh:
                    assert history['review'] is not None
                    assert 'withdrawal_decisions' not in history
                    from core.audit.assessment_basis import read_assessment_basis
                    basis=read_assessment_basis(history,pass_id=history['review']['origin']['pass_id'],status=actual.status)
                    assert basis is not None and basis['basis']=='model_judgment'
                    seen['crossfile_selected_fresh_history']=True
                else:
                    assert actual is not fresh
                    assert history['review'] is None
                    assert 'withdrawal_decisions' not in history and 'assessment_basis' not in history
                original_scopes=fields['original_scopes']
                original_inputs=tuple(source for scope in original_scopes if scope is not None
                    for source in scope.inputs)
                actual_scope=actual.review_input_scope
                assert actual_scope is not None
                assert all(any(source is current for current in actual_scope.inputs) for source in original_inputs)
                seen['selected_history_join_observed']=True
            if (joint_worker and not seen.get('joint_worker_installed') and event=='return'
                    and frame.f_code is history_getter_code
                    and frame.f_locals.get('name')=='_callee_historical_DATA_access'
                    and frame.f_back is not None
                    and frame.f_back.f_locals.get('historical_terminal_error') is not None):
                original_functions=callee._FUNCTIONS
                original_state=g._CALLEE_STATE_CUSTODY
                assert len(receipts)==2 and seen.get('actual_post_WAL') is True
                foreign=ForeignWorker()
                replacement=(foreign,(('_re_review_study_enriched',foreign,original_functions[1][0][2]),),())
                seen['joint_worker_originals']=(original_functions,original_state)
                callee._FUNCTIONS=replacement
                g._CALLEE_STATE_CUSTODY=tuple((name,replacement if name=='_FUNCTIONS' else child)
                    for name,child in original_state)
                seen['joint_worker_installed']=True
            if (joint_worker and seen.get('joint_worker_installed') and not seen.get('joint_worker_refused')
                    and event=='return' and frame.f_code is history_code
                    and frame.f_locals.get('operation')=='finish'):
                try:
                    # A profile RETURN while unwinding still sees the outer
                    # caught unit refusal via sys.exception(). Observe the new
                    # actual secondary below at the original cleanup call.
                    assert value is None
                    assert worker_touches==[]
                    row=frame.f_locals['issued'][id(frame.f_locals['value'])]
                    assert row[6] is False
                finally:
                    # Undo only this test's global substitution even if a
                    # regression trips an observer assertion; never poison
                    # another real unit/case in the worker process.
                    callee._FUNCTIONS,g._CALLEE_STATE_CUSTODY=seen['joint_worker_originals']
                seen['joint_worker_return_observed']=True
            if (joint_worker and seen.get('joint_worker_return_observed')
                    and event=='call' and frame.f_code is protected_code
                    and frame.f_back is not None and frame.f_back.f_code is callee_run_code
                    and frame.f_locals.get('error') is frame.f_back.f_locals.get('secondary')):
                refusal=frame.f_locals['error']
                assert type(refusal) is ValueError and str(refusal)=='original_callee_history_worker_definition_changed'
                assert worker_touches==[]
                seen['joint_worker_refused']=True
            if (scenario=='contributor-source-after-WAL' and not retention_negative
                    and event=='return' and frame.f_code is controller_code):
                from dataclasses import replace
                actual_result=frame.f_locals['result']
                actual_config=frame.f_locals['config']
                for participant in actual_result.outcomes:
                    selected=callee.original_callee_historical_DATA_snapshot(
                        actual_result,actual_config,participant)
                    assert selected is not None
                    selected_pin=g._g_builtin_pin(selected)
                    assert callee.original_callee_historical_DATA_snapshot(
                        replace(actual_result),actual_config,participant) is None
                    assert callee.original_callee_historical_DATA_snapshot(
                        actual_result,replace(actual_config),participant) is None
                    assert callee.original_callee_historical_DATA_snapshot(
                        actual_result,actual_config,replace(participant)) is None
                    repeated=callee.original_callee_historical_DATA_snapshot(
                        actual_result,actual_config,participant)
                    assert g._g_builtin_pin(repeated)==selected_pin
                seen['historical_foreign_and_copy_refused']=True
            if (event=='return' and frame.f_code is history_code
                    and frame.f_locals.get('operation')=='finish'
                    and scenario=='contributor-source-after-WAL' and not joint_worker):
                terminal=frame.f_back.f_locals.get('historical_terminal_error')
                if terminal is not None:
                    from core.llm.budget_errors import LLMCallAdmissionRefused
                    from core.audit.knowledge_calls import KnowledgeCallRefused
                    assert type(terminal) in (primary.SourceFoundationUnavailable,LLMCallAdmissionRefused,KnowledgeCallRefused)
                    assert sys.exception() is terminal
                    row=frame.f_locals['issued'][id(frame.f_locals['value'])]
                    assert row[6] is True
                    seen['actual_historical_terminal']=type(terminal).__name__
            if withdrawal and not mixed_boundary and event=='return' and len(disagreement_diagnostic)<32:
                if frame.f_code is disagreement_code:
                    context=frame.f_locals['ctx'];actual=frame.f_locals['outcome']
                    disagreement_diagnostic.append({'producer':'_check_layer_disagreement','line':frame.f_lineno,
                        'file':frame.f_locals['gap'].get('file'),'function':frame.f_locals['gap'].get('name'),
                        'status':actual.status,'evidence_tool':actual.evidence_tool,
                        'mechanical_evidence':diagnostic_value(context.get('mechanical_evidence')),
                        'graded_mechanical':diagnostic_value(context.get('_graded_mechanical')),
                        'sink_unreachable':diagnostic_value(context.get('sink_unreachable')),
                        'returned':value is not None})
                elif frame.f_code is ready_disagreement_code:
                    disagreement_diagnostic.append({'producer':'prepare_ready_disagreement_contexts','line':frame.f_lineno,
                        'returned':[{'occurrence':diagnostic_value(key),'payload':diagnostic_value(child)}
                            for key,child in list(value.items())[:32]] if type(value) is dict else diagnostic_value(value)})
                elif frame.f_code is scalar_prepare_code:
                    packet=frame.f_locals.get('packet');context=frame.f_locals.get('ctx')
                    disagreement_diagnostic.append({'producer':'prepare_original_scalar','line':frame.f_lineno,
                        'selected':value is not None,'packet':diagnostic_value(packet),
                        'disagreement_override':diagnostic_value(context.get('disagreement_override')) if type(context) is dict else None})
            if mixed_boundary and event=='return' and frame.f_code is scalar_prepare_code:
                # DEFAULT-engine boundary qualification only. Observe the
                # genuine decline, then halt this test before legacy fallback;
                # this sentinel is not an application admission/refusal result.
                # Compare no object: pytest needs gigabytes to print this one.
                declined=value is None
                assert declined and len(receipts)==2
                actual_context=frame.f_locals['ctx']
                actual_claim=actual_context['_mechanical_layer_claim']
                assert type(actual_claim) is tuple and actual_claim==(True,True)
                packet=frame.f_locals['packet']
                assert packet['references']==() and packet['explanations']==()
                assert len(packet['caller_contexts'])==1
                assert type(packet['external_context_ids']) is tuple
                assert packet['external_context_ids'] and all(type(item) is str for item in packet['external_context_ids'])
                assert any(item.startswith('context:disagreement:') for item in packet['external_context_ids'])
                seen['default_mixed_declined']=True
                seen['default_prior']=frame.f_locals['prior']
                raise mixed_stop
            if (history_runtime_fault is not None and event=='return' and frame.f_code is history_code
                    and frame.f_locals.get('operation')=='capture'):
                actual_data=frame.f_locals['data']
                seen['history_actual_reservation']=actual_data['reservation']
            if (history_runtime_fault is not None and not seen.get('history_runtime_fault')
                    and event=='return' and frame.f_code is history_predecessor_code and value is True
                    and frame.f_back is not None and frame.f_back.f_code is history_code
                    and frame.f_back.f_locals.get('operation')=='snapshot'):
                fields=frame.f_back.f_locals
                row=fields['row'];runtime=fields['runtime'];active=fields['active']
                actual_reservation=seen['history_actual_reservation']
                assert row[4]==actual_reservation.packet.pass_id and row[6] is True
                assert len(receipts)==2 and all(receipt.unit_lease.closed.is_set() for receipt in receipts)
                runtime_raw=object.__getattribute__(runtime,'__dict__')
                assert runtime_raw['_active'] is active and row[4] not in active
                seen['history_runtime']=runtime
                seen['history_original_active']=active
                seen['history_runtime_fault']=history_runtime_fault
                if history_runtime_fault=='history-reactivate-after-delegate':
                    active[row[4]]=actual_reservation
                    assert active[row[4]] is actual_reservation
                else:
                    replacement=dict(active)
                    assert replacement is not active and row[4] not in replacement
                    runtime_raw['_active']=replacement
                    seen['history_replaced_active']=replacement
            if (copied_history and not seen.get('copied_history') and event=='return'
                    and frame.f_code is history_code and frame.f_locals.get('operation')=='finish'):
                actual=frame.f_locals['value']
                issued=frame.f_locals['issued']
                row=issued[id(actual)]
                assert row[0] is actual and row[6] is True and len(receipts)==2
                copied=tuple(list(row))
                assert copied is not row and all(child is original for child,original in zip(copied,row))
                issued[id(actual)]=copied
                seen['copied_history']=True
            if withdrawal and event=='return' and frame.f_code is scalar_prepare_code:
                # Observe the real original issuer's selected packet/return;
                # never call a predicate or manufacture a handoff for the test.
                assert value is not None
                packet=frame.f_locals['packet']
                assert packet['references']==() and packet['external_context_ids']==()
                assert packet['explanations']==() and len(packet['caller_contexts'])==1
                seen['withdrawal_actual_scalar_prepared']=True
            if drift and not seen.get('source_drift'):
                selected=(event=='call' and frame.f_code is invoke_code
                    and scenario in ('contributor-source-before-wire','prior-source-before-wire'))
                selected=selected or (event=='return' and frame.f_code is debit_code
                    and scenario=='contributor-source-after-WAL' and value is not None
                    and callee._ADMISSION.get() is not None)
                if selected:
                    assert len(receipts)==2
                    filename='caller.py' if scenario=='prior-source-before-wire' else 'callee.py'
                    source=target/filename
                    source.write_text(source.read_text()+'# changed genuine captured dependency\n')
                    seen['source_drift']=filename
                    if scenario=='contributor-source-after-WAL':
                        assert value is not None
                        seen['actual_post_WAL']=True
            if event=='call' and frame.f_code is review_code and frame.f_locals['gap']['name'] not in saved_calls:
                fields=frame.f_locals
                saved_calls[fields['gap']['name']]={name:fields[name] for name in (
                    'gap','shared','review_fn','result','knowledge_runtime','start_time','collector',
                    'reviewed_outcomes','audit_log')}
            if event=='return' and frame.f_code is invoke_code and value is not None:
                scope=value.review_input_scope
                assert scope is not None and scope.current(config.target_path)
                sources=value.review_result['review_claims']['source_inputs']
                assert sources['complete'] is False
                names={row['file'] for row in sources['sources']}
                assert {'callee.py','caller.py'}<=names
                if scenario=='scalar-first':assert 'upstream.py' in names
                scope_rows.append((scope,names))
            if event=='return' and frame.f_code is publish_code and value=='published':
                outcome=frame.f_locals['candidate'];seen.setdefault('callees',[]).append(outcome)
            if event=='return' and frame.f_code is controller_code and not seen.get('driver_started'):
                if scenario not in ('two-rounds','scalar-first'):return
                if scenario=='two-rounds' and len(callee_calls)!=1:return
                if scenario=='scalar-first' and (callee_calls or len(scalar_calls)!=1):return
                seen['driver_started']=True
                controller_kwargs.update({name:frame.f_locals[name] for name in (
                    'result','review_fn','checklist','context_map','fuzz_coverage','evidence_index',
                    'knowledge_runtime','discovered_evidence','start_time','ready_joern_gaps',
                    'ready_live_sinks','ready_disagreements','processing_inputs')})
                result=frame.f_locals['result'];prior=next(item for item in result.outcomes if item.function=='caller')
                refresh_leaf();assert len(callee_calls)==(1 if scenario=='two-rounds' else 0)
                assert rerun_callee()==1
                current=next(item for item in result.outcomes if item.function=='caller')
                assert current is not prior and current.status==prior.status=='clean'
                # Python suppresses recursive profile delivery while this
                # observer drives genuine maintained APIs. Observe the actual
                # returned scope explicitly; never synthesize an event/receipt.
                scope=current.review_input_scope
                assert scope is not None and scope.current(config.target_path)
                manifest=current.review_result['review_claims']['source_inputs']
                assert manifest['complete'] is False
                input_files={row['file'] for row in manifest['sources']}
                assert {'callee.py','caller.py'}<=input_files
                if scenario=='scalar-first':assert 'upstream.py' in input_files
                scope_rows.append((scope,input_files))
                seen['two_distinct_callers']=(prior,current)
                if scenario=='two-rounds':
                    refresh_leaf();before=len(bundle.state['requests'])
                    assert rerun_callee()==0
                    assert len(bundle.state['requests'])==before
                    assert next(item for item in result.outcomes if item.function=='caller') is current
                    seen['third_refused']=True
        def observe(frame,event,value):
            if original_profile is not None:original_profile(frame,event,value)
            if event not in ('call','return') or frame.f_code not in watched:return
            try:checked(frame,event,value)
            except BaseException as error:
                if error is mixed_stop:raise
                observer_errors.append((type(error).__name__,str(error)[:240]))
        sys.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                result=None
                try:result=orch.run_orchestrator(config,reviewer)
                except MixedScalarBoundaryObserved as stop:
                    assert stop is mixed_stop and seen.get('default_mixed_declined') is True
                    assert result is None
                    seen['default_boundary_halted']=True
                except primary.SourceFoundationUnavailable as refusal:
                    if (not retention_negative or str(refusal) not in (
                            'original_ordinary_G_completion_or_publication_unavailable',
                            'original_ordinary_G_durable_commit_unavailable')):
                        raise
                    seen['strict_refusal']=str(refusal)

        finally:
            sys.setprofile(original_profile)
            if withdrawal and not mixed_boundary:
                save_json(out/'withdrawal-disagreement-producer-diagnostic.json',
                    {'scenario':scenario,'observations':disagreement_diagnostic})
            if seen.get('history_runtime_fault'):
                # Keep the injected metadata through the real run/Runtime.close.
                # Only afterward undo this test's exact private-map mutation;
                # actual unit retirement and accounting must already be done.
                actual_runtime=seen['history_runtime']
                actual_raw=object.__getattribute__(actual_runtime,'__dict__')
                assert actual_raw['_closed'] is True and not actual_raw['_active_units']
                assert all(item.lease.closed.is_set() and item.retired.is_set()
                    for item in actual_raw['_issued_unit_leases'].values())
                actual_reservation=seen['history_actual_reservation']
                original_active=seen['history_original_active']
                if history_runtime_fault=='history-reactivate-after-delegate':
                    assert actual_raw['_active'] is original_active
                    remaining=original_active.get(actual_reservation.packet.pass_id)
                    assert remaining is None or remaining is actual_reservation
                    if remaining is actual_reservation:
                        del original_active[actual_reservation.packet.pass_id]
                else:
                    assert actual_raw['_active'] is seen['history_replaced_active']
                    assert not actual_raw['_active'] and not original_active
                    actual_raw['_active']=original_active
                seen['history_poison_held_through_real_close']=True
    assert observer_errors==[]
    if (withdrawal and not mixed_boundary) or scenario=='crossfile-followup':
        assert seen.get('selected_history_join_observed') is True
    if scenario=='crossfile-followup':
        assert seen.get('crossfile_selected_fresh_history') is True
    if scenario=='contributor-source-after-WAL' and not retention_negative:
        assert seen.get('actual_historical_terminal') in ('SourceFoundationUnavailable','LLMCallAdmissionRefused','KnowledgeCallRefused')
        assert seen.get('historical_foreign_and_copy_refused') is True
    if mixed_boundary:
        assert seen.get('default_boundary_halted') is True
        assert len(receipts)==len(bundle.state['requests'])==2
        store=bundle.client._attempt_reservation_store
        assert len(store.reported())==2 and store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert not scalar_calls and not callee_calls and not rendered
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        runtime=receipts[0].runtime
        assert runtime._closed and not runtime._active and not runtime._active_units
        assert not callee._INPUTS and not callee._ISSUED and not callee._PUBLISHED and not callee._PHASES
        admitted=[row for row in journal.load_entries(out,fresh=True) if has_descriptor(row) and row_admitted(row,out_dir=out)]
        assert len(admitted)==2
        assert not any(descriptor(row)['disposition']=='actual-original-scalar-continuation' for row in admitted)
        assert seen['default_prior'].function=='caller' and seen['default_prior'].status=='clean'
        assert bundle.client.config.max_cost_per_scan==.12 and bundle.client.config.max_tokens_per_scan==token_cap
        assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==output_limit
        assert not lock.held
        return
    expected=2 if drift else 3 if withdrawal else {'crossfile-followup':4,'complete-body':3,'two-rounds':6,'scalar-first':5}[scenario]
    assert len(receipts)==len(bundle.state['requests'])==expected
    store=bundle.client._attempt_reservation_store
    assert len(store.reported())==expected and store.pending()==[]
    if not drift:assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert bundle.client.config.max_cost_per_scan==.12 and bundle.client.config.max_tokens_per_scan==token_cap
    assert bundle.client.config.primary_model.model_name=='gpt-4o-mini'
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==output_limit
    if not drift:assert result.reviewed==2 and result.errors==0
    assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    runtime=receipts[0].runtime
    assert runtime._closed and not runtime._active and not runtime._active_units
    assert not callee._INPUTS and not callee._ISSUED and not callee._PUBLISHED and not callee._PHASES
    admitted=[row for row in journal.load_entries(out) if has_descriptor(row) and row_admitted(row,out_dir=out)]
    if drift:
        assert seen.get('source_drift') is not None
        if scenario=='contributor-source-after-WAL':assert seen.get('actual_post_WAL') is True
        assert not callee_calls and not scalar_calls
        assert not any(descriptor(row)['disposition']=='actual-original-callee-continuation' for row in admitted)
        assert len({id(receipt.unit_lease) for receipt in receipts})==2
        assert bundle.client.reported_spend_usd>0
        if retention_negative:
            if joint_worker:
                assert seen.get('joint_worker_refused') is True and worker_touches==[]
            elif copied_history:
                assert seen.get('copied_history') is True
            else:
                assert seen.get('history_runtime_fault')==history_runtime_fault
                assert seen.get('history_poison_held_through_real_close') is True
            refusal,=[record.exc_info[1] for record in caplog.records if record.exc_info
                and record.getMessage()=='the audit stopped after source files changed']
            assert type(refusal) is primary.SourceFoundationUnavailable
            assert str(refusal) in ('original_ordinary_G_completion_or_publication_unavailable',
                'original_ordinary_G_durable_commit_unavailable')
            # The audit ends as one whose source changed. It keeps no replacement.
            assert result.terminated_by==CHANGED_DURING_AUDIT
        else:
            assert 'strict_refusal' not in seen and result is not None
            assert result.reviewed==2 and result.errors==0
            assert not any(item.body==body for item in result.outcomes)
            from core.audit.report import generate_report,write_report,write_markdown_report,_load_review_state
            report=generate_report(out,target_path=target)
            saved=json.loads(write_report(report,out).read_text())
            markdown=write_markdown_report(report,out).read_text()
            retention=saved['historical_retention']
            assert retention['role']=='historical-review-selection-not-authority'
            assert retention['selected_occurrences']==[['callee.py','leaf',1],['caller.py','caller',1]]
            assert retention['unavailable_occurrences']==[]
            assert all(value is False for value in retention['flags'].values())
            assert 'Historical model assessment retained without current source authority' in retention['limitations']
            assert 'Historical model assessment retained without current source authority' in markdown
            state=_load_review_state(out)
            rows=[row for row in state['functions_analysed'] if row.get('historical_retained')]
            assert len(rows)==2 and all(row['current_source_authority'] is False for row in rows)
            from core.audit.record import load_verified_audit_log
            snapshots=[entry['callee_retention'] for entry in load_verified_audit_log(out)
                if entry.get('action')=='original_callee_retained_selection_snapshot']
            snapshot=snapshots[-1]
            assert len(snapshot['selections'])==2
            actual={(tuple(descriptor(row)['occurrence']),descriptor(row)['commit_id']) for row in admitted}
            assert all((tuple(row['occurrence']),row['prior_binding']['commit_id']) in actual
                for row in snapshot['selections'])
            assert all(row['fresh_unadopted_bindings']==[] for row in snapshot['selections'])
        assert not lock.held
        return
    if withdrawal:
        assert seen.get('withdrawal_actual_scalar_prepared') is True
        from core.audit.review_claims import read_history
        from core.audit.record import load_verified_audit_log
        assert len(rendered)==len(scalar_calls)==1 and not callee_calls
        selected=next(item for item in result.outcomes if item.function=='caller')
        assert selected.status==('clean' if scenario=='withdraw-valid' else 'suspicious')
        assert not selected.claim_refutations and not selected.evidence_tool
        history=read_history(selected.review_result['review_claims'])
        assert history is not None and history['complete'] is False
        if scenario=='withdraw-valid':
            decision=history['withdrawal_decisions']
            assert decision['admissible'] is True and decision['reason']=='explicit_model_withdrawal'
            accepted,=decision['accepted']
            assert accepted['reference']==rendered[0][0] and accepted['adjudication']=='model_withdrawn'
            assert history['assessment_basis']=='model_judgment_withdrawal'
        else:
            events=[event for event in load_verified_audit_log(out) if event.get('action')=='study_reassessment']
            event,=events
            assert event['prior_retained'] is True and not event['model_withdrawal']['admissible']
            rejected,=event['model_withdrawal']['rejected']
            expected_reason=('claim_definition_unavailable' if scenario in ('withdraw-wrong-claim','withdraw-wrong-revision')
                else 'source_anchor_unavailable' if scenario=='withdraw-stale-fragment' else 'remaining_unknowns')
            assert rejected['reason']==expected_reason
        assert len([row for row in admitted if descriptor(row)['disposition']=='actual-original-scalar-continuation'])==1
        assert not any(descriptor(row)['disposition']=='actual-original-callee-continuation' for row in admitted)
        assert not lock.held
        return
    callee_rows=[row for row in admitted if descriptor(row)['disposition']=='actual-original-callee-continuation']
    scalar_rows=[row for row in admitted if descriptor(row)['disposition']=='actual-original-scalar-continuation']
    assert len(callee_rows)==(2 if scenario=='two-rounds' else 1)
    assert len(scalar_rows)==(1 if scenario in ('crossfile-followup','scalar-first') else 0)
    assert len({descriptor(row)['commit_id'] for row in callee_rows})==len(callee_rows)
    assert scope_rows
    if scenario=='two-rounds':assert seen.get('third_refused') is True
    from core.audit.report import generate_report,write_report,write_markdown_report
    report=generate_report(out,target_path=target)
    saved=json.loads(write_report(report,out).read_text())
    markdown=write_markdown_report(report,out).read_text()
    assert saved['stats']['reviewed']==2
    if scenario=='complete-body':
        # Renderer deliberately separates retained prose into <=8000-character
        # paragraphs. Verify every original character at JSON/document stages
        # and every exact rendered chunk, not a contiguous cross-paragraph join.
        from core.audit.assessment_record import assessment_record_blocks
        actual=next(row for row in saved['returned_reviewer_assessments']['records'] if row.get('body')==body)
        sections=assessment_record_blocks(report)[0].children
        section=next(block for block in sections if block.kind=='section'
            and block.title=='Returned assessment '+actual['origin']['pass_id'])
        count=(len(body)+7999)//8000
        chunks=[block.text for block in section.children[:count]]
        assert ''.join(chunks)==body and all(chunk in markdown for chunk in chunks)
        assert 'END-CALLEE-PARITY' in markdown
    else:
        assert body in markdown or 'END-SCALAR-PARITY' in markdown
    returned=report['returned_reviewer_assessments']['records']
    assert any(row.get('body')==body for row in returned)
    assert all(row.get('authoritative') is False for row in returned)
    assert all(g._ticket(row) is None for row in returned)
    assert not lock.held
