"""Actual original callee GACK then source-only scalar caller continuation."""
from contextlib import ExitStack
from dataclasses import replace
import json
import sys
import threading
from uuid import uuid4
from time import monotonic

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import original_callee_continuation as callee
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.coverage import journal
from core.coverage.ordinary_commit import descriptor,has_descriptor,row_admitted
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


def _start_callee_frame_observer(observe, targets, previous, previous_thread):
    # Existing profiles retain their original all-event forwarding behavior.
    if previous is None and previous_thread is None:
        from core.audit.tests._targeted_frame_observer import (
            AllThreadMonitoringUnavailable, TargetedFrameObserver,
        )
        try:
            return TargetedFrameObserver(
                observe, targets, all_threads=True,
            ).start()
        except AllThreadMonitoringUnavailable:
            pass
    sys.setprofile(observe)
    threading.setprofile(observe)
    return None


_FOREIGN_CALLBACKS=[]


def _foreign_callee_callback(*args,**kwargs):
    _FOREIGN_CALLBACKS.append('foreign callee callback')
    return None


_GUARD_FAULTS=('scope-final-checker-absent-magic','scope-return-class','scope-return-constructor-code','scope-checker-allocator','scope-source-class','scope-source-constructor','scope-source-constructor-code','scope-delivery-foreign','request-hook-initial','request-hook-third','prepare-hook','invoke-hook',
    'processing-hook','publish-hook','callee-active','retire-hook','retire-lock',
    'class-alias','class-init','class-enter','class-exit','class-enter-code','class-exit-code',
    'class-init-defaults','class-enter-defaults','class-setattr','counter-owner','counter-slot',
    'counter-handoff-stage','counter-ticket-material','counter-issued-row','counter-descriptor',
    'getter-request-return','getter-writer-return','factory-return-enter','factory-return-exit',
    'factory-return-enter-code','factory-return-exit-code','entered-return-exit-code')


@pytest.mark.slow
@pytest.mark.parametrize('fault',[None,'finding-intake','no-ACK','source-drift','copied-prior',
    'unknown-third','protected','private-gap','copied-request','cleanup-poison','cleanup-collision',*_GUARD_FAULTS])
def test_original_source_callee_ACK_then_fresh_scalar_caller_actual_outer_run(
        sdk_clients,tmp_path,monkeypatch,fault):
    target,out=tmp_path/'target',tmp_path/'out'
    target.mkdir()
    source=target/'unit.py'
    source.write_text('def leaf(n):\n    return n + 1\n\ndef caller(n):\n'
        '    if n < 0:\n        return caller(0)\n    return leaf(n)\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python','items':[
        {'kind':'function','name':'leaf','line_start':1,'line_end':2,'sloc':2,'pinned':True,'force_review':True},
        {'kind':'function','name':'caller','line_start':4,'line_end':7,'sloc':4,'pinned':True,'force_review':True}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),'checkpoint_io_timeout_s':30.})
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    seen,receipts,names={},[],[]
    callbacks=[]
    monkeypatch.setattr(sys.modules[__name__],'_FOREIGN_CALLBACKS',callbacks)
    monkeypatch.setattr(callee,'_FOREIGN_CALLBACKS',callbacks,raising=False)
    from core.audit import ordinary_primary_publication as g
    getter_code=g._original_callee_bound.__code__
    factory_code=callee.original_callee_processing.__code__
    enter_code=callee._MainProcessing.__enter__.__code__
    original_active=callee._ACTIVE
    original_epoch=g._EPOCH
    original_lock=callee._LOCK
    owned_maps=(callee._INPUTS,callee._BUNDLES,callee._PUBLISHED,callee._PHASES,
        callee._PHASE_GAPS,callee._ISSUED,callee._REQUEST_FRONTS)
    invoke_code=callee.invoke_original_callee.__code__
    counter_code=callee._original_counter_functions.__code__
    publish_code=callee.publish_original_callee.__code__
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    request_code=AuditKnowledgeRuntime._register_caller_requests.__code__
    close_code=AuditKnowledgeRuntime.close.__code__
    input_capture_code=AuditKnowledgeRuntime._capture_delivered_inputs.__code__
    body='Actual supplied caller code remains advisory, with no mechanical proof.\n'*40+'END-ORIGINAL-CALLER'
    marker=KeyboardInterrupt('actual known-paid callee stop')
    handle=acquire_run_lock(out,'original source callee and ACK-bound scalar caller')
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        # Original money/call/token/output caps selected BEFORE original factory.
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000,usage='known',retries=1)
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.primary_model.max_tokens==16
        def wire(request):
            receipt=primary._active_primary.get()
            valid=receipt is not None and primary.native_primary_input(receipt.context) is receipt
            seen.setdefault('wire_valid',[]).append(valid)
            if not valid:
                names.append('unbound')
                return
            receipts.append(receipt)
            names.append(receipt.origin.function)
            if len(names)==3 and fault=='copied-prior':
                # A copied canonical prior cannot inherit the real old GACK.
                row=next(iter(callee._INPUTS.values()))[1]
                outcomes=row['result'].outcomes
                index=next(i for i,item in enumerate(outcomes) if item is row['prior'])
                outcomes[index]=replace(row['prior'])
                seen['copy']=True
        bundle.state['handler']=wire
        def response(value):
            name=names[-1]
            if len(names)<=2:
                payload={'status':'suspicious' if name=='leaf' else 'clean',
                    'body':'Leaf input bound is unresolved.' if name=='leaf' else 'Caller assumes a checked bound.',
                    'reading_list':[]}
                if name=='leaf':payload['hypothesis']='leaf may omit an arithmetic input bound'
                else:payload['relies_on']=[{'callee':'leaf','file':'unit.py','line_start':1,
                    'assumption':'leaf validates n before arithmetic'}]
            elif len(names)==3:
                payload={'status':'finding' if fault=='finding-intake' or str(fault).startswith('counter-') else 'clean',
                    'body':'Actual callee assessment requests its real recursive caller code.',
                    'hypothesis':'caller input bound remains unresolved' if fault=='finding-intake' or str(fault).startswith('counter-') else '',
                    'reading_list':[],'caller_context_requests':[{'file':'unit.py','function':'caller',
                        'line_start':4,'reason':'Inspect the recursive caller source before reassessment.'}]}
            else:
                payload={'status':'suspicious','body':body,'reading_list':[],
                    'hypothesis':'caller still relies on an unresolved arithmetic input bound'}
            value['choices'][0]['message']['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            if len(names)==3 and fault=='unknown-third':value.pop('usage',None)
            return value
        bundle.state['transform']=response
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{**SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','suspicious','finding']},
            'hypothesis':{'type':'string'},'relies_on':{'type':'array','items':{'type':'object',
                'properties':{'callee':{'type':'string'},'file':{'type':'string'},'line_start':{'type':'integer'},
                    'assumption':{'type':'string'}},'required':['callee','file','line_start','assumption'],
                'additionalProperties':False}},'caller_context_requests':{'type':'array','items':{'type':'object',
                    'properties':{'file':{'type':'string'},'function':{'type':'string'},'line_start':{'type':'integer'},
                        'reason':{'type':'string'}},'required':['file','function','line_start','reason'],
                    'additionalProperties':False}}}}
        reviewer=make_review_fn(bundle.client,schema=schema,
            system_prompt='Inspect supplied source; return bounded review JSON.',escalate_clean=False)
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
            max_workers=1,review_passes=1,resume=False,batch_sloc_threshold=0,prefilter=False,
            prefilter_skip=False,triage=False,vendored_triage=False,validate=False,immediate_verify=False,
            sweep_validate_findings=False,deepen_suspicious=False,max_refinements=0,clean_check=False,
            adversarial=False,enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,iris=False,
            sage_recall=False,domain_model_import=False,dynamic_validation=False,library_replay=False,
            cross_run_import=False,annotations_read=False,llm_budget_client=bundle.client,max_seconds=600)
        config._knowledge_checkpoint_requirement='required'
        config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        cleanup_callbacks=[]
        cleanup_finalizers=[]
        previous=sys.getprofile()
        previous_thread=threading.getprofile()
        def observe(frame,event,value):
            # Collect observations only; assertions run outside best-effort core
            # handlers. The protected-stop case intentionally raises its marker.
            if previous is not None:previous(frame,event,value)
            if (fault=='scope-final-checker-absent-magic' and event=='return'
                    and frame.f_code is callee._INPUT_SOURCE_CUSTODY[5][2].__code__
                    and frame.f_back is not None
                    and frame.f_back.f_code is callee.capture_original_callee_inputs.__code__
                    and 'source' in frame.f_back.f_locals and not seen.get('guard_injected')):
                source_class=callee._INPUT_SOURCE_CUSTODY[1]
                assert '__getattribute__' not in type.__getattribute__(source_class,'__dict__')
                type.__setattr__(source_class,'__getattribute__',_foreign_callee_callback)
                seen['scope_absent_magic_class']=source_class
                seen['guard_injected']=True
            if (fault=='scope-final-checker-absent-magic' and event=='return'
                    and frame.f_code is callee.capture_original_callee_inputs.__code__
                    and 'scope_absent_magic_class' in seen):
                assert value is None and callbacks==[]
                source_class=seen.pop('scope_absent_magic_class')
                assert type.__getattribute__(source_class,'__dict__')['__getattribute__'] is _foreign_callee_callback
                # Keep substitution through actual consumer denial; restore
                # before unrelated normal cleanup reads original source records.
                type.__delattr__(source_class,'__getattribute__')
                seen['scope_absent_magic_denied']=True

            if (fault in ('scope-return-class','scope-return-constructor-code') and event=='return'
                    and frame.f_code is callee._input_current.__code__ and value is True
                    and frame.f_back is not None
                    and frame.f_back.f_code is callee.capture_original_callee_inputs.__code__
                    and 'source' in frame.f_back.f_locals and not seen.get('guard_injected')):
                from core.audit import review_input_scope as input_types
                if fault=='scope-return-class':
                    monkeypatch.setattr(input_types,'CapturedReviewInput',_foreign_callee_callback)
                else:
                    original_constructor=input_types.CapturedReviewInput.__init__
                    monkeypatch.setattr(original_constructor,'__code__',
                        original_constructor.__code__.replace(co_name='changed_at_original_delegate_return'))
                seen['guard_injected']=True
            if (fault=='scope-checker-allocator' and event=='return'
                    and frame.f_code is callee._INPUT_SOURCE_CUSTODY[5][2].__code__
                    and frame.f_back is not None
                    and frame.f_back.f_code is callee.capture_original_callee_inputs.__code__
                    and not seen.get('guard_injected')):
                allocator=callee._INPUT_SOURCE_CUSTODY[4][2]
                seen['scope_allocator_original']=(allocator,allocator.__code__)
                monkeypatch.setattr(allocator,'__code__',_foreign_callee_callback.__code__)
                seen['guard_injected']=True
            if (fault=='scope-checker-allocator' and event=='return'
                    and frame.f_code is callee.capture_original_callee_inputs.__code__
                    and 'scope_allocator_original' in seen):
                assert value is None
                allocator,original_code=seen.pop('scope_allocator_original')
                assert allocator.__code__ is _foreign_callee_callback.__code__
                allocator.__code__=original_code
                seen['scope_allocator_denied']=True
            if (fault in ('scope-source-class','scope-source-constructor','scope-source-constructor-code')
                    and frame.f_code is input_capture_code and event=='call'
                    and len(receipts)==3 and not seen.get('guard_injected')):
                from core.audit import review_input_scope as input_types
                if fault=='scope-source-class':
                    monkeypatch.setattr(input_types,'CapturedReviewInput',_foreign_callee_callback)
                elif fault=='scope-source-constructor':
                    monkeypatch.setattr(input_types.CapturedReviewInput,'__init__',_foreign_callee_callback)
                else:
                    original_constructor=input_types.CapturedReviewInput.__init__
                    monkeypatch.setattr(original_constructor,'__code__',
                        original_constructor.__code__.replace(co_name='changed_original_input_constructor'))
                seen['guard_injected']=True
            if (fault=='scope-delivery-foreign' and frame.f_code is input_capture_code
                    and event=='call' and len(receipts)==3 and not seen.get('guard_injected')):
                review_data=frame.f_locals['review']
                delivered=review_data['external_context_delivery']
                assert delivered[0]['kind']=='callee_contract' and delivered[0]['delivered'] is True
                review_data['external_context_delivery']=[{**delivered[0],'version':'foreign-version'}]
                seen['guard_injected']=True
            if frame.f_code is invoke_code and event=='return' and value is not None:
                history=value.review_result['review_claims']
                scope=value.review_input_scope
                assert type(scope).__name__=='ReviewInputScope'
                assert history['source_inputs']['complete'] is False
                from core.audit.review_context_inputs import context_inputs_from_sources
                assert history['source_inputs']==context_inputs_from_sources(
                    [('target',scope.origin.file,scope.origin.source_identity.sha256)],complete=False)
                assert scope.matches(file=value.file,function=value.function,
                    line_start=scope.origin.line_start,source_inputs=history['source_inputs'])
                assert scope.current(config.target_path)
                seen['actual_incomplete_scope']=scope

            if (frame.f_code is close_code and event=='call'
                    and fault=='cleanup-poison' and not seen.get('cleanup_poisoned')):
                runtime=frame.f_locals['self']
                seen['cleanup_had_published']=bool(callee._PUBLISHED) and bool(callee._INPUTS)
                class ForeignKey:
                    def __hash__(self):
                        cleanup_callbacks.append('foreign hash')
                        return hash('_closed')
                    def __eq__(self,other):
                        cleanup_callbacks.append('foreign equality')
                        return False
                # This is actual mutation at genuine close, after the real
                # known-paid callee and caller publications, not an issued DTO.
                runtime.__dict__[ForeignKey()]='poisoned namespace'
                cleanup_callbacks.clear()  # Injection hashing is not cleanup.
                def foreign_reader(*args,**kwargs):
                    cleanup_callbacks.append('foreign storage reader')
                    raise AssertionError('live storage reader invoked during cleanup')
                monkeypatch.setattr(callee,'_storage',foreign_reader)
                class CleanupProbe:
                    def __del__(self):
                        cleanup_finalizers.append((original_lock._is_owned(),
                            runtime._lock._is_owned(),runtime._assessment_owners.lock._is_owned()))
                for row in callee._INPUTS.values():
                    # Authority validation would deny this extra field. Real
                    # close must still revoke the entire original proof row.
                    if row[1]['runtime'] is runtime:
                        row[1]['cleanup_probe']=CleanupProbe()
                seen['cleanup_poisoned']=True
            if frame.f_code is callee.prepare_original_callee.__code__ and event=='call':
                if callee._ADMISSION.get() is not None and fault=='source-drift':
                    source.write_text(source.read_text()+'# changed before paid callee dispatch\n')
                    seen['source_drift']=True
            if frame.f_code is journal.append_entry.__code__ and event=='return' and fault=='no-ACK':
                entry=frame.f_locals['entry']
                if has_descriptor(entry) and descriptor(entry)['disposition']=='actual-original-callee-continuation':
                    entry.body+=' altered after original WAL append'
                    seen['no_ACK']=True
            if (frame.f_code is getter_code and event=='return' and not seen.get('guard_injected')
                    and ((fault=='getter-request-return' and len(receipts)==1
                            and frame.f_locals['name']=='original_callee_requests_registered')
                        or (fault=='getter-writer-return' and len(receipts)==3
                            and frame.f_locals['name']=='original_callee_writer_current'))):
                # Actual original getter has finished all checks. Mutate its
                # returned ORIGINAL FunctionType, not a pre-getter substitute.
                assert type(value) is tuple and len(value)==8
                monkeypatch.setattr(value[2],'__code__',_foreign_callee_callback.__code__)
                seen['guard_injected']=True
            if (frame.f_code is factory_code and event=='return' and len(receipts)==3
                    and fault in ('factory-return-enter','factory-return-exit',
                        'factory-return-enter-code','factory-return-exit-code')
                    and not seen.get('guard_injected')):
                method='__enter__' if '-enter' in fault else '__exit__'
                if fault.endswith('-code'):
                    monkeypatch.setattr(getattr(callee._MainProcessing,method),'__code__',
                        _foreign_callee_callback.__code__)
                else:monkeypatch.setattr(callee._MainProcessing,method,_foreign_callee_callback)
                seen['guard_injected']=True
            if (frame.f_code is enter_code and event=='return' and len(receipts)==3
                    and fault=='entered-return-exit-code' and value is not None
                    and not seen.get('guard_injected')):
                # Actual tokens have been entered. Cleanup must use its original
                # returned immutable tuple if the live exit body becomes foreign.
                seen['entered_tokens']=value
                monkeypatch.setattr(callee._MainProcessing.__exit__,'__code__',
                    _foreign_callee_callback.__code__)
                seen['guard_injected']=True
            if (frame.f_code is close_code and event=='call' and fault=='cleanup-collision'
                    and not seen.get('cleanup_collision')):
                runtime=frame.f_locals['self']
                seen['cleanup_collision']=True
                seen['collision_had_published']=bool(callee._PUBLISHED) and bool(callee._INPUTS)
                class ForeignCollisionKey:
                    def __init__(self,identity):self.identity=identity
                    def __hash__(self):
                        callbacks.append('foreign registry hash')
                        return self.identity
                    def __eq__(self,other):
                        callbacks.append('foreign registry equality')
                        return False
                    def __del__(self):
                        cleanup_finalizers.append((original_lock._is_owned(),
                            runtime._lock._is_owned(),runtime._assessment_owners.lock._is_owned()))
                # Every populated original key family receives a collision AND a
                # copied owned row at a fresh primitive id. Unowned plain DATA
                # sentinels exercise preservation only, never admission/authority.
                seen['cleanup_survivors']=[]
                for mapping in owned_maps:
                    rows=tuple(dict.items(mapping))
                    if rows:
                        key,row=rows[0]
                        dict.__setitem__(mapping,ForeignCollisionKey(key),row)
                        duplicate=object()
                        dict.__setitem__(mapping,id(duplicate),row)
                        seen.setdefault('duplicate_keys',[]).append(duplicate)
                    survivor=object();key=id(survivor);row=(survivor,)
                    monkeypatch.setitem(mapping,key,row)
                    seen['cleanup_survivors'].append((mapping,key,row))
                callbacks.clear()  # Injecting the keys itself is outside close.
            if (frame.f_code is request_code and event=='call' and not seen.get('guard_injected')
                    and ((fault=='request-hook-initial' and len(receipts)==1)
                        or (fault=='request-hook-third' and len(receipts)==3))):
                monkeypatch.setattr(callee,'original_callee_requests_registered',_foreign_callee_callback)
                seen['guard_injected']=True
            if frame.f_code is invoke_code and event=='return' and value is not None:
                seen['callee_return']=value
                if fault=='protected':raise marker
                if (fault in _GUARD_FAULTS and not fault.startswith(('request-','counter-',
                        'getter-','factory-','entered-'))):
                    hooks={'prepare-hook':'prepare_original_callee','invoke-hook':'invoke_original_callee',
                        'processing-hook':'original_callee_processing','publish-hook':'publish_original_callee',
                        'retire-hook':'_retire_original_callee'}
                    if fault in hooks:monkeypatch.setattr(callee,hooks[fault],_foreign_callee_callback)
                    elif fault=='callee-active':
                        class ForeignContext:
                            def get(self):
                                callbacks.append('foreign context get')
                                return None
                        monkeypatch.setattr(callee,'_ACTIVE',ForeignContext())
                    elif fault=='retire-lock':
                        class ForeignLock:
                            def __enter__(self):callbacks.append('foreign lock enter')
                            def __exit__(self,*args):callbacks.append('foreign lock exit')
                        monkeypatch.setattr(callee,'_LOCK',ForeignLock())
                    elif fault=='class-alias':
                        class ForeignProcessing:
                            def __init__(self,*args):callbacks.append('foreign constructor')
                            def __enter__(self):callbacks.append('foreign enter')
                            def __exit__(self,*args):callbacks.append('foreign exit')
                        monkeypatch.setattr(callee,'_MainProcessing',ForeignProcessing)
                    else:
                        method={'class-init':'__init__','class-enter':'__enter__','class-exit':'__exit__',
                            'class-enter-code':'__enter__','class-exit-code':'__exit__',
                            'class-init-defaults':'__init__','class-enter-defaults':'__enter__',
                            'class-setattr':'__setattr__'}[fault]
                        if fault.endswith('-code'):
                            monkeypatch.setattr(getattr(callee._MainProcessing,method),'__code__',
                                _foreign_callee_callback.__code__)
                        elif fault.endswith('-defaults'):
                            monkeypatch.setattr(getattr(callee._MainProcessing,method),'__defaults__',(None,))
                        else:monkeypatch.setattr(callee._MainProcessing,method,_foreign_callee_callback,raising=False)
                    seen['guard_injected']=True
            if (frame.f_code is counter_code and event=='return' and len(receipts)==3
                    and fault in _GUARD_FAULTS and fault.startswith('counter-')
                    and frame.f_back is not None and frame.f_back.f_code is publish_code
                    and 'record_views' in frame.f_back.f_locals and not seen.get('guard_injected')):
                local=frame.f_back.f_locals
                assert local['status_changed'] is True
                from core.audit import ordinary_primary_publication as g
                handoff=local['value']
                ticket=local['ticket']
                if fault=='counter-owner':
                    receipt=g._g_read(ticket,'receipt')
                    registry=local['data']['registry']
                    newer=registry.begin(receipt.origin,uuid4().hex,config)
                    assert newer is not None and newer is registry.current[receipt.owner.occurrence]
                    seen['newer_owner']=(registry,receipt.owner.occurrence,newer)
                elif fault=='counter-slot':
                    replacement=replace(local['prior'])
                    local['outcomes'][local['index']]=replacement
                    seen['newer_slot']=(local['outcomes'],local['index'],replacement)
                elif fault=='counter-handoff-stage':object.__setattr__(handoff,'stage','retired')
                elif fault=='counter-ticket-material':object.__setattr__(ticket,'material',('changed',))
                elif fault=='counter-issued-row':
                    callee._ISSUED[id(handoff)]=tuple(list(local['original_row']))
                else:
                    # Isolate descriptor mutation from the actual candidate body.
                    local['candidate'].review_result=g._g_clone_data(local['candidate'].review_result)
                    g._g_read(ticket,'descriptor')['injected_after_last_delegate']=True
                seen['guard_injected']=True
            if frame.f_code is callee.remember_original_caller_gap.__code__ and event=='return' and fault=='private-gap':
                data=callee._phase(frame.f_locals['phase'])
                data[5][id(frame.f_locals['gap'])]=None
                seen['private_gap']=True
            if frame.f_code is callee._remember_published.__code__ and event=='call' and fault=='copied-request':
                runtime=frame.f_locals['data']['runtime']
                request,=runtime.caller_requests()
                runtime._caller_requests[request.request_id]=replace(request)
                seen['request_copy']=True
            if frame.f_code is callee.claim_original_caller_gap.__code__ and event=='return':
                seen['claim']=True
            if frame.f_code is orch._apply_reachability_gate.__code__ and event=='call':
                seen['intake_gate']=True
        target_codes = (
            callee._INPUT_SOURCE_CUSTODY[5][2].__code__,
            callee.capture_original_callee_inputs.__code__,
            callee._input_current.__code__,
            input_capture_code,
            invoke_code,
            close_code,
            callee.prepare_original_callee.__code__,
            journal.append_entry.__code__,
            getter_code,
            factory_code,
            enter_code,
            request_code,
            counter_code,
            callee.remember_original_caller_gap.__code__,
            callee._remember_published.__code__,
            callee.claim_original_caller_gap.__code__,
            orch._apply_reachability_gate.__code__,
        )
        unique_codes = {id(code): code for code in target_codes}
        targeted = _start_callee_frame_observer(
            observe, [(code, {'call', 'return'}) for code in unique_codes.values()],
            previous, previous_thread,
        )
        result=None
        try:
            with isolated_audit_shutdown(orch):
                if fault=='protected':
                    with pytest.raises(KeyboardInterrupt) as caught:orch.run_orchestrator(config,reviewer)
                    assert caught.value is marker
                elif fault=='private-gap':
                    with pytest.raises(callee.OriginalCallerDrainRefused):orch.run_orchestrator(config,reviewer)
                elif fault in _GUARD_FAULTS:
                    try:result=orch.run_orchestrator(config,reviewer)
                    except (ValueError,primary.SourceFoundationUnavailable) as refusal:
                        exact_layout_refusal = (fault in ('class-init','class-setattr')
                            and type(refusal) is ValueError
                            and str(refusal)=='ordinary_G_original_layout_changed')
                        exact_owner_refusal = (fault=='counter-owner'
                            and type(refusal) is primary.SourceFoundationUnavailable
                            and str(refusal)=='original_ordinary_G_completion_or_publication_unavailable'
                            and getattr(refusal,'__notes__',[])==['ordinary_publication_gate_v1:native_not_current'])
                        exact_issued_refusal = (fault=='counter-issued-row'
                            and type(refusal) is primary.SourceFoundationUnavailable
                            and str(refusal)=='original_ordinary_G_durable_commit_unavailable'
                            and not getattr(refusal,'__notes__',[]))
                        if not (exact_layout_refusal or exact_owner_refusal or exact_issued_refusal):
                            if (fault not in ('scope-final-checker-absent-magic','scope-delivery-foreign','scope-source-class','scope-source-constructor','scope-source-constructor-code','scope-return-class','scope-return-constructor-code','scope-checker-allocator')
                                    or type(refusal) is not primary.SourceFoundationUnavailable
                                    or str(refusal)!='original_ordinary_G_completion_or_publication_unavailable'):
                                if not str(refusal).startswith('original_callee_'):raise
                        seen['guard_refusal']=str(refusal)
                else:result=orch.run_orchestrator(config,reviewer)
        finally:
            if targeted is None:
                sys.setprofile(previous)
                threading.setprofile(previous_thread)
            else:
                targeted.close()
    assert seen.get('wire_valid') and all(seen['wire_valid'])
    assert receipts and receipts[0].runtime._closed is True
    if fault=='no-ACK':
        # The continuation claim row tampered after its WAL append never
        # minted an ordinary-commit artifact, so it stays pending: the
        # spend-authorizing chokepoint must refuse the journal rather than
        # serve a partial verdict set, and the loaded view must account for
        # the unusable row without admitting it.
        with pytest.raises(journal.JournalIncomplete,match='ordinary_commit_pending'):
            journal.require_complete_entries(out)
        loaded=journal.load_entries_checked(out,fresh=True)
        assert loaded.complete is False and loaded.ordinary_pending==1
        rows=loaded.entries
    else:
        rows=(journal.load_entries_checked(out).entries if fault in _GUARD_FAULTS
            else journal.require_complete_entries(out))
    admitted=[row for row in rows if has_descriptor(row) and row_admitted(row,out_dir=out)]
    callee_rows=[row for row in admitted if descriptor(row)['disposition']=='actual-original-callee-continuation']
    caller_rows=[row for row in admitted if descriptor(row)['disposition']=='actual-original-scalar-continuation']
    if fault in (None,'finding-intake','cleanup-poison','cleanup-collision'):
        # Initial reviews follow scheduler priority/key order, not inventory
        # order. Both owned continuation calls must still follow them in order.
        assert sorted(names[:2])==['caller','leaf'] and names[2:]==['caller','caller']
        assert len(receipts)==4 and len(callee_rows)==len(caller_rows)==1
        assert seen.get('claim') is True
        assert len({id(receipt.unit_lease) for receipt in receipts})==4
        assert receipts[3].owner.generation>receipts[2].owner.generation
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        selected=next(item for item in result.outcomes if item.function=='caller')
        assert selected.status=='suspicious'
        if fault=='finding-intake':
            # The finding intake is reachability-demoted before the fourth
            # suspicious reply. Same-status candidate publication retains the
            # selected prior claim/body while joining the new real caller G.
            assert callee_rows[0].verdict=='suspicious'
            assert selected.body==callee_rows[0].body==caller_rows[0].body
            assert 'Actual callee assessment requests its real recursive caller code.' in selected.body
            assert selected.body.startswith('[reachability gate:')
        else:
            assert selected.body==body
        assert selected.evidence_tool=='' and not selected.claim_refutations
        assert seen.get('actual_incomplete_scope') is not None
        assert selected.review_result['review_claims']['source_inputs']['complete'] is False
        assert result.reviewed==2 and result.errors==0
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert len(descriptor(caller_rows[0])['contributors'])==3
        if fault=='finding-intake':assert seen.get('intake_gate') is True
    elif fault in _GUARD_FAULTS:
        assert seen.get('guard_injected') is True
        if fault=='scope-final-checker-absent-magic':assert seen.get('scope_absent_magic_denied') is True
        if fault=='scope-checker-allocator':assert seen.get('scope_allocator_denied') is True
        assert callbacks==[]
        assert 1<=len(names)<=2 if fault in ('request-hook-initial','getter-request-return') else len(names)==3
        assert not caller_rows
        if fault in ('counter-owner','counter-slot','counter-handoff-stage','counter-ticket-material','counter-issued-row','counter-descriptor'):
            # The original durable G ACK precedes the counter/CAS guard fault.
            # Paid acknowledged DATA survives; the later caller is never admitted.
            assert len(callee_rows)==1
            assert callee_rows[0].body.startswith('[reachability gate:')
            assert 'Actual callee assessment requests its real recursive caller code.' in callee_rows[0].body
            with pytest.raises(primary.SourceFoundationUnavailable) as unavailable:
                g.require_original_completion_or_publication(seen['callee_return'])
            assert type(unavailable.value) is primary.SourceFoundationUnavailable
            assert str(unavailable.value)=='original_ordinary_G_completion_or_publication_unavailable'
        else:
            assert not callee_rows
        assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
        assert bundle.client.reported_spend_usd>0
        store=bundle.client._attempt_reservation_store
        assert len(store.reported())==len(receipts) and store.pending()==[]
        if 'newer_owner' in seen:
            registry,occurrence,newer=seen['newer_owner']
            assert registry.current[occurrence] is newer
        if 'newer_slot' in seen:
            outcomes,index,newer=seen['newer_slot']
            assert outcomes[index] is newer
        assert all(not mapping for mapping in owned_maps)
        receipts[0].runtime.close('repeat_guard_refusal_cleanup')
        assert callbacks==[] and all(not mapping for mapping in owned_maps)
        assert original_active.get() is None and original_epoch.get() is None
    else:
        assert len(names)==(2 if fault=='source-drift' else 3)
        assert not caller_rows
        if fault in ('no-ACK','source-drift','copied-prior','unknown-third','protected'):assert not callee_rows
        if fault=='no-ACK':assert seen.get('no_ACK') is True
        if fault=='source-drift':assert seen.get('source_drift') is True
        if fault=='copied-prior':assert seen.get('copy') is True
        if fault=='private-gap':assert seen.get('private_gap') is True
        if fault=='copied-request':
            assert seen.get('request_copy') is True and len(callee_rows)==1
        if fault=='unknown-third':assert bundle.client._attempt_reservation_store.pending()
        assert bundle.client.reported_spend_usd>0
    if fault=='cleanup-collision':
        assert seen.get('cleanup_collision') is True and seen.get('collision_had_published') is True
        assert callbacks==[]
        assert cleanup_finalizers and all(state==(False,False,False) for state in cleanup_finalizers)
        for mapping,key,row in seen['cleanup_survivors']:
            assert tuple(dict.keys(mapping))==(key,) and dict.get(mapping,key) is row
        receipts[0].runtime.close('repeat_registry_collision_cleanup')
        assert callbacks==[]
        for mapping,key,row in seen['cleanup_survivors']:
            assert tuple(dict.keys(mapping))==(key,) and dict.get(mapping,key) is row
    if fault=='cleanup-poison':
        assert seen.get('cleanup_poisoned') is True and seen.get('cleanup_had_published') is True
        assert cleanup_callbacks==[]
        assert cleanup_finalizers and all(state==(False,False,False) for state in cleanup_finalizers)
        assert not callee._INPUTS and not callee._BUNDLES and not callee._PUBLISHED
        assert not callee._PHASES and not callee._PHASE_GAPS and not callee._ISSUED
        assert not callee._REQUEST_FRONTS
        # Genuine repeated close remains idempotent with both poisons present.
        receipts[0].runtime.close('repeat_original_callee_cleanup')
        assert cleanup_callbacks==[]
        assert not callee._INPUTS and not callee._BUNDLES and not callee._PUBLISHED
        assert not callee._PHASES and not callee._PHASE_GAPS and not callee._ISSUED
        assert not callee._REQUEST_FRONTS
    assert not any(len(row)==3 and row[1]['runtime'] is receipts[0].runtime for row in callee._INPUTS.values())
    assert not any(len(row)==9 and row[1] is receipts[0].runtime for row in callee._PHASES.values())


@pytest.mark.slow
def test_original_callee_history_snapshot_descriptor_none_skips_row(sdk_clients,tmp_path,monkeypatch):
    """History snapshot survives journal rows whose optional descriptor is None.

    The historical-DATA snapshot walks the run's journal through the pinned
    committed-snapshot and descriptor readers. Rows the descriptor reader
    cannot authenticate (including non-claim rows served as-is) yield None and
    must be skipped as unusable — never dereferenced, never matched, and never
    admitted. Valid rows keep their ordinary occurrence match/mismatch
    behavior, and the failed-before-ACK record stays unpublished.
    """
    target,out=tmp_path/'target',tmp_path/'out'
    target.mkdir()
    source=target/'unit.py'
    source.write_text('def leaf(n):\n    return n + 1\n\ndef caller(n):\n'
        '    if n < 0:\n        return caller(0)\n    return leaf(n)\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python','items':[
        {'kind':'function','name':'leaf','line_start':1,'line_end':2,'sloc':2,'pinned':True,'force_review':True},
        {'kind':'function','name':'caller','line_start':4,'line_end':7,'sloc':4,'pinned':True,'force_review':True}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),'checkpoint_io_timeout_s':30.})
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    seen,receipts,names={},[],[]
    from core.audit import ordinary_primary_publication as g
    from core.coverage import ordinary_commit
    descriptor_code=ordinary_commit.descriptor.__code__
    access_code=g._CALLEE_HISTORICAL_CUSTODY[0].__code__
    observed=[]
    body='Actual supplied caller code remains advisory, with no mechanical proof.\n'*40+'END-ORIGINAL-CALLER'
    handle=acquire_run_lock(out,'original source callee history snapshot descriptor none')
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000,usage='known',retries=1)
        def wire(request):
            receipt=primary._active_primary.get()
            valid=receipt is not None and primary.native_primary_input(receipt.context) is receipt
            seen.setdefault('wire_valid',[]).append(valid)
            if not valid:
                names.append('unbound')
                return
            receipts.append(receipt)
            names.append(receipt.origin.function)
        bundle.state['handler']=wire
        def response(value):
            name=names[-1]
            if len(names)<=2:
                payload={'status':'suspicious' if name=='leaf' else 'clean',
                    'body':'Leaf input bound is unresolved.' if name=='leaf' else 'Caller assumes a checked bound.',
                    'reading_list':[]}
                if name=='leaf':payload['hypothesis']='leaf may omit an arithmetic input bound'
                else:payload['relies_on']=[{'callee':'leaf','file':'unit.py','line_start':1,
                    'assumption':'leaf validates n before arithmetic'}]
            elif len(names)==3:
                payload={'status':'clean',
                    'body':'Actual callee assessment requests its real recursive caller code.',
                    'hypothesis':'','reading_list':[],
                    'caller_context_requests':[{'file':'unit.py','function':'caller',
                        'line_start':4,'reason':'Inspect the recursive caller source before reassessment.'}]}
            else:
                payload={'status':'suspicious','body':body,'reading_list':[],
                    'hypothesis':'caller still relies on an unresolved arithmetic input bound'}
            value['choices'][0]['message']['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            return value
        bundle.state['transform']=response
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{**SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','suspicious','finding']},
            'hypothesis':{'type':'string'},'relies_on':{'type':'array','items':{'type':'object',
                'properties':{'callee':{'type':'string'},'file':{'type':'string'},'line_start':{'type':'integer'},
                    'assumption':{'type':'string'}},'required':['callee','file','line_start','assumption'],
                'additionalProperties':False}},'caller_context_requests':{'type':'array','items':{'type':'object',
                    'properties':{'file':{'type':'string'},'function':{'type':'string'},'line_start':{'type':'integer'},
                        'reason':{'type':'string'}},'required':['file','function','line_start','reason'],
                    'additionalProperties':False}}}}
        reviewer=make_review_fn(bundle.client,schema=schema,
            system_prompt='Inspect supplied source; return bounded review JSON.',escalate_clean=False)
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
            max_workers=1,review_passes=1,resume=False,batch_sloc_threshold=0,prefilter=False,
            prefilter_skip=False,triage=False,vendored_triage=False,validate=False,immediate_verify=False,
            sweep_validate_findings=False,deepen_suspicious=False,max_refinements=0,clean_check=False,
            adversarial=False,enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,iris=False,
            sage_recall=False,domain_model_import=False,dynamic_validation=False,library_replay=False,
            cross_run_import=False,annotations_read=False,llm_budget_client=bundle.client,max_seconds=600)
        config._knowledge_checkpoint_requirement='required'
        config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        previous=sys.getprofile()
        previous_thread=threading.getprofile()
        def observe(frame,event,value):
            if previous is not None:previous(frame,event,value)
            if frame.f_code is journal.append_entry.__code__ and event=='return':
                entry=frame.f_locals['entry']
                if (not seen.get('no_ACK') and has_descriptor(entry)
                        and descriptor(entry)['disposition']=='actual-original-callee-continuation'):
                    # Break the signed row after its WAL append: the follow-up
                    # fails before ACK, so the finalizer's history snapshot
                    # walks the journal, and this row's descriptor reads None.
                    entry.body+=' altered after original WAL append'
                    seen['no_ACK']=True
            if (frame.f_code is descriptor_code and event=='return'
                    and frame.f_back is not None and frame.f_back.f_code is access_code):
                record=frame.f_back.f_locals.get('record')
                if record is not None:
                    observed.append((value if value is None or type(value) is not dict
                        else tuple(value['occurrence'])==tuple(record[1])))
        sys.setprofile(observe)
        threading.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                orch.run_orchestrator(config,reviewer)
        finally:
            sys.setprofile(previous)
            threading.setprofile(previous_thread)
    assert seen.get('no_ACK') is True
    assert seen.get('wire_valid') and all(seen['wire_valid'])
    assert len(names)==3
    # The real pinned boundary saw an unavailable (None) descriptor and
    # skipped it without faulting, alongside ordinary valid rows.
    assert None in observed
    assert True in observed or False in observed
    # The tampered claim row's ordinary-commit artifact never minted, so the
    # row stays pending: the spend-authorizing chokepoint must refuse the
    # journal rather than serve a partial verdict set, and the loaded view
    # must account for the unusable row without admitting it.
    with pytest.raises(journal.JournalIncomplete,match='ordinary_commit_pending'):
        journal.require_complete_entries(out)
    loaded=journal.load_entries_checked(out,fresh=True)
    assert loaded.complete is False and loaded.ordinary_pending==1
    rows=loaded.entries
    admitted=[row for row in rows if has_descriptor(row) and row_admitted(row,out_dir=out)]
    assert not [row for row in admitted
        if descriptor(row)['disposition']=='actual-original-callee-continuation']
    assert not [row for row in admitted
        if descriptor(row)['disposition']=='actual-original-scalar-continuation']
    assert bundle.client.reported_spend_usd>0
    assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
