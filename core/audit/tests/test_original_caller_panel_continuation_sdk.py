"""Original caller-only width-two scheduling/native/publication/report controls."""
from collections import Counter
from contextlib import ExitStack
from copy import copy
import json
import sys
import threading
from threading import Lock, local
from time import monotonic
from uuid import uuid4
from weakref import ref

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as caller, original_panel_handoff as native_panel
from core.audit.llm_review import make_review_fn, REVIEW_SCHEMA
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.audit.run_lock import acquire_run_lock
from core.inventory import save_checklist
from core.json import save_json
from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run, load_run_metadata
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
@pytest.mark.parametrize('fault', [None,'caller-after-ACK','owner-after-ACK','retained-receipt-catalogue','retained-writer-poison-stop',
    'copy-handoff','copy-reservation','copy-packet','copy-main-outcome',
    'unknown-usage','partial-unknown','protected-stop','artifact-write-failure',
    'counter-handoff-reservation','counter-handoff-stage','counter-historical-ack','counter-reservation-retired',
    'counter-packet','counter-material','counter-descriptor','retained-close-namespace','retained-close-history','close-namespace','close-custody-cell','close-extra-capsule','close-rebased-capsule','sibling-pending'])
def test_actual_original_caller_panel_keeps_reservation_and_both_histories(
        tmp_path,monkeypatch,sdk_clients,fault,binding_tamper=None):
    # Optional detector DATA only; original source preparation, selected
    # factories, scheduler/unit, native A-F, whole G and report are retained.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    target=tmp_path/'target';out=tmp_path/'out';target.mkdir()
    (target/'unit.py').write_text('def f(n):\n    return n + 1\n')
    (target/'caller.py').write_text('def caller(n):\n    return f(n)\n')
    initial={'target_path':str(target),'files':[{'path':'unit.py','language':'python',
        'items':[{'kind':'function','name':'f','line_start':1,'line_end':2,'sloc':2}]}]}
    inventory={'target_path':str(target),'files':[*initial['files'],
        {'path':'caller.py','language':'python','items':[
            {'kind':'function','name':'caller','line_start':1,'line_end':2,'sloc':2}]}]}
    save_checklist(out,initial)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
        'checkpoint_io_timeout_s':30.0})
    lock=acquire_run_lock(out,'original caller panel lifecycle')
    assert lock is not None and lock.held
    receipts=[];requests=Counter();seen={};checks=[];observer_errors=[]
    foreign_lock=None;foreign_ready=threading.Event();foreign_release=threading.Event()
    foreign_calls=[];foreign_thread=None
    foreign_held=threading.Event();foreign_timed_out=[]
    state=local();counter_lock=Lock();protected=LLMBudgetExceededError('owned caller panel stop')
    writer_protected=KeyboardInterrupt('owned original retained writer stop')
    strict_retired_faults={'copy-main-outcome','artifact-write-failure',
        'counter-handoff-reservation','counter-handoff-stage','counter-reservation-retired',
        'counter-packet','counter-material','counter-descriptor'}
    strict_incomplete_faults={'unknown-usage','partial-unknown'}

    sibling_pending=threading.Event();sibling_release=threading.Event()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        identity=load_run_metadata(out)['reporting_identity']
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=65000,model_name=MODEL)
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
            request_json=json.loads(request.content)
            properties=request_json['tools'][0]['function']['parameters']['properties']
            assert 'subject_answers' not in properties
            text='\n'.join(str(row.get('content','')) for row in request_json['messages'])
            later='Requested caller-context code' in text
            state.later=later
            with counter_lock:
                requests['continuation' if later else 'initial']+=1
                if fault=='sibling-pending' and later:
                    state.pending_ordinal=requests['continuation']
                    if state.pending_ordinal==1:seen['pending_first_receipt']=receipt
            if later:
                assert 'return f(n)' in text
                if fault=='unknown-usage' or fault=='partial-unknown' and requests['continuation']==2:
                    bundle.state['usage']='missing'
                if fault=='protected-stop':raise protected
        def transform(response):
            later=state.later
            payload={'status':'clean' if later else 'suspicious',
                'body':'Caller code visible; no global safety claim.' if later else 'Caller premise unresolved.',
                'hypothesis':'' if later else 'argument may reach f without validation',
                'reading_list':[], 'caller_context_requests':[] if later else [
                    {'file':'caller.py','function':'caller','line_start':1,
                     'reason':'Inspect whether this caller validates n.'}]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            else:message['content']=json.dumps(payload)
            if fault=='sibling-pending' and later and state.pending_ordinal==2:
                # Real second HTTP response is held before SDK parsing, after
                # its genuine reservation and unchanged source/currentness checks.
                sibling_pending.set()
                assert sibling_release.wait(120),'first native member did not complete with sibling pending'
            return response
        bundle.state['handler']=wire;bundle.state['transform']=transform
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','suspicious']},
            'hypothesis':{'type':'string'},
            'caller_context_requests':REVIEW_SCHEMA['properties']['caller_context_requests']}}
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
            models=[MODEL],multi_model=False,review_passes=2,review_fns_by_model=None,
            profile='deployed',max_workers=1,resume=False,batch_sloc_threshold=0,
            prefilter=False,prefilter_skip=False,triage=False,vendored_triage=False,
            validate=False,immediate_verify=False,sweep_validate_findings=False,
            deepen_suspicious=False,max_refinements=0,clean_check=False,adversarial=False,
            enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,
            iris=False,sage_recall=False,domain_model_import=False,dynamic_validation=False,
            library_replay=False,cross_run_import=False,annotations_read=False,
            llm_budget_client=bundle.client,max_seconds=600)
        review=make_review_fn(bundle.client,model_name=MODEL,schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            escalate_clean=False,original_review_passes=config.review_passes)
        config.review_fns_by_model={MODEL:review}
        config._knowledge_checkpoint_requirement='required';config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        original=sys.getprofile();original_threads=threading.getprofile()
        main_ident=threading.get_ident()
        from core.atomic_fs import write_bytes_atomically
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        close_code=AuditKnowledgeRuntime.close.__code__
        from core.audit import executor as original_executor
        budget_code=original_executor._is_budget_stop.__code__
        executor_code=original_executor.run_executor_sync.__code__
        target_codes={caller.capture_original_caller_reservation.__code__,caller.prepare_original_caller_panel.__code__,
            caller.invoke_original_caller_panel.__code__,caller._MainProcessing.__enter__.__code__,
            caller._MainProcessing.__exit__.__code__,g.original_live_acknowledged.__code__,
            caller.publish_original_caller_panel.__code__,native_panel.capture_original_member_return.__code__,
            caller._original_counter_functions.__code__,write_bytes_atomically.__code__,close_code,
            caller._retain_original_caller_DATA.__code__,
            caller._RETAINED_EVENT_WRITER[2].__code__,caller._original_retained_receipt_access.__code__,
            caller.read_original_caller_panel_billing.__code__}
        if fault=='protected-stop':target_codes.update((budget_code,executor_code))
        target_code_ids={id(code) for code in target_codes}
        binding_capture=native_panel.capture_original_panel_report.__code__
        binding_write=native_panel.write_original_panel_report.__code__
        binding_probe={}
        if binding_tamper is not None:target_code_ids.update((id(binding_capture),id(binding_write)))
        poisoned=[]
        callback_count=[0]
        class ForeignKey:
            def __hash__(self):return hash('_CALLER_PANEL_METADATA_CUSTODY')
            def __eq__(self,other):
                callback_count[0]+=1
                return False
        def checked(frame,event,value):
            if frame.f_code is caller.read_original_caller_panel_billing.__code__ and event=='return' and value is not None:
                assert type(value) is tuple and len(value)==2
                seen['booked_result']=frame.f_locals['result']
                seen['native_billing']=value

            nonlocal foreign_lock,foreign_thread
            if binding_tamper is not None and frame.f_code in (binding_capture,binding_write):
                if event=='call' and not binding_probe and ((binding_tamper=='choice-dual' and frame.f_code is binding_capture)
                        or (binding_tamper=='export-dual' and frame.f_code is binding_write)):
                    assert seen['ACK'] is True and len(seen['native_returns'])==4
                    prior_pair=seen['prior_publication_binding'];fresh_pair=seen['fresh_publication_binding']
                    assert prior_pair!=fresh_pair
                    result=frame.f_locals['result'];prior,=result.outcomes
                    assert prior is seen['prior']
                    if binding_tamper=='choice-dual':
                        key=(id(result),prior.file,prior.function,prior.line)
                        genuine=native_panel._PANEL_REPORT_CHOICES[key]
                        assert genuine[6]==prior_pair
                        replacement=(*genuine[:6],fresh_pair)
                        native_panel._PANEL_REPORT_CHOICES[key]=replacement
                        native_panel._PANEL_REPORT_PUBLICATION_PINS[id(replacement)]=(replacement,replacement[6])
                        binding_probe.update(key=key,genuine=genuine,replacement=replacement,phase=binding_capture)
                    else:
                        key=id(frame.f_locals['carrier']);genuine=native_panel._PANEL_RECORDED_EXPORTS[key]
                        original_row,=genuine[4]
                        assert original_row[7]==prior_pair
                        replacement=(*genuine[:4],((*original_row[:7],fresh_pair),),genuine[5])
                        native_panel._PANEL_RECORDED_EXPORTS[key]=replacement
                        native_panel._PANEL_REPORT_PUBLICATION_PINS[id(replacement)]=(replacement,replacement[4])
                        binding_probe.update(key=key,genuine=genuine,replacement=replacement,phase=binding_write)
                    binding_probe['attempted']=fresh_pair
                elif event=='return' and binding_probe and frame.f_code is binding_probe['phase']:
                    mapping=(native_panel._PANEL_REPORT_CHOICES if binding_tamper=='choice-dual'
                        else native_panel._PANEL_RECORDED_EXPORTS)
                    assert mapping[binding_probe['key']] is binding_probe['replacement']
                    if binding_tamper=='export-dual':assert frame.f_locals['record'] is binding_probe['genuine']
                    mapping[binding_probe['key']]=binding_probe['genuine']
                    native_panel._PANEL_REPORT_PUBLICATION_PINS.pop(id(binding_probe['replacement']))
                    binding_probe['observed']=True
            if (fault=='retained-receipt-catalogue'
                    and frame.f_code is caller._original_retained_receipt_access.__code__
                    and frame.f_locals.get('issued_receipt') is not None):
                if event=='call':
                    class ForeignCatalogue:
                        def __iter__(self):
                            callback_count[0]+=1
                            raise AssertionError('foreign endpoint catalogue iterated')
                    seen['catalogue_original']=g._CALLER_PANEL_BINDINGS
                    g._CALLER_PANEL_BINDINGS=ForeignCatalogue()
                elif event=='return' and 'catalogue_original' in seen:
                    g._CALLER_PANEL_BINDINGS=seen['catalogue_original']
                    assert value is frame.f_locals['issued_receipt']
                    assert callback_count==[0]
                    seen['catalogue_no_callback']=True
            if (fault in ('caller-after-ACK','owner-after-ACK','retained-close-namespace','retained-close-history','retained-receipt-catalogue') and event=='return'
                    and frame.f_code is caller._RETAINED_EVENT_WRITER[2].__code__):
                parent=frame.f_back
                if parent is not None and parent.f_code is caller._retain_original_caller_DATA.__code__:
                    # Real durable writer has returned; no original committed
                    # issuance transition has occurred. ready=True plus BOTH
                    # mirrored rows cannot grant historical DATA prematurely.
                    pending=parent.f_locals['row'];record=parent.f_locals['record']
                    result=parent.f_locals['result'];prior=parent.f_locals['prior']
                    key=parent.f_locals['key'];old_ready=record.ready
                    forged=(*pending[:4],(*pending[4][:3],True),pending[5])
                    try:
                        record.ready=True
                        caller._CALLER_HISTORY[key]=forged;caller._CALLER_HISTORY_PINS[key]=forged
                        assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is None
                        assert id(record) not in caller._RETAINED_RECEIPTS
                        seen['pending_ready_denied']=True
                    finally:
                        record.ready=old_ready
                        caller._CALLER_HISTORY[key]=pending;caller._CALLER_HISTORY_PINS[key]=pending
            if (fault in ('caller-after-ACK','owner-after-ACK','retained-close-namespace','retained-close-history','retained-receipt-catalogue') and event=='return'
                    and frame.f_code is caller._retain_original_caller_DATA.__code__ and value is True):
                result=frame.f_locals['result'];prior=frame.f_locals['prior'];key=frame.f_locals['key']
                original_row=caller._CALLER_HISTORY[key];record=original_row[4][1]
                receipt=caller._RETAINED_RECEIPTS[id(record)]
                assert receipt[0] is record and receipt[1] is record.fixed and receipt[3] is original_row
                assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is not None
                # Keep the exact authentic fixed tuple and canonical material;
                # only original issuance identity differs in this attack.
                forged_record=copy(record)
                forged_row=(*original_row[:4],(original_row[4][0],forged_record,record.fixed,True),original_row[5])
                try:
                    caller._CALLER_HISTORY[key]=forged_row;caller._CALLER_HISTORY_PINS[key]=forged_row
                    assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is None
                    seen['copied_record_both_rows_denied']=True
                    # Even the genuine original record in a newly copied row
                    # cannot replace the original issued row's identity.
                    copied_row=tuple(list(original_row))
                    caller._CALLER_HISTORY[key]=copied_row;caller._CALLER_HISTORY_PINS[key]=copied_row
                    assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is None
                    seen['copied_row_denied']=True
                finally:
                    caller._CALLER_HISTORY[key]=original_row;caller._CALLER_HISTORY_PINS[key]=original_row
                original_body=prior.body
                try:
                    prior.body+=' Altered after genuine retention issuance.'
                    assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is None
                    seen['altered_material_denied']=True
                finally:prior.body=original_body
                # This is the genuine fresh four-call pipeline candidate with
                # actual collector ACK, not a copied DTO or newly minted owner.
                newer=frame.f_locals['candidate'];slot=result.outcomes.index(prior)
                try:
                    result.outcomes[slot]=newer
                    assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is None
                    assert result.outcomes[slot] is newer
                    seen['newer_canonical_denied']=True
                finally:result.outcomes[slot]=prior
                with pytest.raises(primary.SourceFoundationUnavailable) as refused:
                    g.require_original_completion_or_publication(prior)
                # The refusing function keeps its error in a local name; the
                # driver checks that. Drop the traceback of this extra refusal,
                # or it holds the frames observed here, and with them the record.
                refused.value.__traceback__=None
                del refused
                seen['strict_G_refused_open']=True
                assert caller.original_caller_retained_DATA_snapshot(result,config,prior) is not None
            if (fault=='retained-writer-poison-stop' and event=='return'
                    and frame.f_code is caller._retain_original_caller_DATA.__code__
                    and seen.get('writer_poisoned') is True):
                # Observe original producer exception cleanup BEFORE Runtime.close
                # can supply a separate revocation. Live aliases remain hostile.
                assert callback_count==[0]
                assert all(not mapping for mapping in seen['writer_originals'][1:])
                assert seen['writer_result'].outcomes==[seen['prior']]
                seen['writer_cleanup_observed']=True
            if fault=='protected-stop' and event=='return':
                if frame.f_code is budget_code and value is True and frame.f_locals.get('exc') is protected:
                    parent=frame.f_back
                    assert parent is not None and parent.f_code is executor_code
                    assert parent.f_locals.get('exc') is protected
                    assert parent.f_locals.get('config') is config
                    seen['budget_marker']=protected
                    seen['budget_result']=parent.f_locals['result']
                    seen['budget_stats']=parent.f_locals['stats']
                elif frame.f_code is executor_code and seen.get('budget_marker') is protected:
                    assert value is seen['budget_stats']
                    assert frame.f_locals.get('result') is seen['budget_result']
                    assert value.budget_stopped is True
                    assert seen['budget_result'].terminated_by=='llm_budget_exceeded'
                    seen['budget_return']=True
            if (fault=='sibling-pending'
                    and frame.f_code is native_panel.capture_original_member_return.__code__
                    and frame.f_locals.get('receipt') is seen.get('pending_first_receipt')):
                if event=='call':
                    # The first actual SDK call has released the same-model key
                    # lock. Wait here, outside the native function's locks, so
                    # the sibling can enter its real response transform.
                    assert sibling_pending.wait(120),'actual sibling response did not become pending'
                elif event=='return':
                    try:
                        assert value is True
                        receipt=frame.f_locals['receipt'];work='review:'+receipt.owner.pass_id
                        store=bundle.client._attempt_reservation_store
                        pending=[row for row in store.pending() if row['work_id']==work]
                        reported=[row for row in store.reported() if row['work_id']==work]
                        member=native_panel._member_lookup(native_panel._WORKER.get())[1]
                        own={identity for identity,_ in member['invoices']}
                        assert len(pending)==len(reported)==len(own)==1
                        assert {row['attempt_id'] for row in reported}==own
                        assert pending[0]['attempt_id'] not in own
                        assert 'publication' not in seen and seen.get('ACK') is not True
                        seen['pending_member_proof']=True
                    finally:
                        sibling_release.set()
            if event=='return' and frame.f_code is native_panel.capture_original_member_return.__code__ and value is True:
                receipt=frame.f_locals['receipt']
                seen.setdefault('native_returns',[]).append(receipt)
                checks.append(('native A-F returned within real open unit',not receipt.unit_lease.closed.is_set()))
            if event=='return' and frame.f_code is caller.capture_original_caller_reservation.__code__:
                reservation=frame.f_locals['reservation']
                if id(reservation) in caller._SCHEDULED:
                    seen['reservation']=reservation;seen['runtime']=frame.f_locals['runtime']
                    checks.append(('reservation width from original allocator',frame.f_locals['required_calls']==2))
            if event=='return' and frame.f_code is caller.prepare_original_caller_panel.__code__ and value is not None:
                seen['handoff']=value;seen['prior']=frame.f_locals['prior']
                seen['prior_body']=seen['prior'].body;seen['prior_hypothesis']=seen['prior'].hypothesis
                prior_ticket=g._ticket(seen['prior'])
                prior_commit=frame.f_locals['prior_commit']
                seen['prior_publication_binding']=(g._g_read(prior_ticket,'descriptor')['commit_id'],g._g_read(prior_commit,'digest'))
            if event=='call' and frame.f_code is caller.prepare_original_caller_panel.__code__ and fault=='copy-reservation':
                # Capture the actual prior before original preparation refuses;
                # a refused preparation has no successful return observation.
                seen['prior']=frame.f_locals['prior']
                seen['prior_body']=seen['prior'].body;seen['prior_hypothesis']=seen['prior'].hypothesis
                frame.f_locals['reservation']=copy(frame.f_locals['reservation']);seen['fault']=fault
            if event=='call' and frame.f_code is caller.invoke_original_caller_panel.__code__ and frame.f_locals['value'] is not None:
                if fault=='copy-handoff':
                    frame.f_locals['value']=copy(frame.f_locals['value']);seen['fault']=fault
                elif fault=='copy-packet':
                    value=frame.f_locals['value'];reservation=value.reservation
                    object.__setattr__(reservation,'packet',copy(reservation.packet));seen['fault']=fault
            if event=='call' and frame.f_code is caller._MainProcessing.__enter__.__code__:
                processing=frame.f_locals['self']
                if processing.value is not None and fault=='copy-main-outcome':
                    processing.outcome=copy(processing.outcome);seen['fault']=fault
            if event=='call' and fault=='artifact-write-failure' and frame.f_code.co_name=='write_bytes_atomically':
                parent=frame.f_back
                if (parent is not None and parent.f_code.co_name=='write_original_commit'
                        and parent.f_code.co_filename.endswith('/core/coverage/ordinary_commit.py')
                        and parent.f_locals.get('value',{}).get('disposition')=='actual-original-caller-panel-continuation'):
                    path=parent.f_locals['path']
                    path.mkdir(parents=True,exist_ok=False)
                    seen['fault']=fault
            if (event=='return' and frame.f_code is caller._original_counter_functions.__code__
                    and seen.get('ACK') is True and 'fault' not in seen):
                parent=frame.f_back
                if parent is not None and parent.f_code is caller.publish_original_caller_panel.__code__:
                    value=seen['handoff'];seen['result']=parent.f_locals['result']
                    if fault=='counter-handoff-reservation':value.reservation=copy(value.reservation)
                    elif fault=='counter-handoff-stage':value.stage='retired'
                    elif fault=='counter-historical-ack':
                        # Change ONLY the actual issued handoff's authenticated
                        # ACK pointer after the last original policy return.
                        # Equal contents cannot replace original issuance.
                        original_ack=value.historical_ack
                        assert type(original_ack) is tuple and len(original_ack)==10
                        assert original_ack is parent.f_locals['data']['historical_ack']
                        changed_ack=tuple(list(original_ack))
                        assert changed_ack is not original_ack and changed_ack==original_ack
                        value.historical_ack=changed_ack
                        seen['historical_ack_pointer_changed']=True
                    elif fault=='counter-reservation-retired':
                        seen['runtime'].fail(seen['reservation'],'owned_last_delegate_retirement',ctx=parent.f_locals['data']['context'])
                    elif fault=='counter-packet':
                        packet=seen['reservation'].packet
                        seen['original_packet_answers']=packet.caller_contexts
                        assert len(seen['original_packet_answers'])==2
                        object.__setattr__(packet,'caller_contexts',packet.caller_contexts[:1])
                    elif fault=='counter-material':parent.f_locals['candidate'].body+=' Changed at final policy return.'
                    elif fault=='counter-descriptor':
                        from core.coverage.ordinary_commit import KEY
                        candidate=parent.f_locals['candidate']
                        # Equal detached presentation isolates descriptor-only
                        # mutation from the existing candidate-material control.
                        candidate.review_result=g._g_clone_data(candidate.review_result)
                        descriptor=g._g_read(g._ticket(candidate),'descriptor')
                        assert descriptor is not candidate.review_result['review_claims'][KEY]
                        descriptor['unregistered_caller_probe']='changed after last delegate'
                    else:return
                    seen['fault']=fault
            if event=='call' and frame.f_code is close_code and frame.f_locals.get('self') is seen.get('runtime'):
                if (fault in ('close-namespace','retained-close-namespace','retained-close-history')
                        and not poisoned and 'retained_record_ref' not in seen):
                    if fault in ('retained-close-namespace','retained-close-history'):
                        assert len(caller._RETAINED_RECEIPTS)==1
                        issued,=caller._RETAINED_RECEIPTS.values()
                        original_record=issued[0];original_row=issued[3];key=issued[5]
                        seen['retained_record_ref']=ref(original_record)
                        # The original strong receipt is now independent of
                        # BOTH changed live history rows; close must revoke it.
                        changed=(*original_row[:4],(original_row[4][0],copy(original_record),
                            original_record.fixed,True),original_row[5])
                        caller._CALLER_HISTORY[key]=changed;caller._CALLER_HISTORY_PINS[key]=changed
                    if fault=='retained-close-history':
                        # Foreign key collides with the original primitive
                        # history key. No get/pop may compare it during close.
                        class ForeignHistoryKey:
                            def __hash__(self):return hash(key)
                            def __eq__(self,other):
                                callback_count[0]+=1
                                return False
                        foreign=ForeignHistoryKey()
                        caller._CALLER_HISTORY[foreign]=changed
                        caller._CALLER_HISTORY_PINS[foreign]=changed
                        # Insertion itself may compare the original tuple to a
                        # foreign key; count only actual close from this point.
                        callback_count[0]=0
                        seen['fault']=fault
                    else:
                        namespace=vars(g);saved=namespace.pop('_CALLER_PANEL_METADATA_CUSTODY')
                        foreign=ForeignKey();namespace[foreign]=saved
                        poisoned.append((namespace,foreign,saved));seen['fault']=fault
                elif fault in ('close-extra-capsule','close-rebased-capsule') and 'fault' not in seen:
                    foreign_lock=threading.RLock()
                    def hold_foreign_lock():
                        with foreign_lock:
                            foreign_held.set();foreign_ready.set()
                            if not foreign_release.wait(120):foreign_timed_out.append(True)
                            foreign_held.clear()
                    foreign_thread=threading.Thread(target=hold_foreign_lock,daemon=True)
                    foreign_thread.start()
                    checks.append(('foreign lock actually held at real close',foreign_ready.wait(5) and foreign_held.is_set()))
                    function=AuditKnowledgeRuntime.close
                    original_custody=function.__dict__['original_caller_cleanup_custody']
                    # Genuine original closure/named backup/issued record stay
                    # intact. Only an extra string-keyed shaped capsule is added.
                    forged=(foreign_lock,tuple({} for _ in range(9)),*original_custody[2:])
                    if fault=='close-rebased-capsule':
                        cells=dict(zip(function.__code__.co_freevars,function.__closure__))
                        cell=cells['caller_cleanup_selected']
                        seen['rebased']=(cell,cell.cell_contents,function,
                            function.__dict__['original_caller_cleanup_issued'],original_custody)
                        changed=(forged,)
                        cell.cell_contents=changed
                        function.__dict__['original_caller_cleanup_issued']=changed
                        function.__dict__['original_caller_cleanup_custody']=forged
                        # BOTH independent original G bindings remain unchanged.
                    else:
                        function.__dict__['extra_cleanup_capsule']=forged
                        seen['extra_capsule']=(function,forged)
                    seen['fault']=fault
                elif fault=='close-custody-cell' and 'fault' not in seen:
                    function=AuditKnowledgeRuntime.close
                    cells=dict(zip(function.__code__.co_freevars,function.__closure__))
                    cell=cells['caller_cleanup_selected'];seen['cell']=(cell,cell.cell_contents)
                    # Original issued G custody must revoke even if this actual
                    # selected cell falsely claims no caller family was bound.
                    cell.cell_contents=False;seen['fault']=fault
            if event=='return' and frame.f_code is close_code and frame.f_locals.get('self') is seen.get('runtime'):
                checks.append(('hostile metadata retained through actual close',callback_count[0]==0))
                if fault in ('close-extra-capsule','close-rebased-capsule'):
                    checks.append(('foreign lock held throughout original cleanup',foreign_held.is_set() and not foreign_release.is_set() and not foreign_timed_out))
                checks.append(('real close revokes all original strong handoff proofs',not caller._ISSUED and not caller._HANDOFF_PINS))
                checks.append(('real close revokes independent original retained receipts',
                    not (seen['writer_originals'][3] if fault=='retained-writer-poison-stop' and 'writer_originals' in seen
                        else caller._RETAINED_RECEIPTS)))
                if fault in ('retained-close-namespace','retained-close-history'):
                    checks.append(('original retained record released after both history rows replaced',seen['retained_record_ref']() is None))
            if event=='return' and frame.f_code is g.original_live_acknowledged.__code__ and value is True:
                parent=frame.f_back
                if parent is not None and parent.f_code is caller.publish_original_caller_panel.__code__:
                    seen['ACK']=True
                    seen['fresh_publication_binding']=(parent.f_locals['historical_descriptor']['commit_id'],
                        g._g_read(parent.f_locals['historical_commit'],'digest'))
                    if fault in ('caller-after-ACK','retained-close-namespace','retained-close-history','retained-receipt-catalogue','retained-writer-poison-stop') and 'fault' not in seen:
                        (target/'caller.py').write_text('def caller(n):\n    return f(n + 9)\n');seen['fault']=fault
                    elif fault=='owner-after-ACK' and 'fault' not in seen:
                        receipt=g._g_read(g._ticket(parent.f_locals['candidate']),'receipt')
                        seen['newer_owner']=receipt.owner.registry.begin(receipt.origin,uuid4().hex,config)
                        seen['owner_registry']=receipt.owner.registry;seen['owner_occurrence']=(parent.f_locals['candidate'].file,parent.f_locals['candidate'].function,parent.f_locals['candidate'].line)
                        seen['fault']=fault
            if event=='return' and frame.f_code is caller.publish_original_caller_panel.__code__:
                if frame.f_locals.get('value') is not None:seen['publication']=value
                seen['publication_line']=frame.f_lineno
        def observe(frame,event,value):
            if (event=='c_call' and threading.get_ident()==main_ident
                    and foreign_lock is not None
                    and getattr(value,'__self__',None) is foreign_lock):
                foreign_calls.append(getattr(value,'__name__',''))
                foreign_release.set()
            previous=original if threading.get_ident()==main_ident else original_threads
            if previous is not None:previous(frame,event,value)
            if event not in ('call','return') or id(frame.f_code) not in target_code_ids:return
            try:checked(frame,event,value)
            except BaseException as error:
                observer_errors.append((type(error).__name__,str(error)[:240]))
                if fault=='sibling-pending':sibling_release.set()
        if fault=='retained-writer-poison-stop':
            from core.json import jsonl
            original_append=jsonl._append_jsonl_bytes
            def append_with_retained_failure(path,line,*,mode=0o644):
                payload=json.loads(line)
                if type(payload) is not dict or payload.get('action')!='original_caller_retained_assessment':
                    return original_append(path,line,mode=mode)
                writer_frame=sys._getframe(1)
                while writer_frame is not None and writer_frame.f_code is not caller._RETAINED_EVENT_WRITER[2].__code__:
                    writer_frame=writer_frame.f_back
                assert writer_frame is not None
                issuer_frame=writer_frame.f_back
                assert issuer_frame is not None and issuer_frame.f_code is caller._retain_original_caller_DATA.__code__
                assert seen['ACK'] is True and len(seen['native_returns'])==4
                key=issuer_frame.f_locals['key'];row=issuer_frame.f_locals['row']
                seen['writer_result']=issuer_frame.f_locals['result']
                seen['writer_originals']=(caller._LOCK,caller._CALLER_HISTORY,
                    caller._CALLER_HISTORY_PINS,caller._RETAINED_RECEIPTS)
                class ForeignHistoryKey:
                    def __hash__(self):return hash(key)
                    def __eq__(self,other):
                        callback_count[0]+=1
                        raise AssertionError('foreign retained cleanup key compared')
                class ForeignAlias:
                    def __iter__(self):
                        callback_count[0]+=1
                        raise AssertionError('foreign retained cleanup alias iterated')
                    def __enter__(self):
                        callback_count[0]+=1
                        raise AssertionError('foreign retained cleanup lock entered')
                    def __exit__(self,*args):
                        callback_count[0]+=1
                        raise AssertionError('foreign retained cleanup lock exited')
                    def __bool__(self):
                        callback_count[0]+=1
                        raise AssertionError('foreign retained cleanup alias inspected')
                # Insertion collisions are outside cleanup; permit them here,
                # then arm hostile equality only after insertion has completed.
                foreign=object.__new__(ForeignHistoryKey)
                # Empty original histories first through C to avoid insertion
                # comparing an already-armed foreign key to the genuine key.
                for mapping in seen['writer_originals'][1:3]:
                    dict.clear(mapping)
                    dict.__setitem__(mapping,foreign,row)
                aliases=ForeignAlias()
                caller._LOCK=aliases;caller._CALLER_HISTORY=aliases
                caller._CALLER_HISTORY_PINS=aliases;caller._RETAINED_RECEIPTS=aliases
                seen['writer_poisoned']=True
                callback_count[0]=0
                raise writer_protected
            monkeypatch.setattr(jsonl,'_append_jsonl_bytes',append_with_retained_failure)
        targeted_observer=None
        try:
            from core.audit.tests._targeted_frame_observer import (
                AllThreadMonitoringUnavailable, TargetedFrameObserver,
            )
            # These two faults need a later-created RLock's C-call witness.
            # Prior profile chains and unsupported monitoring retain the exact legacy path.
            if (fault not in ('close-extra-capsule','close-rebased-capsule')
                    and original is None and original_threads is None):
                observer_codes=list(target_codes)
                if binding_tamper is not None:
                    for code in (binding_capture,binding_write):
                        if id(code) not in {id(target) for target in observer_codes}:
                            observer_codes.append(code)
                proposed_observer=TargetedFrameObserver(
                    observe,tuple((code,{'call','return'}) for code in observer_codes),
                    all_threads=True,
                )
                targeted_observer=proposed_observer
                try:proposed_observer.start()
                except AllThreadMonitoringUnavailable:targeted_observer=None
            if targeted_observer is None:
                threading.setprofile(observe)
                sys.setprofile(observe)
            with isolated_audit_shutdown(orch):
                if fault in strict_retired_faults | strict_incomplete_faults | {'protected-stop','retained-writer-poison-stop','counter-historical-ack'}:
                    try:result=orch.run_orchestrator(config,review)
                    except LLMBudgetExceededError as error:
                        seen['stop']=error;result=None
                    except KeyboardInterrupt as error:
                        if fault!='retained-writer-poison-stop' or error is not writer_protected:raise
                        seen['writer_stop']=error;result=None
                    except primary.SourceFoundationUnavailable as error:
                        if fault in strict_retired_faults | strict_incomplete_faults:
                            if (type(error) is not primary.SourceFoundationUnavailable
                                    or str(error)!='original_ordinary_G_completion_or_publication_unavailable'):
                                raise
                            if fault in strict_incomplete_faults:
                                assert bundle.client._attempt_reservation_store.pending()
                                assert len(bundle.client._attempt_reservation_store.reported())==(3 if fault=='partial-unknown' else 2)
                                assert requests['continuation']>=1 and seen.get('ACK') is not True
                            else:
                                assert len(bundle.state['requests'])==len(seen['native_returns'])==4
                                assert len(bundle.client._attempt_reservation_store.reported())==4
                                assert bundle.client._attempt_reservation_store.pending()==[]
                                assert seen.get('fault')==fault and 'native_billing' in seen
                                if fault.startswith('counter-'):
                                    assert seen.get('ACK') is True and seen.get('publication')=='committed_review_not_selected'
                                elif fault=='artifact-write-failure':
                                    assert seen.get('ACK') is not True and seen.get('publication')=='study_journal_write_failed'
                                else:
                                    assert seen.get('ACK') is not True and seen.get('publication') is None
                            seen['strict_retired_refusal']=error
                        elif fault=='counter-historical-ack':
                            if (type(error) is not primary.SourceFoundationUnavailable
                                    or str(error)!='original_ordinary_G_completion_or_publication_unavailable'):
                                raise
                            seen['strict_ack_refusal']=error
                        else:
                            # This no-ACK control has no known-after-ACK DATA
                            # grant. The executor consumed its protected marker.
                            if (fault!='protected-stop' or seen.get('budget_marker') is not protected
                                    or seen.get('budget_return') is not True
                                    or type(error) is not primary.SourceFoundationUnavailable
                                    or str(error)!='original_ordinary_G_completion_or_publication_unavailable'):
                                raise
                            seen['strict_budget_refusal']=error
                        result=None
                else:result=orch.run_orchestrator(config,review)
        except BaseException as error:
            reason=seen.get('publication')
            BaseException.add_note(error,'Original caller observation: '+json.dumps({
                'publication':reason if type(reason) is str else None,
                'publication_line':seen.get('publication_line'),
                'ACK':seen.get('ACK') is True,
                'native_returns':len(seen.get('native_returns',[])),
                'sibling_pending_proven':seen.get('pending_member_proof') is True}))
            raise
        finally:
            sibling_release.set()
            observer_primary=sys.exception()
            observer_cleanup_errors=[]
            if targeted_observer is not None:
                try:targeted_observer.close()
                except BaseException as error:observer_cleanup_errors.append(error)
            try:sys.setprofile(original)
            except BaseException as error:observer_cleanup_errors.append(error)
            try:threading.setprofile(original_threads)
            except BaseException as error:observer_cleanup_errors.append(error)
            foreign_release.set()
            if foreign_thread is not None:foreign_thread.join(5)
            if 'catalogue_original' in seen:g._CALLER_PANEL_BINDINGS=seen['catalogue_original']
            if 'writer_originals' in seen:
                assert callback_count==[0]
                assert all(not mapping for mapping in seen['writer_originals'][1:])
                (caller._LOCK,caller._CALLER_HISTORY,caller._CALLER_HISTORY_PINS,
                    caller._RETAINED_RECEIPTS)=seen['writer_originals']
            if 'extra_capsule' in seen:
                function,forged=seen['extra_capsule']
                assert function.__dict__.pop('extra_cleanup_capsule') is forged
            # Restore only AFTER genuine Runtime.close ran and its zero-callback
            # and real-proof revocation observations were retained.
            for namespace,foreign,saved in poisoned:
                namespace.pop(foreign)
                namespace['_CALLER_PANEL_METADATA_CUSTODY']=saved
            if 'rebased' in seen:
                cell,saved,function,issued,custody=seen['rebased']
                cell.cell_contents=saved
                function.__dict__['original_caller_cleanup_issued']=issued
                function.__dict__['original_caller_cleanup_custody']=custody
            if 'cell' in seen:
                cell,saved=seen['cell'];cell.cell_contents=saved
            if observer_primary is None and observer_cleanup_errors:
                raise observer_cleanup_errors[0]
    assert not observer_errors,observer_errors
    assert checks and all(value for _,value in checks), [name for name,value in checks if not value]
    assert not lock.held and load_run_metadata(out)['reporting_identity']==identity
    assert bundle.client.config.max_tokens_per_scan==65000 and bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==16
    store=bundle.client._attempt_reservation_store
    runtime=seen['runtime'];reservation=seen['reservation']
    assert runtime._closed and not runtime._active and not runtime._active_units
    assert all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    assert not caller._SCHEDULED and not caller._SCHEDULED_PINS
    assert not caller._ISSUED and not caller._HANDOFF_PINS
    assert not caller._CALLER_HISTORY and not caller._CALLER_HISTORY_PINS
    assert not caller._RETAINED_RECEIPTS
    assert not caller._CALLER_SESSIONS and not caller._CALLER_SESSION_PINS
    assert not reservation.packet.references and not reservation.packet.explanations and not reservation.packet.external_context_ids
    if fault=='counter-packet':
        assert len(reservation.packet.caller_contexts)==1
        assert reservation.packet.caller_contexts[0] is seen['original_packet_answers'][0]
        answers=seen['original_packet_answers']
    else:
        answers=reservation.packet.caller_contexts
    assert len(answers)==2
    assert len({answer.request_id for answer in answers})==2 and answers[0].material==answers[1].material
    assert requests['initial']==2
    if fault=='retained-writer-poison-stop':
        assert seen.get('writer_poisoned') is True and seen.get('writer_stop') is writer_protected
        assert seen.get('writer_cleanup_observed') is True
        traceback_codes=[];trace=writer_protected.__traceback__
        while trace is not None:
            traceback_codes.append(trace.tb_frame.f_code);trace=trace.tb_next
        assert append_with_retained_failure.__code__ in traceback_codes
        assert caller._RETAINED_EVENT_WRITER[2].__code__ in traceback_codes
        assert caller._retain_original_caller_DATA.__code__ in traceback_codes
        # The test still owns this exact protected traceback. Production close
        # must revoke application custody; it does not clear caller-owned frames.
        assert result is None and callback_count==[0] and seen['ACK'] is True
        assert requests==Counter(initial=2,continuation=2)
        assert len(bundle.state['requests'])==len(store.reported())==len(seen['native_returns'])==4
        assert not store.pending() and not caller._RETAINED_RECEIPTS
        assert seen['writer_result'].outcomes==[seen['prior']]
        assert seen['writer_result'].total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        return
    if fault in ('unknown-usage','partial-unknown','protected-stop'):
        assert requests['continuation']>=1 and len(bundle.state['requests'])<=4
        assert store.pending() and store.reported()
        if fault=='partial-unknown':assert len(store.reported())==3
        if fault in strict_incomplete_faults:
            assert result is None and seen.get('strict_retired_refusal') is not None
            assert seen.get('ACK') is not True and not caller._RETAINED_RECEIPTS
        if result is not None:
            assert result.reviewed==1 and result.suspicious==1
            assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert 'publication' not in seen or seen['publication']!='published'
        if fault=='protected-stop':
            assert seen['budget_marker'] is protected and seen.get('budget_return') is True
            budget_result=seen['budget_result']
            # The executor stopped for the budget. The cost of the open call is
            # unknown, so the audit ends as interrupted and can be resumed.
            assert budget_result.terminated_by=='environment'
            assert 'billing is unknown' in budget_result.environment_fault
            assert budget_result.reviewed==1 and budget_result.suspicious==1 and budget_result.errors==0
            assert budget_result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
            assert len(seen.get('native_returns',[]))==2 and seen.get('ACK') is not True
            if 'strict_budget_refusal' in seen:assert result is None
            else:assert result is budget_result
        return
    if fault in strict_retired_faults:
        # Neither pre-ACK processing refusal nor arbitrary post-ACK custody
        # corruption is the genuine known source/owner-drift retention grant.
        assert result is None and seen.get('strict_retired_refusal') is not None
        assert callback_count==[0] and requests==Counter(initial=2,continuation=2)
        assert len(bundle.state['requests'])==len(store.reported())==len(seen['native_returns'])==4
        assert store.pending()==[] and not caller._RETAINED_RECEIPTS
        rejected=seen['booked_result']
        assert rejected.outcomes==[seen['prior']]
        assert rejected.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert seen['native_billing'][0]>0
        assert seen['prior'].body==seen['prior_body'] and seen['prior'].hypothesis==seen['prior_hypothesis']
        from core.coverage.journal import load_entries_checked
        from core.coverage.ordinary_commit import has_descriptor,row_admitted
        original_rows=load_entries_checked(out,fresh=True)
        admitted=[row for row in original_rows.entries if has_descriptor(row) and row_admitted(row,out_dir=out)]
        if fault.startswith('counter-'):
            assert seen['ACK'] is True and len(admitted)==2
        elif fault=='artifact-write-failure':
            assert seen.get('ACK') is not True and len(admitted)==1
            assert not original_rows.complete and original_rows.ordinary_pending==1
        else:
            assert seen.get('ACK') is not True and len(admitted)==1
        with pytest.raises(primary.SourceFoundationUnavailable):
            g.require_original_completion_or_publication(seen['prior'])
        return
    if fault=='counter-historical-ack':
        # Corrupting issued custody AFTER durable ACK cannot turn the prior
        # generation into a current verdict. Refuse the run explicitly, while
        # retaining both real commits and all known work/cleanup observations.
        assert result is None and seen.get('strict_ack_refusal') is not None
        assert seen.get('historical_ack_pointer_changed') is True
        assert seen['ACK'] is True and seen['publication']=='committed_review_not_selected'
        assert callback_count==[0] and requests==Counter(initial=2,continuation=2)
        assert len(bundle.state['requests'])==len(store.reported())==len(seen['native_returns'])==4
        assert store.pending()==[]
        rejected_result=seen['result']
        assert rejected_result.outcomes==[seen['prior']]
        assert rejected_result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert seen['prior'].body==seen['prior_body'] and seen['prior'].hypothesis==seen['prior_hypothesis']
        from core.coverage.journal import require_complete_entries
        from core.coverage.ordinary_commit import has_descriptor, row_admitted
        committed_rows=require_complete_entries(out)
        assert sum(has_descriptor(row) and row_admitted(row,out_dir=out) for row in committed_rows)==2
        with pytest.raises(primary.SourceFoundationUnavailable):
            g.require_original_completion_or_publication(seen['prior'])
        return
    assert store.pending()==[]
    assert result is not None and result.reviewed==1 and result.suspicious==1 and result.errors==0
    assert len(result.outcomes)==1 and result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    outcome=result.outcomes[0]
    expected=2 if fault in ('copy-handoff','copy-reservation','copy-packet') else 4
    assert len(bundle.state['requests'])==len(store.reported())==expected
    assert len(seen.get('native_returns',[]))==expected
    if fault in ('close-namespace','close-custody-cell','close-extra-capsule','close-rebased-capsule'):
        assert seen['fault']==fault and callback_count==[0]
        if fault in ('close-extra-capsule','close-rebased-capsule'):
            assert foreign_calls==[] and not foreign_timed_out
            assert foreign_thread is not None and not foreign_thread.is_alive()
        assert requests==Counter(initial=2,continuation=2)
        assert outcome is not seen['prior'] and outcome.body==seen['prior_body']
        assert outcome.hypothesis==seen['prior_hypothesis']
        assert seen['publication']=='published'
        # The new close control qualifies revocation under hostile metadata,
        # not optional report availability after a method-seal refusal.
        return
    if fault in ('retained-close-namespace','retained-close-history'):
        assert seen['ACK'] and seen['publication']=='committed_review_not_current'
        assert callback_count==[0] and outcome is seen['prior']
        assert seen['retained_record_ref']() is None and not caller._RETAINED_RECEIPTS
        return
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    report=generate_report(out,target_path=target)
    panel=report['returned_panel_assessments']
    assert all(g._ticket(row) is None for row in report['returned_reviewer_assessments']['records'])
    assert panel['flags']=={'authoritative':False,'native_sdk_attested':False,
        'current_source_authority':False,'mechanical_proof':False}
    _,document=build_audit_document(report,out)
    markdown=get_renderer('markdown').render(document).content.decode()
    assert 'Caller premise unresolved.' in markdown
    if fault in (None,'sibling-pending'):
        if fault=='sibling-pending':assert seen.get('pending_member_proof') is True
        assert load_run_metadata(out)['status']=='completed'
        saved=json.loads((out/'findings-graded.json').read_text())
        assert saved['returned_panel_assessments']==panel
        trace=json.loads((out/'knowledge-results.json').read_text())
        assert not trace['requests'] and len(trace['caller_context_requests'])==2
        unit,=trace['units']
        assert unit['cycle']['started']==1 and unit['all_model_calls']==4
        assert seen['publication']=='published' and seen['ACK']
        assert requests==Counter(initial=2,continuation=2)
        assert receipts[0].unit_lease is receipts[1].unit_lease
        assert receipts[2].unit_lease is receipts[3].unit_lease
        assert receipts[0].unit_lease is not receipts[2].unit_lease
        assert outcome is not seen['prior'] and outcome.body==seen['prior_body']
        assert outcome.hypothesis==seen['prior_hypothesis']
        assert {row['file'] for row in outcome.review_result['review_claims']['source_inputs']['sources']}=={'unit.py','caller.py'}
        assert len(panel['records'])==4 and panel['unadopted']==[]
        assert len({row['generation'] for row in panel['records']})==2
        assert len(panel['selected_generations'])==1
        later=[row for row in report['returned_reviewer_assessments']['records'] if row.get('body')=='Caller code visible; no global safety claim.']
        assert len(later)==2 and all(row['authoritative'] is False for row in later)
        assert all({source['file'] for source in row['source_inputs']['sources']}=={'unit.py','caller.py'} for row in later)
        completed,=[event for event in runtime.events() if event.get('event')=='continuation_completed']
        assert set(completed['delivered_request_ids'])=={answer.request_id for answer in answers}
        assert 'Caller code visible; no global safety claim.' in markdown
        from core.coverage.ordinary_commit import descriptor as read_descriptor,KEY
        descriptor=outcome.review_result['review_claims'][KEY]
        assert descriptor['disposition']=='actual-original-caller-panel-continuation'
        raw={'file':outcome.file,'function':outcome.function,'line_start':outcome.line,
            'review_claims':outcome.review_result['review_claims']}
        assert read_descriptor(raw)==descriptor
        forged=json.loads(json.dumps(raw));forged['review_claims'][KEY]['disposition']='unregistered-caller-role'
        assert read_descriptor(forged) is None
    else:
        assert seen['fault']==fault and outcome is seen['prior']
        if fault=='counter-historical-ack':assert seen.get('historical_ack_pointer_changed') is True
        assert any(event.get('event')=='continuation_failed' for event in runtime.events())
        if fault in ('caller-after-ACK','owner-after-ACK','retained-close-namespace','retained-close-history','retained-receipt-catalogue'):
            assert seen['ACK'] and seen['publication']=='committed_review_not_current'
            assert requests==Counter(initial=2,continuation=2)
            assert all(seen.get(name) is True for name in (
                'pending_ready_denied','copied_record_both_rows_denied','copied_row_denied',
                'altered_material_denied','newer_canonical_denied','strict_G_refused_open'))
            assert outcome.body==seen['prior_body'] and outcome.hypothesis==seen['prior_hypothesis']
            assert len(panel['records'])==2 and len(panel['unadopted'])==2
            assert {row['body'] for row in panel['records']}=={'Caller premise unresolved.'}
            retained,=panel['retained_dispositions']
            if binding_tamper=='choice-dual':
                assert binding_probe.get('observed') is True
                assert panel['publication_bindings']==[] and panel['publication_binding_state']=='unavailable'
            else:
                selected_binding,=panel['publication_bindings']
                assert panel['publication_binding_state']=='recorded'
                assert (selected_binding['commit_id'],selected_binding['row_sha256'])==seen['prior_publication_binding']
                assert (selected_binding['commit_id'],selected_binding['row_sha256'])!=seen['fresh_publication_binding']
                if binding_tamper is not None:assert binding_probe.get('observed') is True
            assert retained['reason']==('reservation_source_changed_after_live_ack'
                if fault!='owner-after-ACK' else 'owner_superseded_after_live_ack')
            assert retained['flags']==panel['flags']
            assert set(retained['prior_record_ids'])=={row['record_id'] for row in panel['records']}
            assert retained['fresh_known_spend_usd']==pytest.approx(sum(
                row['cost_usd'] for row in panel['unadopted']))
            assert sum(row['cost_usd'] for row in [*panel['records'],*panel['unadopted']])==pytest.approx(
                bundle.client.reported_spend_usd)
            assert 'no current source authority' in markdown and retained['reason'] in markdown
            assert json.loads((out/'findings-graded.json').read_text())['returned_panel_assessments']==panel
            with pytest.raises(primary.SourceFoundationUnavailable):
                g.require_original_completion_or_publication(outcome)
            assert caller.original_caller_retained_DATA_snapshot(result,config,outcome) is None
            if fault=='owner-after-ACK':
                assert seen['owner_registry'].current[seen['owner_occurrence']] is seen['newer_owner']
            if fault=='retained-receipt-catalogue':assert seen.get('catalogue_no_callback') is True
        if expected==4:
            assert len(panel['unadopted'])==2 and seen.get('publication')!='published'
            assert 'Caller code visible; no global safety claim.' in markdown


@pytest.mark.slow
@pytest.mark.parametrize('binding_tamper',['choice-dual','export-dual'])
def test_actual_retained_prior_binding_rejects_joint_failed_fresh_ACK_substitution(
        sdk_clients,tmp_path,monkeypatch,binding_tamper):
    # The real old prior is selected after an actual fresh ACK/source refusal.
    test_actual_original_caller_panel_keeps_reservation_and_both_histories(
        tmp_path=tmp_path,monkeypatch=monkeypatch,sdk_clients=sdk_clients,
        fault='caller-after-ACK',binding_tamper=binding_tamper)
