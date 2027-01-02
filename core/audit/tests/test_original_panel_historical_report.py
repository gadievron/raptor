"""UNRUN original full source pipeline -> retired historical panel report DATA."""
from contextlib import ExitStack
from copy import copy
import gc
import json
import sys
from time import monotonic
from weakref import ref

import pytest
from core.audit import orchestrator as orch,original_panel_handoff as panel
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.audit.assessment_record import (
    load_returned_panel_assessments,returned_panel_assessment_blocks)
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.audit.run_lock import acquire_run_lock
from core.run import tracked_run,load_run_metadata


@pytest.mark.slow
@pytest.mark.parametrize('fault',[None,'copy-carrier','material-after-capture'])
def test_actual_original_panel_report_is_historical_after_real_retirement(
        sdk_clients,tmp_path,monkeypatch,fault):
    # Same established optional-detector DATA seams as the maintained genuine
    # final-export controls; original factories, loop, G, retirement, exporter
    # and report renderers execute without replacement.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    target=tmp_path/'target';out=tmp_path/'out';target.mkdir()
    (target/'unit.py').write_text('def caller():\n    return 0\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python',
        'items':[{'kind':'function','name':'caller','line_start':1,'line_end':2,'sloc':2}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
        'checkpoint_io_timeout_s':30.0})
    lock=acquire_run_lock(out,'owned actual original panel final report')
    assert lock is not None and lock.held
    seen={};receipts=[];checks=[];observer_errors=[]
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        assert lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))==out
        identity=load_run_metadata(out)['reporting_identity']
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=65000,model_name=MODEL)
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
        bundle.state['handler']=wire
        def transform(response):
            payload={'status':'finding','body':'Actual returned panel concern for historical reporting.',
                'hypothesis':'Unverified original panel concern','reading_list':[]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            else:message['content']=json.dumps(payload)
            return response
        bundle.state['transform']=transform
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','finding','suspicious']},
            'hypothesis':{'type':'string'}}}
        review=make_review_fn(bundle.client,model_name=MODEL,schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            escalate_clean=False,original_review_passes=2)
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
            models=[MODEL],multi_model=False,review_passes=2,review_fns_by_model={MODEL:review},
            profile='deployed',max_workers=1,resume=False,batch_sloc_threshold=0,
            prefilter=False,prefilter_skip=False,triage=False,vendored_triage=False,
            validate=False,immediate_verify=False,sweep_validate_findings=False,
            deepen_suspicious=False,max_refinements=0,clean_check=False,adversarial=False,
            enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,
            iris=False,sage_recall=False,domain_model_import=False,dynamic_validation=False,
            library_replay=False,cross_run_import=False,annotations_read=False,
            llm_budget_client=bundle.client,max_seconds=300)
        config._knowledge_checkpoint_requirement='required'
        config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+300
        previous=sys.getprofile()
        capture_code=panel.capture_original_panel_report.__code__
        write_code=panel.write_original_panel_report.__code__
        def checked(frame,event,value):
            if previous is not None:previous(frame,event,value)
            if event=='call' and frame.f_code is capture_code:
                result=frame.f_locals['result']
                outcome,=result.outcomes
                seen['outcome']=outcome
                checks.append(('capture while actual runtime open',bool(receipts) and not receipts[0].runtime._closed))
                seen['before']=(outcome.status,outcome.body,result.reviewed,result.total_cost_usd,
                    bundle.client.reported_spend_usd)
            if event=='call' and frame.f_code is write_code:
                carrier=frame.f_locals['carrier'];result=frame.f_locals['result']
                checks.append(('actual opaque carrier exists',carrier is not None))
                checks.append(('actual runtime retired before saved report',receipts[0].runtime._closed is True))
                checks.append(('finalized flag unchanged',config._verdicts_finalized is True))
                seen['carrier']=ref(carrier)
                if fault=='copy-carrier':
                    copied=copy(carrier)
                    checks.append(('copy has no original registry enrollment',id(copied) not in panel._PANEL_RECORDED_EXPORTS))
                    # Python3.13 real frame-locals proxy changes only this
                    # actual original call argument, never a fabricated frame.
                    frame.f_locals['carrier']=copied
                elif fault=='material-after-capture':
                    result.outcomes[0].body+=' Changed after original historical capture.'
        def observe(frame,event,value):
            try:checked(frame,event,value)
            except BaseException as error:
                observer_errors.append((type(error).__name__,str(error)[:240],frame.f_code.co_name))
        sys.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):result=orch.run_orchestrator(config,review)
        finally:sys.setprofile(previous)
    assert not observer_errors,observer_errors
    assert checks and all(value for _,value in checks),checks
    assert not lock.held and load_run_metadata(out)['status']=='completed'
    assert load_run_metadata(out)['reporting_identity']==identity
    assert len(receipts)==len(bundle.state['requests'])==2
    assert receipts[0].runtime._closed and all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    assert bundle.client.config.max_tokens_per_scan==65000 and bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==16
    store=bundle.client._attempt_reservation_store
    assert len(store.reported())==2 and store.pending()==[]
    assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    saved=json.loads((out/'findings-graded.json').read_text())['returned_panel_assessments']
    actual=load_returned_panel_assessments(out)
    assert actual==saved
    assert actual['flags']=={'authoritative':False,'native_sdk_attested':False,
        'current_source_authority':False,'mechanical_proof':False}
    if fault is None:
        assert len(actual['records'])==2 and actual['unadopted']==[]
        assert {row['slot'] for row in actual['records']}=={0,1}
        assert len({row['generation'] for row in actual['records']})==1
        assert sum(row['cost_usd'] for row in actual['records'])==pytest.approx(bundle.client.reported_spend_usd)
        outcome=result.outcomes[0]
        assert seen['before']==(outcome.status,outcome.body,result.reviewed,result.total_cost_usd,
            bundle.client.reported_spend_usd)
    else:
        # The refused write selects nothing. The signed commit of the review
        # still proves both members, with the text that was returned.
        assert actual['selection_snapshot_available'] is (fault=='material-after-capture')
        assert actual.get('selected_generations',[])==[] and actual['publication_bindings']==[]
        assert len(actual['records'])==2 and actual['unadopted']==[]
        assert {row['body'] for row in actual['records']}=={
            'Actual returned panel concern for historical reporting.'}
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    report=generate_report(out)
    assert report['returned_panel_assessments']==actual
    _,document=build_audit_document(report,out)
    markdown=get_renderer('markdown').render(document).content.decode()
    assert 'Actual returned panel concern for historical reporting.' in markdown
    assert 'not live source authority' in markdown and 'mechanical proof' in markdown
    for name in actual['flags']:
        forged=json.loads(json.dumps(actual));forged['flags'][name]=True
        assert returned_panel_assessment_blocks({'returned_panel_assessments':forged})==[]
    for row in (*actual['records'],*actual['unadopted']):
        assert publication._ticket(row) is None
    gc.collect()
    assert seen['carrier']() is None


def test_panel_outcome_omission_is_explicit_historical_partial_data(tmp_path,monkeypatch):
    # Pure saved-DATA disclosure oracle; no native receipt, owner, G row or
    # original model completion is constructed or claimed here.
    from core.audit.assessment_record import append_original_panel_history
    monkeypatch.setenv('XDG_DATA_HOME',str(tmp_path/'private'))
    out=tmp_path/'history';out.mkdir()
    payload={'schema_version':1,'role':'original-returned-panel-history-not-authority',
        'flags':{'authoritative':False,'native_sdk_attested':False,
            'current_source_authority':False,'mechanical_proof':False},
        'selections':[],'omitted_outcomes':1}
    append_original_panel_history(out,payload,selection=True)
    projected=load_returned_panel_assessments(out)
    assert projected['omitted_outcomes']==1 and projected['state']=='partial'
    assert projected['records']==projected['unadopted']==[]
    blocks=returned_panel_assessment_blocks({'returned_panel_assessments':projected})
    # Inspect fixed portable blocks directly; renderer export is exercised by
    # all real SDK/full-run cases above.
    assert blocks and '1 canonical outcomes' in blocks[0].children[0].text
    assert all(value is False for value in projected['flags'].values())


@pytest.mark.slow
@pytest.mark.parametrize('scenario',['force-new','force-refused','initial-late',
    'force-map-data','force-map-lock','force-map-descriptor','force-map-claim','force-map-busy',
    'force-active-claim-success','force-active-claim-abort'])
def test_actual_force_or_initial_late_panel_report_preserves_selected_generation(
        sdk_clients,tmp_path,monkeypatch,scenario,binding_replay=False):
    from contextvars import copy_context
    from concurrent.futures import as_completed
    import threading
    from core.audit.knowledge_calls import KnowledgeCallRefused
    fault=None
    # Same established optional-detector DATA seams as the maintained genuine
    # final-export controls; original factories, loop, G, retirement, exporter
    # and report renderers execute without replacement.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    target=tmp_path/'target';out=tmp_path/'out';target.mkdir()
    (target/'unit.py').write_text('def caller():\n    return 0\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python',
        'items':[{'kind':'function','name':'caller','line_start':1,'line_end':2,'sloc':2}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
        'checkpoint_io_timeout_s':30.0})
    lock=acquire_run_lock(out,'owned actual original panel final report')
    assert lock is not None and lock.held
    seen={};receipts=[];checks=[];observer_errors=[]
    original_calls=[];force_answers=[];faults=[];actors=[]
    map_faults=[];map_callbacks=[];map_holders=[];busy_alias=[]
    active_claim_case=scenario in ('force-active-claim-success','force-active-claim-abort')
    active_claim_entered=threading.Event();active_claim_release=threading.Event()
    active_claim_proofs=[];competing_answers=[]
    active_claim_stop=KnowledgeCallRefused('owned actual active claim pre-wire abort')
    late_held=threading.Event();late_other=threading.Event();late_release=threading.Event();late_left=threading.Event()
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        assert lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))==out
        identity=load_run_metadata(out)['reporting_identity']
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=65000,model_name=MODEL)
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
        bundle.state['handler']=wire
        def transform(response):
            payload={'status':'finding','body':'Actual returned panel concern for historical reporting.',
                'hypothesis':'Unverified original panel concern','reading_list':[]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            else:message['content']=json.dumps(payload)
            return response
        bundle.state['transform']=transform
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','finding','suspicious']},
            'hypothesis':{'type':'string'}}}
        review=make_review_fn(bundle.client,model_name=MODEL,schema=schema,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            escalate_clean=False,original_review_passes=2)
        config=orch.OrchestratorConfig(target_path=target,out_dir=out,inventory=inventory,
            models=[MODEL],multi_model=False,review_passes=2,review_fns_by_model={MODEL:review},
            profile='deployed',max_workers=1,resume=False,batch_sloc_threshold=0,
            prefilter=False,prefilter_skip=False,triage=False,vendored_triage=False,
            validate=False,immediate_verify=False,sweep_validate_findings=False,
            deepen_suspicious=False,max_refinements=0,clean_check=False,adversarial=False,
            enable_session_context=False,propagate_constraints=False,on_demand_synthesis=False,
            open_discovery=False,joern_overrides={'enabled':False},no_binary_oracle=True,
            iris=False,sage_recall=False,domain_model_import=False,dynamic_validation=False,
            library_replay=False,cross_run_import=False,annotations_read=False,
            llm_budget_client=bundle.client,max_seconds=600)
        config._knowledge_checkpoint_requirement='required'
        config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        previous=sys.getprofile();previous_thread=threading.getprofile()
        capture_code=panel.capture_original_panel_report.__code__
        write_code=panel.write_original_panel_report.__code__
        # Cache exactly every original code whose call/return can be observed
        # below. Unrelated metadata/material traversal frames need no checks.
        watched_codes=frozenset((orch.review_one_function.__code__,
            orch._initial_publication_acknowledged.__code__,
            panel.publish_original_panel_replacement.__code__,
            publication._same_material.__code__,capture_code,write_code,*panel._codes()[2]))
        binding_access_code=panel._PANEL_REPORT_CUSTODY[10][0].__code__
        if binding_replay:watched_codes=frozenset((*watched_codes,binding_access_code))
        profile_main_ident=threading.main_thread().ident
        active_begin_code=panel.begin_original_panel.__code__
        def active_claim_trace(frame,event,value):
            # Only this original producer receives local trace events. All
            # other calls return None immediately, without inspecting locals.
            if frame.f_code is not active_begin_code:return None
            if event!='return' or value is None or active_claim_proofs:return active_claim_trace
            actual_force=orch._initial_review_replacement.get()
            assert type(actual_force) is orch._InitialReviewReplacement
            actual_runtime=frame.f_locals['runtime']
            assert actual_runtime is original_calls[0]['knowledge_runtime']
            token=panel._PANEL_CLAIM_BY_OWNER[id(actual_force)]
            claim=panel._PANEL_CLAIM_PINS[id(token)]
            assert panel._PANEL_CLAIMS[id(token)] is claim
            assert claim[0] is token and claim[2] is False
            fixed=claim[1]
            assert fixed[0] is actual_force and fixed[1] is original_calls[0]['result']
            assert fixed[2] is original_calls[0]['reviewed_outcomes'] and fixed[4] is seen['prior']
            assert panel._PANEL_CLAIM_BY_SLOT[(id(fixed[1]),*fixed[3])] is token
            # The genuine new panel producer has completed actual source/
            # predecessor capture, issued its aggregate owner, and enrolled
            # the session. No task or member SDK admission has started yet.
            session_row=panel._SESSIONS[id(value)]
            assert session_row[0] is value
            state=session_row[1];aggregate=state['owner']
            assert aggregate.registry is actual_runtime._assessment_owners
            assert aggregate.registry.current[aggregate.occurrence] is aggregate
            assert aggregate is not receipts[0].owner
            issued=actual_runtime._resume_original_issued_unit(fixed[3])
            assert issued is not None and not issued.lease.closed.is_set()
            assert len(receipts)==len(bundle.state['requests'])==2
            active_claim_proofs.append((id(token),id(value),id(aggregate),id(issued.lease),id(claim)))
            faults.append(scenario);active_claim_entered.set()
            assert active_claim_release.wait(240),'actual admitted panel claim was not released'
            if scenario=='force-active-claim-abort':raise active_claim_stop
            return active_claim_trace
        def restore_map_faults():
            while map_faults:
                actual,data,lock,descriptor=map_faults.pop()
                type.__setattr__(orch._LockedOutcomes,'_data',descriptor)
                object.__setattr__(actual,'_data',data)
                object.__setattr__(actual,'_lock',lock)
        def checked(frame,event,value):
            if binding_replay and event=='return' and frame.f_code is binding_access_code:
                if (frame.f_locals.get('action')=='read-choice' and 'old_choice_replay' in seen
                        and frame.f_locals.get('row') is seen['old_choice_replay'][2]):
                    assert value is None
                    seen['old_choice_private_refused']=True
                if (frame.f_locals.get('action')=='issue-choice' and 'old_choice_replay' in seen
                        and frame.f_back.f_code is capture_code):
                    # Current-G fallback may replace the rejected stale outcome
                    # row. Observe its ORIGINAL private issuance, never fabricate
                    # a receipt or restore a superseded public cache row.
                    issued_row=frame.f_locals['row']
                    assert seen.get('old_choice_private_refused') is True
                    assert issued_row is not seen['old_choice_replay'][2]
                    assert type(value) is tuple and len(value)==3
                    assert value[0] is issued_row and value[1] is issued_row[6]
                    assert issued_row[6]==seen['selected_publication_binding']
                    seen['actual_capture_choice_receipt']=value
            if binding_replay and event=='return' and frame.f_code is capture_code and 'old_choice_replay' in seen:
                key,chosen,old_choice=seen['old_choice_replay']
                assert seen.get('old_choice_private_refused') is True
                issued_receipt=seen['actual_capture_choice_receipt']
                current=panel._PANEL_REPORT_CHOICES[key]
                assert current is issued_receipt[0] and current is not old_choice
                assert current[0]() is chosen[0]() and current[1]() is chosen[1]()
                assert current[2]==chosen[2] and current[3]==seen['selected_generation']
                assert current[4]==chosen[4] and current[6]==seen['selected_publication_binding']
                assert current[6]!=seen['prior_publication_binding']
                captured_row,=frame.f_locals['closed_rows']
                assert captured_row[0]() is current[1]() and captured_row[3]==current[3]
                assert captured_row[4]==current[4] and captured_row[7]==current[6]
                panel._PANEL_REPORT_PUBLICATION_PINS.pop(id(old_choice))
                seen['old_choice_replay_observed']=True
            if event=='call' and frame.f_code is orch.review_one_function.__code__ and not original_calls:
                fields=frame.f_locals
                assert fields['config'] is config
                original_calls.append({name:fields[name] for name in (
                    'gap','shared','review_fn','result','knowledge_runtime','start_time',
                    'collector','reviewed_outcomes','audit_log')})
            if (scenario=='force-refused' and event=='return'
                    and frame.f_code is orch._initial_publication_acknowledged.__code__
                    and value is True and len(receipts)==4 and not faults):
                actual_ticket=publication._ticket(frame.f_locals['outcome'])
                actual_owner=publication._g_read(actual_ticket,'receipt').owner
                actual_owner.registry.primary_publications.pop(actual_owner.occurrence)
                faults.append('lost-ACK')
            if scenario=='initial-late' and event=='return' and frame.f_code in panel._codes()[2]:
                if frame.f_locals['model'].slot==0:
                    late_other.set()
                elif not late_held.is_set():
                    late_held.set()
                    assert late_release.wait(240)
                    late_left.set()
            if (scenario=='force-map-busy' and event=='call' and len(receipts)==4
                    and frame.f_code is panel.publish_original_panel_replacement.__code__ and not faults):
                actual=frame.f_locals['reviewed_outcomes']
                assert type(actual) is orch._LockedOutcomes
                force=orch._initial_review_replacement.get()
                assert type(force) is orch._InitialReviewReplacement
                token=panel._PANEL_CLAIM_BY_OWNER[id(force)]
                original=panel._PANEL_CLAIM_PINS[id(token)]
                assert original[1][2] is actual
                storage=original[1][16];data=storage[1];lock=storage[2]
                key=frame.f_locals['gap']['file']+':'+frame.f_locals['gap']['name']
                busy_alias.append((actual,key,id(data[key])))
                ready=threading.Event();release=threading.Event()
                def hold_actual_map():
                    with lock:
                        ready.set()
                        assert release.wait(240),'actual map lock holder was not released'
                holder=threading.Thread(target=hold_actual_map,name='original-shared-outcome-map-holder')
                map_holders.append((holder,release));holder.start()
                assert ready.wait(30)
                faults.append(scenario)
            if (scenario.startswith('force-map-') and event=='return'
                    and frame.f_code is publication._same_material.__code__ and value is True
                    and frame.f_back is not None
                    and frame.f_back.f_code is panel.publish_original_panel_replacement.__code__
                    and frame.f_locals.get('outcome') is frame.f_back.f_locals.get('outcome')
                    and frame.f_locals.get('expected') is frame.f_back.f_locals.get('material')
                    and not faults):
                fields=frame.f_back.f_locals
                actual=fields['reviewed_outcomes']
                assert type(actual) is orch._LockedOutcomes
                data=fields['map_data'];lock=fields['map_lock']
                descriptor=vars(orch._LockedOutcomes)['_data']
                map_faults.append((actual,data,lock,descriptor))
                if scenario=='force-map-data':object.__setattr__(actual,'_data',{})
                elif scenario=='force-map-lock':object.__setattr__(actual,'_lock',threading.Lock())
                elif scenario=='force-map-claim':
                    token=fields['map_token'];original_claim=fields['map_claim']
                    assert panel._PANEL_CLAIM_PINS[id(token)] is original_claim
                    assert panel._PANEL_CLAIMS[id(token)] is original_claim
                    # Change ONLY the actual live row, retaining its original
                    # independently issued pin for prior-DATA restoration.
                    panel._PANEL_CLAIMS[id(token)]=(original_claim[0],original_claim[1],True)
                else:
                    def foreign_get(instance):
                        map_callbacks.append('get');raise AssertionError('foreign map getter executed')
                    def foreign_set(instance,value):
                        map_callbacks.append('set');raise AssertionError('foreign map setter executed')
                    type.__setattr__(orch._LockedOutcomes,'_data',property(foreign_get,foreign_set))
                faults.append(scenario)
            if event=='call' and frame.f_code is capture_code:
                result=frame.f_locals['result']
                if scenario.startswith('force-'):
                    assert len(original_calls)==1 and len(receipts)==2
                    call=original_calls[0];runtime=call['knowledge_runtime']
                    prior,=result.outcomes
                    seen['prior']=prior
                    prior_choice=panel._PANEL_REPORT_CHOICES[(id(result),prior.file,prior.function,prior.line)]
                    assert prior_choice[1]() is prior
                    seen['prior_generation']=prior_choice[3]
                    seen['prior_publication_binding']=prior_choice[6]
                    if binding_replay:seen['actual_prior_choice']=prior_choice
                    original_gap=dict(call['gap']);original_gap['force_review']=True
                    def force():
                        original_trace=sys.gettrace()
                        if active_claim_case:sys.settrace(active_claim_trace)
                        try:
                            actual=runtime.wrap_unit(orch.review_one_function)
                            force_answers.append(actual(original_gap,call['shared'],config,call['review_fn'],result,
                                start_time=call['start_time'],knowledge_runtime=runtime,
                                collector=call['collector'],reviewed_outcomes=call['reviewed_outcomes'],
                                audit_log=call['audit_log']))
                        except BaseException as error:force_answers.append(error)
                        finally:
                            if active_claim_case:sys.settrace(original_trace)
                    context=copy_context()
                    actor=threading.Thread(target=context.run,args=(force,),name='original-report-force')
                    actors.append(actor);actor.start()
                    if active_claim_case:
                        try:
                            assert active_claim_entered.wait(600),'real issued active claim was not observed'
                            assert len(active_claim_proofs)==1 and len(receipts)==2
                            # The first replacement owns the actual slot now.
                            # A second genuine original wrapped job must refuse
                            # before any member call or canonical diagnostic.
                            def compete():
                                try:
                                    actual=runtime.wrap_unit(orch.review_one_function)
                                    competing_answers.append(actual(original_gap,call['shared'],config,call['review_fn'],result,
                                        start_time=call['start_time'],knowledge_runtime=runtime,
                                        collector=call['collector'],reviewed_outcomes=call['reviewed_outcomes'],
                                        audit_log=call['audit_log']))
                                except BaseException as error:competing_answers.append(error)
                            competing_context=copy_context()
                            competitor=threading.Thread(target=competing_context.run,args=(compete,),
                                name='original-report-active-claim-competitor')
                            actors.append(competitor);competitor.start();competitor.join(300)
                            assert not competitor.is_alive() and len(competing_answers)==1
                            assert isinstance(competing_answers[0],KnowledgeCallRefused)
                            assert competing_answers[0].reason=='original_panel_replacement_pending'
                            assert len(receipts)==len(bundle.state['requests'])==2
                            assert result.outcomes==[] and result.reviewed==result.errors==0
                            assert faults==[scenario]
                            held_pin=panel._PANEL_CLAIM_PINS[active_claim_proofs[0][0]]
                            assert id(held_pin)==active_claim_proofs[0][4]
                            assert panel._PANEL_CLAIMS[active_claim_proofs[0][0]] is held_pin
                            assert panel._PANEL_CLAIM_BY_SLOT[(id(result),*held_pin[1][3])] is held_pin[0]
                        finally:active_claim_release.set()
                    actor.join(900)
                    if actor.is_alive():
                        # Failure-only: actual selected thread, no locals/body
                        # values and no retained live frame/dictionary refs.
                        stack=[];frames=sys._current_frames();current=None
                        try:
                            current=frames.get(actor.ident)
                            for _ in range(64):
                                if current is None:break
                                stack.append((current.f_code.co_filename,current.f_code.co_name,current.f_lineno))
                                current=current.f_back
                        finally:
                            del current,frames
                        print('ORIGINAL_PANEL_FORCE_JOIN_TIMEOUT_STACK',repr(stack),file=sys.stderr)
                    assert not actor.is_alive() and len(force_answers)==1
                    # Keep faults present THROUGH original prior restoration;
                    # only then restore fixture metadata before final reporting.
                    restore_map_faults()
                    assert map_callbacks==[]
                    if scenario in ('force-new','force-active-claim-success'):
                        assert not isinstance(force_answers[0],BaseException)
                        assert result.outcomes[0] is not prior
                        assert publication.require_original_completion_or_publication(result.outcomes[0]) is not None
                    else:
                        assert isinstance(force_answers[0],(KnowledgeCallRefused,ValueError))
                        expected_fault='lost-ACK' if scenario=='force-refused' else scenario
                        assert faults==[expected_fault] and result.outcomes==[prior]
                        if scenario=='force-active-claim-abort':assert force_answers[0] is active_claim_stop
                        if scenario=='force-map-busy':
                            assert len(map_holders)==1 and map_holders[0][0].is_alive()
                            # The real original C lock remained held throughout
                            # actual refusal/prior restoration. Only now release.
                            map_holders[0][1].set();map_holders[0][0].join(30)
                            assert not map_holders[0][0].is_alive()
                            actual,key,alias_id=busy_alias[0]
                            assert id(actual.get(key))==alias_id  # No alias write while unowned.
                else:
                    assert faults==['original-wait-timeout'] and len(receipts)==2
                    assert not late_left.is_set()
                    late_release.set();assert late_left.wait(60)
                outcome,=result.outcomes
                seen['outcome']=outcome
                if scenario.startswith('force-'):
                    chosen=panel._PANEL_REPORT_CHOICES[(id(result),outcome.file,outcome.function,outcome.line)]
                    assert chosen[1]() is outcome
                    seen['selected_generation']=chosen[3]
                    seen['selected_publication_binding']=chosen[6]
                    if binding_replay:
                        assert scenario=='force-new' and chosen is not seen['actual_prior_choice']
                        old_choice=seen['actual_prior_choice']
                        key=(id(result),outcome.file,outcome.function,outcome.line)
                        # The old row was genuinely issued, not just a copied
                        # shape. Joint cache replay must not revive its choice.
                        panel._PANEL_REPORT_CHOICES[key]=old_choice
                        panel._PANEL_REPORT_PUBLICATION_PINS[id(old_choice)]=(old_choice,old_choice[6])
                        seen['old_choice_replay']=(key,chosen,old_choice)
                    if scenario in ('force-new','force-active-claim-success'):assert chosen[3]!=seen['prior_generation']
                    else:assert chosen[3]==seen['prior_generation']
                checks.append(('capture while actual runtime open',bool(receipts) and not receipts[0].runtime._closed))
                seen['before']=(outcome.status,outcome.body,result.reviewed,result.total_cost_usd,
                    bundle.client.reported_spend_usd)
            if event=='call' and frame.f_code is write_code:
                carrier=frame.f_locals['carrier'];result=frame.f_locals['result']
                checks.append(('actual opaque carrier exists',carrier is not None))
                checks.append(('actual runtime retired before saved report',receipts[0].runtime._closed is True))
                checks.append(('finalized flag unchanged',config._verdicts_finalized is True))
                seen['carrier']=ref(carrier)
                if fault=='copy-carrier':
                    copied=copy(carrier)
                    checks.append(('copy has no original registry enrollment',id(copied) not in panel._PANEL_RECORDED_EXPORTS))
                    # Python3.13 real frame-locals proxy changes only this
                    # actual original call argument, never a fabricated frame.
                    frame.f_locals['carrier']=copied
                elif fault=='material-after-capture':
                    result.outcomes[0].body+=' Changed after original historical capture.'
        def observe(frame,event,value):
            try:
                # Preserve existing previous-profile forwarding on EVERY main
                # thread event, including events excluded from our own checks.
                if previous is not None and threading.get_ident()==profile_main_ident:
                    previous(frame,event,value)
                if event not in ('call','return') or frame.f_code not in watched_codes:return
                checked(frame,event,value)
            except BaseException as error:
                observer_errors.append((type(error).__name__,str(error)[:240],frame.f_code.co_name))
        previous_trace=sys.gettrace()
        def timeout_trace(frame,event,value):
            if (scenario=='initial-late' and event=='call' and frame.f_code is as_completed.__code__
                    and not faults):
                assert late_held.wait(120) and late_other.wait(120)
                faults.append('original-wait-timeout')
                # Separate exception-only trace fault leaves the nonreplacing
                # profile observer installed for actual final report capture.
                raise TimeoutError('actual initial panel wait-boundary report fault')
            return previous_trace(frame,event,value) if previous_trace is not None else None
        sys.setprofile(observe);threading.setprofile(observe)
        if scenario=='initial-late':sys.settrace(timeout_trace)
        try:
            with isolated_audit_shutdown(orch):result=orch.run_orchestrator(config,review)
        finally:
            late_release.set();active_claim_release.set()
            sys.setprofile(previous);threading.setprofile(previous_thread)
            if scenario=='initial-late':sys.settrace(previous_trace)
            for holder,release in map_holders:release.set()
            for holder,release in map_holders:
                holder.join(30)
                if holder.is_alive():observer_errors.append(('live actual map holder',holder.name))
            for actor in actors:
                actor.join(900)
                if actor.is_alive():observer_errors.append(('live actual force thread',actor.name))
            restore_map_faults()
            original_calls.clear();force_answers.clear()
    assert not observer_errors,observer_errors
    assert checks and all(value for _,value in checks),checks
    assert not lock.held and load_run_metadata(out)['status']=='completed'
    assert load_run_metadata(out)['reporting_identity']==identity
    expected_calls=4 if scenario.startswith('force-') and scenario!='force-active-claim-abort' else 2
    assert len(receipts)==len(bundle.state['requests'])==expected_calls
    assert receipts[0].runtime._closed and all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    assert bundle.client.config.max_tokens_per_scan==65000 and bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==16
    store=bundle.client._attempt_reservation_store
    assert len(store.reported())==expected_calls and store.pending()==[]
    invoices=store.reported()
    assert len(invoices)==expected_calls
    assert all(row['tokens_in']==row['tokens_out']==3 and row['tokens_total']==6 for row in invoices)
    known_invoice_cost=sum(row['cost_usd'] for row in invoices)
    assert bundle.client.reported_spend_usd==pytest.approx(known_invoice_cost)
    assert result.llm_spend_usd==pytest.approx(known_invoice_cost)
    assert result.cost_tracker.total_spend_usd==pytest.approx(known_invoice_cost)
    assert result.llm_spend_usd==pytest.approx(max(bundle.client.reported_spend_usd,bundle.client.provider_spend_usd))
    ledger=json.loads((out/'cost-breakdown.json').read_text())
    # Maintained saved display precision is four decimal USD places; live
    # authoritative ledgers and exact known invoices retain the smaller cost.
    assert ledger['totals']['total_spend_usd']==round(known_invoice_cost,4)
    if scenario=='initial-late':
        # This field is completed outcome-carrying spend, not all attempts.
        assert result.total_cost_usd==0
        assert expected_calls==2 and known_invoice_cost>0
    else:
        assert result.total_cost_usd==pytest.approx(known_invoice_cost)
    saved=json.loads((out/'findings-graded.json').read_text())['returned_panel_assessments']
    actual=load_returned_panel_assessments(out)
    assert actual==saved
    assert actual['flags']=={'authoritative':False,'native_sdk_attested':False,
        'current_source_authority':False,'mechanical_proof':False}
    if scenario=='initial-late':
        assert actual['records']==[] and len(actual['unadopted'])==2
        deferred,=result.outcomes
        assert deferred.status=='deferred'
        assert deferred.body=='Original review completion unavailable; review deferred'
        assert deferred.body in result.processing_limitations
        assert result.reviewed==result.errors==result.clean==0
        assert deferred.cost_usd==0 and publication._ticket(deferred) is None
    elif scenario=='force-active-claim-abort':
        assert len(active_claim_proofs)==1 and len(competing_answers)==1
        assert len(actual['records'])==2 and actual['unadopted']==[]
        assert {row['generation'] for row in actual['records']}=={seen['prior_generation']}
        assert result.outcomes==[seen['prior']] and result.reviewed==1 and result.errors==0
        assert result.suspicious+result.dormant==1 and result.clean==0
        assert seen['selected_generation']==seen['prior_generation']
    elif scenario in ('force-new','force-active-claim-success'):
        # Both actual canonical adoptions remain historical facts; only the
        # newer generation is selected at the final export boundary.
        assert len(actual['records'])==4 and actual['unadopted']==[]
        assert {row['generation'] for row in actual['records']}=={seen['prior_generation'],seen['selected_generation']}
        assert seen['prior_generation']!=seen['selected_generation']
        assert len(actual['selected_generations'])==1
        assert actual['selected_generations'][0]['generation']==seen['selected_generation']
        assert result.outcomes[0] is not seen['prior']
        assert result.reviewed==1 and result.errors==0
        assert seen['before']==(result.outcomes[0].status,result.outcomes[0].body,
            result.reviewed,result.total_cost_usd,bundle.client.reported_spend_usd)
        history=actual['publication_history']
        assert history['authoritative'] is False and history['publication_unavailable'] is False
        assert len(history['records'])==2 and all(row['state']=='committed' for row in history['records'])
        # Publication generation is the original first participant's pass ID;
        # member history generation identifies its aggregate. Authenticate their
        # correspondence through unchanged native member IDs and full invoices.
        members_by_id={member['record_id']:member for member in actual['records']}
        assert len(members_by_id)==4
        covered_members=set();publication_generations=set()
        for published in history['records']:
            descriptor=published['descriptor']
            assert published['commit_id']==descriptor['commit_id']
            assert published['occurrence']==descriptor['occurrence']
            contributors=descriptor['contributors']
            assert all(item['kind']=='actual-native-panel-member' for item in contributors)
            first,=[item for item in contributors if item['attempt_id']==descriptor['attempt_id']]
            assert published['generation']==descriptor['pass_id']==first['pass_id']
            aggregate_generations=set()
            for contributor in contributors:
                member=members_by_id[contributor['attempt_id']]
                assert member['occurrence']==contributor['occurrence']==published['occurrence']
                assert member['model']==contributor['model'] and member['slot']==contributor['slot']
                assert member['reported_attempts']==contributor['reported_attempts']
                assert member['cost_usd']==sum(invoice['cost_usd'] for invoice in contributor['reported_attempts'])
                aggregate_generations.add(member['generation'])
                covered_members.add(member['record_id'])
            publication_generations.add(frozenset(aggregate_generations))
        assert covered_members==set(members_by_id)
        assert publication_generations=={frozenset((seen['prior_generation'],)),
            frozenset((seen['prior_generation'],seen['selected_generation']))}
        assert len({row['commit_id'] for row in history['records']})==2
        assert len({row['signed_row_sha256'] for row in history['records']})==2
    else:
        assert len(actual['records'])==2 and len(actual['unadopted'])==2
        assert {row['slot'] for row in actual['records']}=={0,1}
        selected_generation,={row['generation'] for row in actual['records']}
        rejected_generation,={row['generation'] for row in actual['unadopted']}
        assert selected_generation!=rejected_generation
        assert selected_generation==seen['selected_generation']
        assert all(row['generation']==selected_generation for row in actual['records'])
        if scenario in ('force-new','force-active-claim-success'):assert result.outcomes[0] is not seen['prior']
        else:assert result.outcomes[0] is seen['prior']
        outcome=result.outcomes[0]
        assert seen['before']==(outcome.status,outcome.body,result.reviewed,result.total_cost_usd,
            bundle.client.reported_spend_usd)
    assert sum(row['cost_usd'] for row in (*actual['records'],*actual['unadopted']))==pytest.approx(bundle.client.reported_spend_usd)
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    report=generate_report(out)
    assert report['returned_panel_assessments']==actual
    _,document=build_audit_document(report,out)
    markdown=get_renderer('markdown').render(document).content.decode()
    assert 'Actual returned panel concern for historical reporting.' in markdown
    assert 'not live source authority' in markdown and 'mechanical proof' in markdown
    selected_text='Selected at the recorded canonical export boundary.'
    unadopted_text='no canonical adoption recorded.'
    if scenario=='initial-late':
        assert selected_text not in markdown and markdown.count(unadopted_text)==2
    elif scenario=='force-active-claim-abort':
        assert markdown.count(selected_text)==2 and unadopted_text not in markdown
        assert seen['prior_generation'] in markdown
        blocks=returned_panel_assessment_blocks(report)
        sections=[child for child in blocks[0].children if child.kind=='section']
        assert len(sections)==2
        assert all(dict(next(child for child in section.children if child.kind=='table').rows)['Generation']
            ==seen['prior_generation'] for section in sections)
    elif scenario in ('force-new','force-active-claim-success'):
        assert markdown.count(selected_text)==2 and unadopted_text not in markdown
        assert markdown.count('Previously committed historical model assessment; a later generation is selected.')==2
        assert seen['prior_generation'] in markdown and seen['selected_generation'] in markdown
        sections=[child for child in returned_panel_assessment_blocks(report)[0].children if child.kind=='section']
        assert len(sections)==4
        assert {dict(next(child for child in section.children if child.kind=='table').rows)['Generation']
            for section in sections}=={seen['prior_generation'],seen['selected_generation']}
    else:
        assert markdown.count(selected_text)==2 and markdown.count(unadopted_text)==2
        assert selected_generation in markdown and rejected_generation in markdown
        blocks=returned_panel_assessment_blocks(report)
        sections=[child for child in blocks[0].children if child.kind=='section']
        assert len(sections)==4
        for index,section in enumerate(sections):
            table=next(child for child in section.children if child.kind=='table')
            generation=dict(table.rows)['Generation']
            assert generation==(selected_generation if index<2 else rejected_generation)
    if scenario.startswith('force-'):
        selected_binding,=actual['publication_bindings']
        assert actual['publication_binding_state']=='recorded'
        assert (selected_binding['commit_id'],selected_binding['row_sha256'])==seen['selected_publication_binding']
        if binding_replay:
            assert seen.get('old_choice_replay_observed') is True
            assert (selected_binding['commit_id'],selected_binding['row_sha256'])!=seen['prior_publication_binding']
        if scenario in ('force-new','force-active-claim-success'):
            assert seen['selected_publication_binding']!=seen['prior_publication_binding']
        else:
            assert seen['selected_publication_binding']==seen['prior_publication_binding']
    for name in actual['flags']:
        forged=json.loads(json.dumps(actual));forged['flags'][name]=True
        assert returned_panel_assessment_blocks({'returned_panel_assessments':forged})==[]
    for row in (*actual['records'],*actual['unadopted']):
        assert publication._ticket(row) is None
    if active_claim_case:
        assert panel._PANEL_CLAIMS==panel._PANEL_CLAIM_PINS=={}
        assert panel._PANEL_CLAIM_BY_SLOT==panel._PANEL_CLAIM_BY_OWNER=={}
        assert panel._SUBMISSIONS==panel._SUBMISSION_PINS=={}
        assert panel._DISPATCH_LIFETIMES==panel._DISPATCH_LIFETIME_PINS=={}
    if scenario=='force-new':
        from core.audit import record as history_record
        from uuid import uuid4
        # A signed advisory row in a descriptor's pass namespace, but with an
        # unissued member ID, is not a formerly committed original member.
        original=next(row for row in actual['records'] if row['generation']==seen['prior_generation'])
        paid_before=json.loads(json.dumps(bundle.client._attempt_reservation_store.reported()))
        invented=json.loads(json.dumps(original))
        invented['record_id']=uuid4().hex
        invented['generation']=actual['publication_history']['records'][0]['generation']
        history_record.append_audit_log(config.out_dir,
            {'action':'original_panel_member_returned','panel_history':invented})
        after=load_returned_panel_assessments(config.out_dir)
        assert {row['record_id'] for row in after['records']}=={row['record_id'] for row in actual['records']}
        assert any(row['record_id']==invented['record_id'] for row in after['unadopted'])
        # Isolate full invoice correspondence: remove ONLY this actual signed
        # member event, leaving no duplicate-record guard to reject the change.
        # Integrity is per-row/run-bound, not tied to a shard filename.
        from os import replace
        retained_lines=[];removed_lines=[]
        for trail in history_record.audit_log_paths(config.out_dir):
            raw_lines=trail.read_bytes().splitlines(keepends=True)
            keep=[]
            for line in raw_lines:
                entry=json.loads(line)
                payload=entry.get('panel_history')
                if (entry.get('action')=='original_panel_member_returned'
                        and type(payload) is dict and payload.get('record_id')==original['record_id']):
                    removed_lines.append(line)
                else:
                    keep.append(line)
            retained_lines.append((trail,tuple(keep)))
        assert len(removed_lines)==1
        for trail,keep in retained_lines:
            temporary=trail.with_name(trail.name+'.invoice-probe.tmp')
            temporary.write_bytes(b''.join(keep))
            replace(temporary,trail)
            assert trail.read_bytes()==b''.join(keep)
        changed=json.loads(json.dumps(original))
        changed['reported_attempts'][0]['tokens_in']+=1
        changed['reported_attempts'][0]['tokens_total']+=1
        history_record.append_audit_log(config.out_dir,
            {'action':'original_panel_member_returned','panel_history':changed})
        verified=history_record.load_verified_audit_log(config.out_dir)
        changed_rows=[row['panel_history'] for row in verified
            if row.get('action')=='original_panel_member_returned'
            and row['panel_history']['record_id']==original['record_id']]
        assert changed_rows==[changed]
        # Every other signed row survives byte-for-byte, including selection,
        # disposition and all other members. The original writer adds one row.
        remaining=[line for trail,_ in retained_lines for line in trail.read_bytes().splitlines(keepends=True)]
        expected=[line for _,keep in retained_lines for line in keep]
        assert all(remaining.count(line)==expected.count(line) for line in expected)
        denied=load_returned_panel_assessments(config.out_dir)
        assert all(row['record_id']!=original['record_id'] for row in denied['records'])
        assert any(row['record_id']==original['record_id'] and row['reported_attempts']==changed['reported_attempts']
            and row['body']==original['body'] for row in denied['unadopted'])
        assert denied['state']=='partial' and denied['invalid_records']>0
        assert len(bundle.state['requests'])==4 and bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client._attempt_reservation_store.known_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert bundle.client._attempt_reservation_store.reported()==paid_before
    original_calls.clear();force_answers.clear();competing_answers.clear()
    gc.collect()
    assert seen['carrier']() is None



def test_original_missing_completion_disclosure_preserves_allowance_mapping():
    from core.audit.review_availability import review_deferral_reason,REVIEW_DEFERRAL_LIMITATIONS
    actual=review_deferral_reason('ordinary_G_required_processing_ticket_unavailable')
    assert actual=='Original review completion unavailable; review deferred'
    assert actual in REVIEW_DEFERRAL_LIMITATIONS
    assert review_deferral_reason('knowledge_allowance_exhausted')=='Knowledge review allowance exhausted'
    assert review_deferral_reason('unknown_legacy_refusal')=='Knowledge review allowance exhausted'


@pytest.mark.slow
def test_actual_new_FORCE_choice_rejects_genuinely_issued_old_choice_joint_replay(
        sdk_clients,tmp_path,monkeypatch):
    test_actual_force_or_initial_late_panel_report_preserves_selected_generation(
        sdk_clients,tmp_path,monkeypatch,'force-new',binding_replay=True)
