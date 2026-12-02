"""UNRUN genuine complete-known source-panel/report acceptance for original8bc."""
from contextlib import ExitStack
from types import CodeType
import json
import sys
import threading
from time import monotonic

import pytest
# Actual application bootstrap precedes private G/panel modules.
from core.audit import orchestrator as orch, original_panel_handoff as panel
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit.assessment_record import load_returned_panel_assessments, returned_panel_assessment_blocks
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.audit.run_lock import acquire_run_lock
from core.inventory import save_checklist
from core.json import save_json
from core.llm.multi_model import dispatch
from core.llm.prepared_budget import quote_prepared_request
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import tracked_run, load_run_metadata
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted


@pytest.mark.slow
@pytest.mark.parametrize('case',['mixed-opinions','reversed-arrival','long-body-tail','binding-copy','binding-mutation'])
def test_actual_original_panel_complete_known_member_reports(sdk_clients,tmp_path,monkeypatch,case):
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    target=tmp_path/'target';out=tmp_path/'out';target.mkdir()
    (target/'unit.py').write_text('def caller():\n    return 0\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python',
        'items':[{'kind':'function','name':'caller','line_start':1,'line_end':2,'sloc':2}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),'checkpoint_io_timeout_s':30.0})
    lock=acquire_run_lock(out,'original complete-known source panel reporting')
    assert lock is not None and lock.held
    output_limit=4096 if case=='long-body-tail' else 16
    bodies={slot:(('Original complete panel concern\n'+'bounded source concern\n'*500)
        if case=='long-body-tail' else 'A distinct model concern. ')+f'ORIGINAL_SLOT_{slot}_BODY_TAIL'
        for slot in (0,1)}
    statuses={0:'suspicious',1:'clean' if case=='mixed-opinions' else 'suspicious'}
    if case=='mixed-opinions':bodies[1]='A separate clean model opinion; not proof of safety. ORIGINAL_SLOT_1_BODY_TAIL'
    if case=='long-body-tail':assert all(10000<len(body.encode())<12000 for body in bodies.values())
    receipts={};wire_data={};reported_usage={};seen={};checks=[];errors=[]
    held=threading.Event();release=threading.Event();ingested=[];quotes=[]
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        assert lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))==out
        identity=load_run_metadata(out)['reporting_identity']
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=65000,model_name=MODEL,
            max_output_tokens=output_limit)
        # Both provider and original runtime see the selected output limit at construction.
        original_estimator=bundle.provider.estimate_tokens
        def wire(request):
            receipt=primary._active_primary.get();member=panel._member_lookup(panel._WORKER.get())[1]
            slot=member['slot']
            assert type(slot) is int and slot in (0,1) and slot not in receipts
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert member['owner'] is receipt.owner and member['model']==MODEL
            payload=json.loads(request.content)
            assert payload['model']==MODEL and payload['max_tokens']==output_limit
            assert len(request.content)+output_limit<=65000
            assert any(qslot==slot and tokens==len(request.content)+output_limit and 0<usd<=.12
                for qslot,tokens,usd in quotes)
            receipts[slot]=receipt;wire_data[slot]=request.content.decode()
        bundle.state['handler']=wire
        def transform(response):
            member=panel._member_lookup(panel._WORKER.get())[1];slot=member['slot']
            payload={'status':statuses[slot],'body':bodies[slot],
                'hypothesis':'Unverified original panel concern' if statuses[slot]=='suspicious' else '',
                'reading_list':[]}
            encoded=json.dumps(payload)
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=encoded
            else:message['content']=encoded
            if case=='long-body-tail':
                # Actual HTTP response DATA before SDK parsing; unchanged maintained
                # estimator sizes plausible synthetic known usage, never the quote.
                input_tokens=original_estimator(wire_data[slot]);output_tokens=original_estimator(encoded)
                assert 2500<output_tokens<=output_limit and 0<input_tokens<=len(wire_data[slot].encode())
                response['usage']={'prompt_tokens':input_tokens,'completion_tokens':output_tokens,
                    'total_tokens':input_tokens+output_tokens}
            usage=response['usage']
            reported_usage[slot]=(usage['prompt_tokens'],usage['completion_tokens'])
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
        previous=sys.getprofile();previous_worker=threading.getprofile()
        task_codes=panel._codes()[2]
        ingest_code=next(code for code in dispatch._dispatch_parallel.__code__.co_consts
            if type(code) is CodeType and code.co_name=='_ingest_done_future')
        capture_code=panel.capture_original_panel_report.__code__
        write_code=panel.write_original_panel_report.__code__
        bind_code=panel.bind_original_panel_outcome.__code__
        quote_code=quote_prepared_request.__code__
        target_ids={id(ingest_code),id(capture_code),id(write_code),id(bind_code)}
        def observe(frame,event,value):
            if previous is not None:previous(frame,event,value)
            if event not in ('call','return') or id(frame.f_code) not in target_ids:return
            try:
                if (case=='reversed-arrival' and event=='call' and frame.f_code is ingest_code
                        and frame.f_locals['name']=='slot:1'):
                    # The real slot1 wire may finish first. Rendezvous only
                    # at its original dispatcher ingestion, after SDK locks
                    # are released, until real slot0 reaches its task RETURN.
                    assert held.wait(120),'real slot0 task did not reach its post-native return'
                if event=='call' and frame.f_code is bind_code:
                    seen['correlation']=json.loads(json.dumps(frame.f_locals['result'].correlation))
                elif event=='return' and frame.f_code is ingest_code:
                    ingested.append(frame.f_locals['name'])
                    if case=='reversed-arrival' and len(ingested)==1:
                        assert ingested==['slot:1'] and held.is_set()
                        release.set()
                elif event=='call' and frame.f_code is capture_code:
                    outcome,=frame.f_locals['result'].outcomes
                    committed=publication.require_original_completion_or_publication(outcome)
                    checks.append(committed is not None and not receipts[0].runtime._closed)
                    descriptor=publication._g_read(publication._ticket(outcome),'descriptor')
                    seen['actual_selected_binding']=(descriptor['commit_id'],publication._g_read(committed,'digest'))
                    if case in ('binding-copy','binding-mutation'):
                        key=(id(frame.f_locals['result']),outcome.file,outcome.function,outcome.line)
                        genuine=panel._PANEL_REPORT_CHOICES[key]
                        assert len(genuine)==7 and genuine[6]==seen['actual_selected_binding']
                        if case=='binding-copy':replacement=tuple(list(genuine))
                        else:replacement=(*genuine[:6],('f'*32,genuine[6][1]))
                        assert replacement is not genuine
                        panel._PANEL_REPORT_CHOICES[key]=replacement
                        seen['choice_before_probe']=(key,genuine)
                    seen['before']=(outcome.status,outcome.body,frame.f_locals['result'].reviewed,
                        frame.f_locals['result'].total_cost_usd)
                elif event=='return' and frame.f_code is capture_code and 'choice_before_probe' in seen:
                    key,genuine=seen['choice_before_probe']
                    panel._PANEL_REPORT_CHOICES[key]=genuine
                elif event=='call' and frame.f_code is write_code:
                    checks.append(frame.f_locals['carrier'] is not None and receipts[0].runtime._closed)
            except BaseException as error:
                errors.append((type(error).__name__,str(error)[:240]));release.set()
        task_ids={id(code) for code in task_codes};worker_ids=task_ids|{id(quote_code)}
        def worker_observer(frame,event,value):
            if previous_worker is not None:previous_worker(frame,event,value)
            if event!='return' or id(frame.f_code) not in worker_ids:return
            if event=='return' and frame.f_code is quote_code and value is not None:
                try:
                    member=panel._member_lookup(panel._WORKER.get())[1]
                    quotes.append((member['slot'],value.reservation_tokens,value.reservation_usd))
                except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
                return
            if case!='reversed-arrival' or event!='return' or id(frame.f_code) not in task_ids:return
            handle=frame.f_locals['model']
            if handle.slot!=0:return
            try:
                assert 0 in reported_usage and receipts[0] is not None
                held.set()
                assert release.wait(120),'real slot0 task was not released after actual slot1 ingestion'
            except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
        sys.setprofile(observe);threading.setprofile(worker_observer)
        try:
            with isolated_audit_shutdown(orch):result=orch.run_orchestrator(config,review)
        finally:
            release.set();sys.setprofile(previous);threading.setprofile(previous_worker)
    assert not errors,errors
    assert len(checks)==2 and all(checks)
    assert set(seen['correlation']['confidence_signals'].values())=={'single_model'}
    assert seen['correlation']['self_consistency']['model']==MODEL
    assert seen['correlation']['summary']['models']==[MODEL]
    assert not lock.held and load_run_metadata(out)['status']=='completed'
    assert load_run_metadata(out)['reporting_identity']==identity
    assert set(receipts)=={0,1} and len(bundle.state['requests'])==2
    assert all(receipt.runtime._closed and receipt.unit_lease.closed.is_set() for receipt in receipts.values())
    assert bundle.client.config.max_tokens_per_scan==65000 and bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==output_limit
    store=bundle.client._attempt_reservation_store
    assert len(store.reported())==2 and store.pending()==[]
    assert bundle.client.pending_usage_reservations==[] and bundle.client._prepared_resource_reservations=={}
    assert result.reviewed==1 and result.errors==0 and result.clean==0
    assert len(result.outcomes)==1
    outcome=result.outcomes[0]
    assert seen['before']==(outcome.status,outcome.body,result.reviewed,result.total_cost_usd)
    assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert result.llm_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
    rows=journal.require_complete_entries(out)
    assert rows and all(row_admitted(row,out_dir=out) for row in rows)
    assert rows[-1].body==outcome.body and rows[-1].verdict==outcome.status
    actual=load_returned_panel_assessments(out)
    assert actual==json.loads((out/'findings-graded.json').read_text())['returned_panel_assessments']
    assert actual['flags']=={'authoritative':False,'native_sdk_attested':False,
        'current_source_authority':False,'mechanical_proof':False}
    assert len(actual['records'])==2 and actual['unadopted']==[]
    records=actual['records'];assert [row['slot'] for row in records]==[0,1]
    assert len({row['generation'] for row in records})==1
    attempt_ids=[];call_ids=[]
    for slot,row in enumerate(records):
        assert row['model']==MODEL and row['status']==statuses[slot]
        assert row['body']==bodies[slot] and row['occurrence']==['unit.py','caller',1]
        invoice,=row['reported_attempts']
        assert invoice['model']==MODEL and invoice['provider']=='openai'
        assert (invoice['tokens_in'],invoice['tokens_out'])==reported_usage[slot]
        assert invoice['tokens_total']==sum(reported_usage[slot])
        assert row['cost_usd']==invoice['cost_usd']>0
        attempt_ids.append(invoice['attempt_id']);call_ids.append(invoice['call_id'])
        assert publication._ticket(row) is None
    assert len(set(attempt_ids))==len(set(call_ids))==2
    assert set(attempt_ids)=={row['attempt_id'] for row in store.reported()}
    assert sum(row['cost_usd'] for row in records)==pytest.approx(bundle.client.reported_spend_usd)
    assert sum(sum(pair) for pair in reported_usage.values())==bundle.client._governed_tokens
    assert bundle.client._governed_tokens<=65000 and bundle.client.reported_spend_usd<=.12
    if case=='mixed-opinions':assert {row['status'] for row in records}=={'clean','suspicious'}
    if case=='reversed-arrival':assert held.is_set() and ingested==['slot:1','slot:0']
    if case=='long-body-tail':assert all(len(row['body'])>10000 for row in records)
    from core.audit.report import generate_report,write_report,write_markdown_report
    report=generate_report(out)
    assert report['returned_panel_assessments']==actual
    saved=json.loads(write_report(report,out).read_text())
    markdown=write_markdown_report(report,out).read_text()
    assert saved['returned_panel_assessments']==actual
    assert saved['stats']['reviewed']==result.reviewed
    for slot in (0,1):
        chunks=[bodies[slot][start:start+8000] for start in range(0,len(bodies[slot]),8000)]
        positions=[markdown.index(chunk) for chunk in chunks]
        assert positions==sorted(positions) and f'ORIGINAL_SLOT_{slot}_BODY_TAIL' in markdown
    assert 'not live source authority' in markdown and 'mechanical proof' in markdown
    for flag in actual['flags']:
        forged=json.loads(json.dumps(actual));forged['flags'][flag]=True
        assert returned_panel_assessment_blocks({'returned_panel_assessments':forged})==[]
    with pytest.raises(primary.SourceFoundationUnavailable):primary._require_completion_or_publication(outcome)
    if case in ('binding-copy','binding-mutation'):
        assert actual['publication_bindings']==[]
        assert actual['publication_binding_state']=='unavailable'
        assert 'Exact selected publication commit binding unavailable' in markdown
    else:
        selected_binding,=actual['publication_bindings']
        assert actual['publication_binding_state']=='recorded'
        assert (selected_binding['commit_id'],selected_binding['row_sha256'])==seen['actual_selected_binding']
        assert set(selected_binding['record_ids'])=={row['record_id'] for row in actual['records']}
    if case=='binding-copy':
        from core.audit import record as signed_history
        events=signed_history.load_verified_audit_log(out)
        exported=[row['panel_history'] for row in events
            if row.get('action')=='original_panel_canonical_selection_snapshot'][-1]
        legacy=json.loads(json.dumps(exported));legacy.pop('publication_bindings')
        signed_history.append_audit_log(out,
            {'action':'original_panel_canonical_selection_snapshot','panel_history':legacy})
        limited=load_returned_panel_assessments(out)
        assert limited['publication_bindings']==[] and limited['publication_binding_state']=='legacy-unbound'
        assert {row['record_id'] for row in limited['records']}=={row['record_id'] for row in actual['records']}
        assert len(store.reported())==len(bundle.state['requests'])==2 and store.pending()==[]
