"""UNRUN real source-panel returns -> canonical decision / fresh-G retry."""
from contextlib import ExitStack
import inspect
import json
import sys
import threading
from time import monotonic
from uuid import uuid4

import pytest
from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import original_panel_publication as decisions
from core.audit import primary_review_input as primary
from core.audit import record
from core.audit.assessment_record import load_returned_panel_assessments
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.audit.run_lock import acquire_run_lock
from core.run import tracked_run,load_run_metadata


@pytest.mark.slow
@pytest.mark.parametrize('fault',['confirmed-abort','protected-abort','abort-record-unavailable',
    'postwrite-before-G-CAS','lost-artifact-ACK','conflicting-signed-history',
    'foreign-owner-lock','independent-descriptor','participant-relation','aggregate-owner-drift'])
def test_actual_panel_canonical_retry_uses_new_G_after_only_confirmed_durable_abort(
        sdk_clients,tmp_path,monkeypatch,fault,binding_tamper=None,issuance_observations=None,live_retry_checks=None):
    # Same optional mechanical DATA seams as the maintained full-run panel
    # report controls. Factories, SDK, native returns, G, collector, loop,
    # retirement and original report export are genuine and unchanged.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    target=tmp_path/'target';out=tmp_path/'out';target.mkdir()
    (target/'unit.py').write_text('def caller():\n    return 0\n')
    inventory={'target_path':str(target),'files':[{'path':'unit.py','language':'python',
        'items':[{'kind':'function','name':'caller','line_start':1,'line_end':2,'sloc':2}]}]}
    save_checklist(out,inventory)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
        'checkpoint_io_timeout_s':30.0})
    run_lock=acquire_run_lock(out,'original two-SDK canonical retry control')
    assert run_lock is not None and run_lock.held
    receipts=[];observed=[];caps=[];injected=[];results=[]
    foreign_calls=[];denied=[];owner_alias=[]
    failure=RuntimeError('owned original canonical write fault after real list insertion')
    protected=KeyboardInterrupt('owned original protected canonical write fault')
    unavailable=OSError('owned original aborted disposition readback unavailable')
    artifact=OSError('owned original G artifact ACK unavailable')
    with ExitStack() as lifetime:
        lifetime.callback(run_lock.release)
        assert lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))==out
        identity=load_run_metadata(out)['reporting_identity']
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=65000,model_name=MODEL)
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            receipts.append(receipt)
        bundle.state['handler']=wire
        def transform(response):
            payload={'status':'finding','body':'Actual complete panel concern across canonical retry.',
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
        canonical=decisions._canonical_once.__code__
        persist=decisions._persist.__code__
        disposition_reader=decisions._disposition_rows_current.__code__
        begin=decisions.begin_original_panel_publication.__code__
        from core.coverage.ordinary_commit import write_original_commit
        artifact_code=write_original_commit.__code__
        reader=record.load_verified_audit_log.__code__
        writer=record.append_audit_log.__code__
        from core.coverage.journal import _original_ordinary_pending_readback
        readback_code=_original_ordinary_pending_readback.__code__
        source,start=inspect.getsourcelines(decisions._canonical_once)
        insert_lines=[start+index for index,line in enumerate(source)
            if line.strip()=='for name,count in updates.items():dict.__setitem__(result_dict,name,count)']
        assert len(insert_lines)==1
        insertion_line=insert_lines[0]
        owner_lines=[start+index for index,line in enumerate(source)
            if line.strip()=='owner_namespace,owner_lock=_CUSTODY[25]']
        material_lines=[start+index for index,line in enumerate(source)
            if line.strip()=='if (not g._same_material(outcome,material)']
        assert len(owner_lines)==len(material_lines)==1
        from core.audit import assessment_publication as actual_assessment
        same_material=g._same_material.__code__
        class ForeignOwnerLock:
            def __enter__(self):
                foreign_calls.append('enter')
                raise AssertionError('foreign owner lock entered')
            def __exit__(self,*args):foreign_calls.append('exit')
        previous=sys.gettrace();previous_threads=threading.gettrace()
        previous_profile=sys.getprofile();previous_thread_profile=threading.getprofile()
        profile_errors=[];successful_returns=[];binding_probe={}
        from core.audit import original_panel_handoff as binding_panel
        binding_capture=binding_panel.capture_original_panel_report.__code__
        binding_write=binding_panel.write_original_panel_report.__code__
        profile_codes=[canonical,begin,reader,writer,artifact_code,readback_code]
        if binding_tamper is not None:profile_codes.extend((binding_capture,binding_write))
        if issuance_observations is not None:
            from core.audit import ordinary_generation_transition as generation
            issued_code=generation._register_postprocessing_issuance.__code__
            profile_codes.append(issued_code)
        if live_retry_checks is not None:
            from core.audit import ordinary_generation_transition as generation
            retry_return_code=generation._install_original_panel_retry.__code__
            profile_codes.append(retry_return_code)
        # Strong code references plus identity keys, never CodeType hashing.
        profile_targets={id(code):code for code in profile_codes}
        profile_code_ids=set(profile_targets)
        codes=(canonical,same_material)
        def trace(frame,event,value):
            if event=='call':
                if frame.f_code not in codes:return None
                frame.f_trace_lines=frame.f_code is canonical
                frame.f_trace_opcodes=False
            if (frame.f_code is canonical and event=='line' and frame.f_lineno==owner_lines[0]
                    and fault=='foreign-owner-lock' and not injected):
                owner_alias.append(actual_assessment._RUN_OWNER_LOCK)
                actual_assessment._RUN_OWNER_LOCK=ForeignOwnerLock()
                injected.append('foreign-owner-lock')
            if (frame.f_code is same_material and event=='return' and value is True
                    and frame.f_back is not None and frame.f_back.f_code is canonical
                    and frame.f_back.f_lineno==material_lines[0]
                    and fault=='independent-descriptor' and not injected):
                local=frame.f_back.f_locals
                outcome=local['outcome'];ticket=local['ticket']
                outcome.review_result=g._g_clone_data(outcome.review_result)
                from core.coverage.ordinary_commit import KEY
                descriptor=g._g_read(ticket,'descriptor')
                assert descriptor is not outcome.review_result['review_claims'][KEY]
                descriptor['independent_descriptor_probe']='changed after original last material return'
                injected.append('independent-descriptor')
            if (frame.f_code is same_material and event=='return' and value is True
                    and frame.f_back is not None and frame.f_back.f_code is canonical
                    and frame.f_back.f_lineno==material_lines[0]
                    and fault in ('participant-relation','aggregate-owner-drift') and not injected):
                local=frame.f_back.f_locals
                if fault=='participant-relation':
                    # Change only the ACTUAL issued participant row, retaining
                    # both genuine owner objects and untouched session pins.
                    table=local['relation_tables'][0];owner=local['owner']
                    row=table[id(owner)]
                    assert row is local['participant_row'] and row[2] is local['aggregate']
                    table[id(owner)]=(row[0],row[1],owner,row[3])
                else:
                    receipt=g._g_read(local['ticket'],'receipt')
                    newer=receipt.owner.registry.begin(receipt.origin,uuid4().hex,config)
                    assert newer is not None and newer is not local['aggregate']
                    owner_alias.append(('newer',receipt.owner.registry,newer,local['site']))
                injected.append(fault)
            if frame.f_code is canonical and event=='exception' and fault in ('foreign-owner-lock','independent-descriptor','participant-relation','aggregate-owner-drift'):
                error=value[1]
                expected={'foreign-owner-lock':'original_panel_publication_owner_lock_changed',
                    'independent-descriptor':'original_panel_publication_last_descriptor_changed',
                    'participant-relation':'original_panel_publication_last_participant_relation_changed',
                    'aggregate-owner-drift':'original_panel_publication_last_registry_owner_changed'}[fault]
                if type(error) is ValueError and str(error)==expected:
                    denied.append(expected)
                    # Restore only after the actual canonical boundary refused
                    # the foreign alias. It must not affect unrelated G cleanup.
                    if fault=='foreign-owner-lock' and owner_alias:
                        actual_assessment._RUN_OWNER_LOCK=owner_alias[0]
                    if fault=='aggregate-owner-drift':
                        _,registry,newer,site=owner_alias[0]
                        assert registry.current.get(site) is newer
            if frame.f_code is canonical and event=='line' and frame.f_lineno==insertion_line:
                local=frame.f_locals
                assert local['snapshot'][1][-1] is local['outcome']
                # Genuine successful ReviewOutcome uses its maintained empty
                # error_class default; neither the SDK fixture nor G rewrites it.
                assert type(local['error']) is str and local['error']==''
                results.append(local['result'])
                observed.append((id(local['ticket']),id(local['acknowledgement']),
                    g._g_read(local['ticket'],'descriptor')['commit_id']))
                if fault in ('confirmed-abort','protected-abort','abort-record-unavailable','conflicting-signed-history') and not injected:
                    injected.append(fault)
                    raise protected if fault=='protected-abort' else failure
            return trace
        def profile_checked(frame,event,value):
            if (live_retry_checks is not None and frame.f_code is retry_return_code
                    and event=='return' and value is not None):
                # First abort disables CPython tracing. The original profile
                # channel still observes this successful original producer.
                ticket=g._ticket(value)
                assert ticket is not None and g._g_read(ticket,'outcome') is value
                assert frame.f_locals.get('ticket') is ticket and frame.f_locals.get('value') is value
                live_retry_checks(ticket)
            if (issuance_observations is not None and frame.f_code is issued_code
                    and event=='return' and frame.f_locals['kind']=='retry'):
                issuance_observations.append(tuple(frame.f_locals[name]
                    for name in ('ticket','record','pin')))

            if binding_tamper is not None and frame.f_code in (binding_capture,binding_write):
                if event=='call' and not binding_probe and ((binding_tamper=='choice-dual' and frame.f_code is binding_capture)
                        or (binding_tamper=='export-dual' and frame.f_code is binding_write)):
                    assert len(observed)==2 and successful_returns==[observed[1]]
                    decisions_on_disk=[row for row in record.load_verified_audit_log(out)
                        if row.get('action')=='original_panel_canonical_publication_disposition']
                    aborted=next(row for row in decisions_on_disk if row['state']=='aborted')
                    committed=next(row for row in decisions_on_disk if row['state']=='committed')
                    assert aborted['generation']==committed['generation']
                    assert aborted['descriptor']['contributors']==committed['descriptor']['contributors']
                    old_pair=(aborted['commit_id'],aborted['signed_row_sha256'])
                    current_pair=(committed['commit_id'],committed['signed_row_sha256'])
                    assert old_pair[0]==observed[0][2] and current_pair[0]==observed[1][2]
                    result=frame.f_locals['result']
                    if binding_tamper=='choice-dual':
                        outcome,=result.outcomes
                        key=(id(result),outcome.file,outcome.function,outcome.line)
                        genuine=binding_panel._PANEL_REPORT_CHOICES[key]
                        assert genuine[6]==current_pair
                        replacement=(*genuine[:6],old_pair)
                        binding_panel._PANEL_REPORT_CHOICES[key]=replacement
                        binding_panel._PANEL_REPORT_PUBLICATION_PINS[id(replacement)]=(replacement,replacement[6])
                        binding_probe.update(key=key,genuine=genuine,replacement=replacement,phase=binding_capture)
                    else:
                        carrier=frame.f_locals['carrier'];key=id(carrier)
                        genuine=binding_panel._PANEL_RECORDED_EXPORTS[key]
                        original_row,=genuine[4]
                        assert original_row[7]==current_pair
                        changed=(*original_row[:7],old_pair)
                        replacement=(*genuine[:4],(changed,),genuine[5])
                        binding_panel._PANEL_RECORDED_EXPORTS[key]=replacement
                        binding_panel._PANEL_REPORT_PUBLICATION_PINS[id(replacement)]=(replacement,replacement[4])
                        binding_probe.update(key=key,genuine=genuine,replacement=replacement,phase=binding_write)
                    binding_probe['attempted']=old_pair
                elif event=='return' and binding_probe and frame.f_code is binding_probe['phase']:
                    mapping=(binding_panel._PANEL_REPORT_CHOICES if binding_tamper=='choice-dual'
                        else binding_panel._PANEL_RECORDED_EXPORTS)
                    assert mapping[binding_probe['key']] is binding_probe['replacement']
                    if binding_tamper=='export-dual':
                        assert frame.f_locals['record'] is binding_probe['genuine']
                    mapping[binding_probe['key']]=binding_probe['genuine']
                    binding_panel._PANEL_REPORT_PUBLICATION_PINS.pop(id(binding_probe['replacement']))
                    binding_probe['observed']=True
            if frame.f_code is begin and event=='return' and value is not None:
                caps.append(value)
            if frame.f_code is canonical and event=='return' and value is True:
                local=frame.f_locals
                assert local['snapshot'][1][-1] is local['outcome']
                assert type(local['error']) is str and local['error']==''
                actual=(id(local['ticket']),id(local['acknowledgement']),
                    g._g_read(local['ticket'],'descriptor')['commit_id'])
                # Observe a REAL successful canonical return independently of
                # the first insertion trace, which CPython disables on raise.
                successful_returns.append(actual)
                if not any(row[0]==actual[0] for row in observed):
                    results.append(local['result'])
                    observed.append(actual)
            if (frame.f_code is reader and event=='call' and frame.f_back.f_code is disposition_reader
                    and frame.f_back.f_back.f_code is persist
                    and fault=='abort-record-unavailable' and injected==['abort-record-unavailable']
                    and frame.f_back.f_locals.get('state')=='aborted'):
                injected.append('exact-abort-readback')
                raise unavailable
            if (frame.f_code is writer and event=='return' and fault=='conflicting-signed-history'
                    and frame.f_back.f_code is persist and frame.f_back.f_locals.get('state')=='aborted'
                    and injected==['conflicting-signed-history']):
                payload=frame.f_locals['entry']
                assert payload['state']=='aborted' and payload['authoritative'] is False
                # Actual signed advisory DATA, never a private decision/ACK.
                conflicting={key:item for key,item in payload.items() if key!='integrity'}
                conflicting['state']='unavailable'
                record.append_audit_log(out,conflicting)
                injected.append('actual-conflicting-signed-decision')
            if frame.f_code is readback_code and event=='return' and fault=='postwrite-before-G-CAS' and not injected:
                injected.append('actual-signed-readback-return')
                raise artifact
            if frame.f_code is artifact_code and event=='return' and fault=='lost-artifact-ACK' and not injected:
                injected.append('actual-G-artifact-return')
                raise artifact
        def profile(frame,event,value):
            if event not in ('call','return') or id(frame.f_code) not in profile_code_ids:return
            try:
                profile_checked(frame,event,value)
            except Exception as error:
                # Only the explicitly injected terminal faults may raise from
                # this channel. All ordinary observations remain non-raising.
                if error is unavailable or error is artifact:raise
                profile_errors.append((type(error).__name__,str(error)[:240]))
        # No tracing of unrelated Python code, no callable replacement and no
        # line events outside the exact original canonical writer.
        assert previous is None and previous_threads is None
        assert previous_profile is None and previous_thread_profile is None
        targeted_profile=None
        # These three deliberate profile exceptions depend on CPython disabling
        # that thread's profile hook on raise. Keep their exact original path.
        if fault not in ('abort-record-unavailable','postwrite-before-G-CAS','lost-artifact-ACK'):
            from core.audit.tests._targeted_frame_observer import (
                AllThreadMonitoringUnavailable, TargetedFrameObserver,
            )
            try:
                targeted_profile=TargetedFrameObserver(profile,
                    [(code,{'call','return'}) for code in profile_targets.values()],
                    all_threads=True).start()
            except AllThreadMonitoringUnavailable:
                pass
        if targeted_profile is None:
            sys.setprofile(profile);threading.setprofile(profile)
        sys.settrace(trace);threading.settrace(trace)
        try:
            if fault=='protected-abort':
                with pytest.raises(KeyboardInterrupt) as caught:
                    with isolated_audit_shutdown(orch):orch.run_orchestrator(config,review)
                assert caught.value is protected
            else:
                with isolated_audit_shutdown(orch):result=orch.run_orchestrator(config,review)
        finally:
            sys.settrace(previous);threading.settrace(previous_threads)
            if targeted_profile is None:
                sys.setprofile(previous_profile);threading.setprofile(previous_thread_profile)
            else:
                targeted_profile.close()
            if fault=='foreign-owner-lock' and owner_alias:
                actual_assessment._RUN_OWNER_LOCK=owner_alias[0]
    assert not profile_errors,profile_errors
    assert not run_lock.held
    assert len(receipts)==len(bundle.state['requests'])==2
    assert len({receipt.owner.attempt_id for receipt in receipts})==2
    assert all(json.loads(request.content)['model']==MODEL for request in bundle.state['requests'])
    runtime=receipts[0].runtime
    assert runtime._closed and all(receipt.unit_lease.closed.is_set() for receipt in receipts)
    store=bundle.client._attempt_reservation_store
    assert len(store.reported())==2 and store.pending()==[]
    assert all(row['tokens_in']>0 and row['tokens_out']>0 for row in store.reported())
    assert store.known_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert sum(row['cost_usd'] for row in store.reported())==pytest.approx(bundle.client.reported_spend_usd)
    assert bundle.client.config.primary_model.max_tokens==16
    assert bundle.client.config.max_tokens_per_scan==65000
    assert bundle.client.config.max_cost_per_scan==.12 and bundle.client.config.max_calls_per_scan==8
    history=decisions.load_publication_history(out)
    assert history['authoritative'] is False
    if fault=='protected-abort':
        assert injected==['protected-abort'] and len(observed)==1
        assert results[0].outcomes==[] and results[0].reviewed==0
        assert results[0].total_cost_usd==0
        assert all(row['state']!='committed' for row in history['records'])
        return
    assert load_run_metadata(out)['status']=='completed'
    assert load_run_metadata(out)['reporting_identity']==identity
    assert result.llm_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert result.cost_tracker.total_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
    if fault in ('foreign-owner-lock','independent-descriptor','participant-relation','aggregate-owner-drift'):
        assert injected==[fault] and len(denied)==1
        assert foreign_calls==[] and observed==[]
        assert result.findings==result.suspicious==0
        assert all(row['state']!='committed' for row in history['records'])
        assert history['publication_unavailable'] is True
    elif fault=='confirmed-abort':
        assert injected==['confirmed-abort'] and len(observed)==2
        assert successful_returns==[observed[1]]
        assert all(observed[0][index]!=observed[1][index] for index in range(3))
        assert [row['state'] for row in history['records']]==['aborted','committed']
        assert result.reviewed==1 and len(result.outcomes)==1
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        from core.coverage import journal
        from core.coverage.ordinary_commit import descriptor
        loaded=journal.require_complete_entries(out)
        descriptors=[descriptor(entry) for entry in loaded]
        assert all(item is not None for item in descriptors)
        by_id={item['commit_id']:item for item in descriptors}
        assert all(item[2] in by_id for item in observed)
        descriptors=[by_id[item[2]] for item in observed]
        assert len(descriptors)==2 and descriptors[0]['commit_id']!=descriptors[1]['commit_id']
        assert descriptors[1]['disposition']=='actual-original-panel-publication-retry'
        assert descriptors[1]['new_spend_usd']==0
        assert descriptors[1]['contributors']==descriptors[0]['contributors']
        assert descriptors[1]['predecessor_commit']['descriptor']==descriptors[0]
    elif fault in ('abort-record-unavailable','postwrite-before-G-CAS','lost-artifact-ACK'):
        assert len(observed)<=1
        assert not any(row['state']=='committed' for row in history['records'])
        assert history['publication_unavailable'] is True
        assert result.findings==result.suspicious==0
    else:
        assert fault=='conflicting-signed-history'
        assert injected==['conflicting-signed-history','actual-conflicting-signed-decision']
        assert len(observed)==1 and result.findings==result.suspicious==0
        assert len(history['records'])==1 and history['records'][0]['state']=='conflict'
        assert history['publication_unavailable'] is True
    actual=load_returned_panel_assessments(out)
    assert all(flag is False for flag in actual['flags'].values())
    assert actual['publication_history']==history
    from core.audit.report import generate_report
    from core.audit.report_document import build_audit_document
    from core.reporting.renderers import get_renderer
    report=generate_report(out)
    _,document=build_audit_document(report,out)
    markdown=get_renderer('markdown').render(document).content.decode()
    assert 'canonical publication' in markdown.lower()
    assert 'not live source authority' in markdown
    if fault=='confirmed-abort':
        assert len(actual['records'])==2 and actual['unadopted']==[]
        assert 'Actual complete panel concern across canonical retry.' in markdown
        assert history['publication_unavailable'] is False
        if binding_tamper=='choice-dual':
            assert binding_probe.get('observed') is True
            assert actual['publication_bindings']==[] and actual['publication_binding_state']=='unavailable'
        else:
            selected_binding,=actual['publication_bindings']
            assert actual['publication_binding_state']=='recorded'
            assert selected_binding['commit_id']==observed[1][2] and selected_binding['commit_id']!=observed[0][2]
            assert selected_binding['row_sha256']==history['records'][1]['signed_row_sha256']
            if binding_tamper is not None:
                assert binding_probe.get('observed') is True
                assert (selected_binding['commit_id'],selected_binding['row_sha256'])!=binding_probe['attempted']
        assert history['records'][0]['generation']==history['records'][1]['generation']
    if fault=='abort-record-unavailable':
        # A separately signed committed claim for the same existing G artifact
        # is DATA, not an admitted retry successor. It cannot conceal the orphan.
        entries=record.load_verified_audit_log(out)
        original=next(row for row in entries if row.get('action')==
            'original_panel_canonical_publication_disposition' and row['state']=='aborted')
        unrelated={key:value for key,value in original.items() if key!='integrity'}
        unrelated['attempt_id']=uuid4().hex
        unrelated['state']='committed'
        record.append_audit_log(out,unrelated)
        after=decisions.load_publication_history(out)
        assert after['publication_unavailable'] is True
        assert any(row['attempt_id']==original['attempt_id'] and row['state']=='aborted'
            for row in after['records'])
        assert len(bundle.state['requests'])==2 and store.pending()==[]
        assert store.known_spend_usd==pytest.approx(bundle.client.reported_spend_usd)
    caps.clear();results.clear();receipts.clear()


@pytest.mark.slow
@pytest.mark.parametrize('binding_tamper',['choice-dual','export-dual'])
def test_actual_G2_selected_binding_rejects_joint_DATA_table_substitution(
        sdk_clients,tmp_path,monkeypatch,binding_tamper):
    # Reuse the ACTUAL two-SDK original rollback/G2 body, not a synthetic phase.
    test_actual_panel_canonical_retry_uses_new_G_after_only_confirmed_durable_abort(
        sdk_clients,tmp_path,monkeypatch,'confirmed-abort',binding_tamper=binding_tamper)
