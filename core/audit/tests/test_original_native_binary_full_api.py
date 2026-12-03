"""UNRUN original backend/API/postloop/report controls; no CLI equivalence claim."""
import json
from pathlib import Path
import sys

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_generation_transition as ordinary_generation_transition
from core.audit import knowledge_resume_normal as normal
from core.audit import prompt_defence, binary_context
from core.audit import original_binary_input as binary_input
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes, binary_case, invoke, caps
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA,_reading_response
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import KEY,row_admitted
from core.inventory import save_checklist
from core.inventory.binary_builder import build_binary_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
@pytest.mark.parametrize('field',['language','line_start'])
def test_actual_original_assembler_foreign_baseline_never_calls_comparison(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,field):
    original=prompt_defence.scan_for_injection
    compared,injected=[],[]
    class Foreign:
        def __eq__(self,other):
            compared.append(('eq',binary_input._LOCK._is_owned()))
            return True
        def __ne__(self,other):
            compared.append(('ne',binary_input._LOCK._is_owned()))
            return False
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes) as case:
        runtime,config,bundle,gap,checklist,_module,_read=case
        def after_actual_scan(*args,**kwargs):
            warnings=original(*args,**kwargs)
            frame=sys._getframe(1)
            if (not injected and frame.f_code is binary_context.assemble_binary_context.__code__
                    and frame.f_locals['ctx'].get('function')=='owned_audit_value'):
                ctx=frame.f_locals['ctx']
                ctx[field]=Foreign()  # Only after real original sanitizer/scan.
                injected.append(ctx)
            return warnings
        monkeypatch.setattr(prompt_defence,'scan_for_injection',after_actual_scan)
        try:
            outcome,_result,_receipts=invoke(runtime,config,bundle,gap,checklist)
        except (KnowledgeCallRefused,ValueError):
            outcome=None
        assert len(injected)==1
        assert compared==[]
        assert id(injected[0]) not in binary_input._VIEWS
        assert outcome is None or outcome.status=='error'
        assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        caps(bundle)


@pytest.mark.slow
@pytest.mark.parametrize('status',['clean','finding'],ids=['unchanged-gate','actual-gate-correction'])
def test_actual_raw_binary_full_API_report_and_retirement(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,status):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache,run_native_binary_audit
    from core.audit import report as reporting
    from core.audit import resume
    from core.run.metadata import complete_run,load_run_metadata
    target=tmp_path/'owned-audit.bin'
    target.write_bytes(owned_executable_bytes)
    out=tmp_path/'run'
    backend=Path('/usr/local/bin/analyzeHeadless')
    # Prepare the real maintained checklist, then retire that first producer.
    # The API must independently acquire its fresh original backend/read view.
    with original_raw_binary_cache(target,out,backend_path=backend,timeout=300) as (_module,read):
        inventory=build_binary_checklist(read.database,binary_path=target,min_size=1,include_auto_named=True)
        selected=[(entry,item) for entry in inventory['files'] for item in entry['items']
                  if item['name']=='owned_audit_value']
        assert len(selected)==1
        entry,item=selected[0]
        inventory['files']=[{**entry,'items':[item]}]
        save_checklist(out,inventory)
    bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve())})
    save_json(out/'context-map.json',{'call_edges':[],'entry_points':[],
        'sinks':[],'trust_boundaries':[],'unchecked_flows':[]})
    config=orch.OrchestratorConfig(target_path=target,out_dir=out,max_workers=1,max_seconds=120)
    config.llm_budget_client=bundle.client
    config.inventory=inventory
    config._knowledge_checkpoint_requirement='required'
    config._knowledge_checkpoint_policy='bc63-core-v1'
    for name in ('prefilter','triage','pre_scan','iris','library_replay','enable_session_context',
                 'propagate_constraints','open_discovery','rank_gaps','sweep_validate_findings',
                 'immediate_verify','automatic_witnesses','dynamic_validation','sage_recall','clean_check'):
        setattr(config,name,False)
    config.no_binary_oracle=True
    config.cross_entry='off'
    config.joern_overrides={'enabled':False}
    config.max_refinements=0
    config.critique_interval=0
    config.blind_first_pass=True
    config.verdict_reuse=False
    config.cross_run_import=False
    config.force=True
    # Established optional detector availability seams only. No source/owner,
    # gate resolver, constructor, writer, completion or ACK predicate is patched.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    monkeypatch.setattr('core.audit.capabilities._angr_available',lambda:False)
    schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
        **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
        'status':{'type':'string','enum':['clean','finding']},'hypothesis':{'type':'string'}}}
    def transform(response):
        response=_reading_response(response)
        message=response['choices'][0]['message']
        payload={'status':status,'body':'Actual API original binary model assessment.',
                 'reading_list':[],'hypothesis':''}
        if message.get('tool_calls'):
            message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
        else:
            message['content']=json.dumps(payload)
        return response
    bundle.state['transform']=transform
    receipts=[]
    def wire(request):
        receipt=primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        receipts.append(receipt)
    bundle.state['handler']=wire
    reviewer=make_review_fn(bundle.client,schema=schema,escalate_clean=False,
        system_prompt='Inspect supplied decompiled view; return bounded JSON.')
    seen=[]
    prior_profile=sys.getprofile()
    rejournal_code=orch._rejournal_final_statuses.__code__
    def observe(frame,event,value):
        if prior_profile is not None:
            prior_profile(frame,event,value)
        if frame.f_code is rejournal_code and event=='return' and value:
            actual=frame.f_locals['result'].outcomes[0]
            committed=primary._require_completion_or_publication(actual)
            seen.append((value,committed.pending.entry.source_hash))
    handle=acquire_run_lock(out,'owned-full-binary-API-control')
    assert handle is not None and handle.held
    try:
        sys.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                result=run_native_binary_audit(config,reviewer,backend_path=backend,timeout=300)
        finally:
            sys.setprofile(prior_profile)
        assert len(receipts)==len(bundle.state['requests'])==1
        assert len(result.outcomes)==1 and result.outcomes[0].status!='error'
        rows=journal.load_entries(out,fresh=True)
        assert len(rows)==(2 if status=='finding' else 1)
        latest=journal.latest_entry(out,journal.make_function_key(entry['path'],item['name']))
        assert latest is not None and row_admitted(latest,out_dir=out)
        assert latest.body==result.outcomes[0].body and latest.verdict==result.outcomes[0].status
        if status=='finding':
            assert seen and result.outcomes[0].status=='dark'
            assert latest.review_claims[KEY]['disposition']=='actual-original-postloop-processing'
            assert latest.review_claims[KEY]['new_spend_usd']==0
            assert latest.review_claims[KEY]['predecessor_commit']['descriptor']['commit_id']==rows[0].review_claims[KEY]['commit_id']
        assert resume.journal_spend_usd(out)==pytest.approx(bundle.client.reported_spend_usd)
        assert bundle.client.reported_spend_usd>0 and bundle.client._attempt_reservation_store.pending()==[]
        # Actual API cleanup retires live issuer/owner custody before returning.
        assert receipts[0].runtime._closed and normal.original_normal_runtime(config) is None
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(result.outcomes[0])
        rendered=reporting.generate_report(out,target_path=target,final_status='completed')
        report_path=reporting.write_report(rendered,out)
        markdown=reporting.write_markdown_report(rendered,out,target_path=target,
            cost_usd=bundle.client.reported_spend_usd)
        assert report_path.is_file() and markdown.is_file()
        assert rendered['stats']['reviewed']==1
        complete_run(out)
        assert load_run_metadata(out)['status']=='completed'
        caps(bundle)
    finally:
        handle.release()
