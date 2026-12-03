"""UNRUN maintained pipeline original backend/SDK/postloop/report/retirement controls.

Client creation and cold selection are fixture seams before the original factory;
producer, native predicates, SDK transport, G writer and report are original.
Full cmd_run shell/lifecycle dispatch is a separate proposed qualification.
"""
import json
from pathlib import Path
import sys
import threading

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_generation_transition as ordinary_generation_transition
from core.audit import knowledge_resume_normal as normal
from core.audit import prompt_defence as prompt_defence, binary_context as binary_context
from core.audit import original_binary_input as original_binary_input
from core.audit.knowledge_calls import KnowledgeCallRefused as KnowledgeCallRefused
from core.audit.llm_review import make_review_fn as make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes, binary_case as binary_case, invoke as invoke, caps
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import KEY,row_admitted
from core.inventory import save_checklist
from core.inventory.binary_builder import build_binary_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.slow
@pytest.mark.parametrize('status',['clean','finding'],ids=['unchanged-gate','actual-gate-correction'])
def test_actual_maintained_binary_pipeline_report_and_retirement(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,status):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache
    from core.audit import pipeline
    from core.audit import report as reporting
    from core.audit import resume
    from core.run.metadata import complete_run,load_run_metadata
    target=tmp_path/'owned-audit.bin'
    target.write_bytes(owned_executable_bytes)
    out=tmp_path/'run'
    backend=Path('/usr/local/bin/analyzeHeadless')
    # Prepare the real maintained checklist, then retire that first producer.
    # The API must independently acquire its fresh original backend/read view.
    from packages.ghidra import headless
    from core.audit.tests.test_original_native_binary_pipeline import (
        _trusted_fixture_jvm_environment,
    )
    original_jvm_environment=headless._jvm_scoped_env
    with pytest.MonkeyPatch.context() as backend_environment:
        def fixture_jvm_environment(work_path):
            return _trusted_fixture_jvm_environment(work_path,original_jvm_environment)
        backend_environment.setattr(headless,'_jvm_scoped_env',fixture_jvm_environment)
        with original_raw_binary_cache(target,out,backend_path=backend,timeout=300) as (_module,read):
            inventory=build_binary_checklist(read.database,binary_path=target,min_size=1,include_auto_named=True)
            selected=[(entry,item) for entry in inventory['files'] for item in entry['items']
                      if item['name']=='owned_audit_value']
            assert len(selected)==1
            entry,item=selected[0]
            inventory['files']=[{**entry,'items':[item]}]
            save_checklist(out,inventory)
    assert headless._jvm_scoped_env is original_jvm_environment
    bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
        'binary_native_backend_path':str(backend.resolve()),
        'binary_native_initial_only':True})
    save_json(out/'context-map.json',{'call_edges':[],'entry_points':[],
        'sinks':[],'trust_boundaries':[],'unchecked_flows':[]})
    opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,
        binary_native_backend_path=str(backend.resolve()),binary_native_initial_only=True,inventory=inventory,
        max_workers=1,max_seconds=120,max_cost_usd=.12,max_calls=8,max_tokens=30000,
        review_passes=1,auto_siblings=False,integer_abi='unknown')
    original_build=pipeline._build_orchestrator_config
    configs=[]
    def original_cold_config(*args,**kwargs):
        config=original_build(*args,**kwargs)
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
        configs.append(config)
        return config
    monkeypatch.setattr(pipeline,'_build_orchestrator_config',original_cold_config)
    monkeypatch.setattr(pipeline,'_make_llm_client',lambda _opts:(bundle.client,['default'],None))
    # Established optional detector availability seams only. No source/owner,
    # gate resolver, constructor, writer, completion or ACK predicate is patched.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    monkeypatch.setattr('core.audit.capabilities._angr_available',lambda:False)
    def transform(response):
        message=response['choices'][0]['message']
        # Supply the maintained review schema through the genuine SDK transport.
        # Leave the public factory and its native producer identity checks intact.
        payload={'status':status,'body':'Actual maintained pipeline original binary model assessment.',
                 'reading_list':[],'hypothesis':'','hypotheses':[],
                 'counter_hypothesis':'','counter_direction':'refutes_vuln',
                 'cwe':'CWE-20' if status=='finding' else '',
                 'verdict_rationale':'Scripted model assessment without independent tool evidence.'}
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
    from core.audit import llm_review
    assert llm_review.make_review_fn is make_review_fn
    seen=[]
    prior_profile=sys.getprofile()
    monitoring_tool=None
    observer_thread=threading.get_ident()
    monitoring=getattr(sys,'monitoring',None)
    rejournal_code=orch._rejournal_final_statuses.__code__
    def observe(frame,event,value):
        if prior_profile is not None and monitoring_tool is None:
            prior_profile(frame,event,value)
        if frame.f_code is rejournal_code and event=='return' and value:
            actual=frame.f_locals['result'].outcomes[0]
            committed=primary._require_completion_or_publication(actual)
            seen.append((value,committed.pending.entry.source_hash))
    def observe_local_return(code,_offset,value):
        # PY_RETURN runs before the actual ordinary callee frame leaves the
        # stack (CPython3.13 monitoring contract). Never synthesize frame locals.
        if code is not rejournal_code or threading.get_ident()!=observer_thread:
            return
        frame=sys._getframe(1)
        if frame.f_code is not rejournal_code:
            raise RuntimeError('monitoring did not expose the actual rejournal return frame')
        observe(frame,'return',value)
    handle=acquire_run_lock(out,'owned-maintained-binary-pipeline-control')
    assert handle is not None and handle.held
    try:
        api=('events','use_tool_id','free_tool_id','get_events','get_local_events',
             'set_local_events','register_callback')
        if (prior_profile is None and sys.implementation.name=='cpython' and monitoring is not None
                and all(hasattr(monitoring,name) for name in api)
                and hasattr(monitoring.events,'PY_RETURN')):
            for tool in (4,3):
                try:
                    monitoring.use_tool_id(tool,'owned-native-rejournal-return')
                except ValueError:
                    continue
                try:
                    if monitoring.get_events(tool) or monitoring.get_local_events(tool,rejournal_code):
                        continue
                    previous=monitoring.register_callback(tool,monitoring.events.PY_RETURN,observe_local_return)
                    if previous is not None:
                        monitoring.register_callback(tool,monitoring.events.PY_RETURN,previous)
                        continue
                    try:
                        monitoring.set_local_events(tool,rejournal_code,monitoring.events.PY_RETURN)
                    except BaseException:
                        monitoring.register_callback(tool,monitoring.events.PY_RETURN,None)
                        raise
                    monitoring_tool=tool
                    break
                finally:
                    if monitoring_tool!=tool:
                        monitoring.free_tool_id(tool)
        if monitoring_tool is None:
            sys.setprofile(observe)  # Original global-profile behavior only as fallback.
        try:
            with isolated_audit_shutdown(orch):
                result=pipeline.run_audit_pipeline(opts)
                assert llm_review.make_review_fn is make_review_fn
                assert len(configs)==1
                config=configs[0]
        finally:
            if monitoring_tool is None:
                sys.setprofile(prior_profile)
            else:
                try:
                    monitoring.set_local_events(monitoring_tool,rejournal_code,0)
                finally:
                    try:
                        monitoring.register_callback(monitoring_tool,monitoring.events.PY_RETURN,None)
                    finally:
                        monitoring.free_tool_id(monitoring_tool)
        assert len(receipts)==len(bundle.state['requests'])==1
        assert json.loads((out/'audit-run-config.json').read_text())['binary_native_backend_path']==str(backend.resolve())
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
        # Actual maintained pipeline cleanup retires live issuer/owner custody before returning.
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


@pytest.mark.parametrize('mode',['panel','resume','journal','project','cache','source'])
def test_explicit_native_selection_refuses_unsupported_input_before_factory(
        tmp_path,owned_executable_bytes,mode):
    from core.audit.pipeline import validate_native_binary_selection
    target=tmp_path/'owned.bin'
    target.write_bytes(owned_executable_bytes)
    kw=dict(review_passes=1,models=None)
    if mode=='panel':kw['review_passes']=2
    elif mode=='resume':kw['resume_segment']=2
    elif mode=='journal':kw['prior_journal_dirs']=[tmp_path/'old']
    elif mode=='project':
        project=tmp_path/'owned.gpr';project.write_bytes(target.read_bytes());target=project
    elif mode=='cache':target.write_text('{}')
    elif mode=='source':target=tmp_path
    with pytest.raises(ValueError):
        validate_native_binary_selection(target,str(Path('/usr/local/bin/analyzeHeadless').resolve()),**kw)
