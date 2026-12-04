"""UNRUN actual cmd_run and real lifecycle-child binary controls.

Only SDK MockTransport client creation and bounded review schema selection
are injected; supported initial-only production configuration is untouched. Real CLI parser, cmd_run, saved config, maintained pipeline,
fresh backend producer, native/G guards, finalizer and lifecycle children run.
No backend availability skip and no fabricated lifecycle/native witness.
"""
import json
from pathlib import Path
import sys

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_generation_transition as ordinary_generation_transition
from core.audit import knowledge_resume_normal as normal
from core.audit import prompt_defence as prompt_defence, binary_context as binary_context
from core.audit import original_binary_input as original_binary_input
from core.audit.knowledge_calls import KnowledgeCallRefused as KnowledgeCallRefused
from core.audit.llm_review import make_review_fn as make_review_fn
from core.audit.run_lock import acquire_run_lock as acquire_run_lock
from core.audit.tests.test_original_native_binary_pipeline import binary_case as binary_case, invoke as invoke, caps
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA,_reading_response
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import KEY,row_admitted
from core.inventory import save_checklist as save_checklist
from core.inventory.binary_builder import build_binary_checklist as build_binary_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.testing.audit_shutdown import isolated_audit_shutdown




@pytest.fixture(scope='module')
def owned_executable_bytes(tmp_path_factory):
    import shutil
    import subprocess
    compiler=shutil.which('cc')
    assert compiler is not None, 'selected owned binary qualification requires real compiler'
    root=tmp_path_factory.mktemp('actual-cli-owned-binary')
    source=root/'owned.c'
    source.write_text('__attribute__((noinline)) int owned_audit_value(int n) { '
        'volatile int total=n; for (int i=0;i<7;i++) { total += i*3; } '
        'if (total>100) total-=11; return total+7; }\n'
        'int main(void) { return owned_audit_value(1); }\n')
    binary=root/'owned'
    subprocess.run([compiler,'-O0','-g','-o',str(binary),str(source)],
        check=True,capture_output=True,timeout=30)
    return binary.read_bytes()


@pytest.mark.slow
@pytest.mark.parametrize('status',['clean','finding'],ids=['unchanged-gate','actual-gate-correction'])
def test_actual_cmd_run_binary_lifecycle_report_and_retirement(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,status):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache as original_raw_binary_cache
    from core.audit import pipeline,run_lock
    from core.audit.tests.test_audit_forecast_cli import _load_cli
    import subprocess
    cli=_load_cli()
    from core.audit import report as report
    from core.audit import resume
    from core.run.metadata import complete_run as complete_run, load_run_metadata
    target=tmp_path/'owned-audit.bin'
    target.write_bytes(owned_executable_bytes)
    out=tmp_path/'run'
    backend=Path('/usr/local/bin/analyzeHeadless')
    assert backend.is_file(), 'selected native binary qualification requires installed analyzeHeadless'
    # Start with no checklist: real cmd_run must launch the maintained
    # builder child (r2/objdump/nm DATA scheduling), then independently
    # acquire the selected Ghidra issuer inside the original pipeline.
    assert not (out/'checklist.json').exists()
    bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000)
    save_json(out/'context-map.json',{'call_edges':[],'entry_points':[],
        'sinks':[],'trust_boundaries':[],'unchecked_flows':[]})
    configs=[]
    monkeypatch.setattr(pipeline,'_make_llm_client',lambda _opts:(bundle.client,['default'],None))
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
        payload={'status':status,'body':'Actual maintained pipeline original binary model assessment.',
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
    from core.audit import llm_review
    original_factory=llm_review.make_review_fn
    def original_schema_reviewer(client,**kwargs):
        return original_factory(client,schema=schema,escalate_clean=False,
            system_prompt='Inspect supplied decompiled view; return bounded JSON.')
    monkeypatch.setattr(llm_review,'make_review_fn',original_schema_reviewer)
    seen=[]
    pipeline_results=[]
    inventory_children=[]
    lifecycle_children=[]
    cli_entries=[]
    pipeline_code=pipeline.run_audit_pipeline.__code__
    subprocess_code=subprocess.run.__code__
    prior_profile=sys.getprofile()
    rejournal_code=orch._rejournal_final_statuses.__code__
    def observe(frame,event,value):
        if prior_profile is not None:
            prior_profile(frame,event,value)
        if event=='call' and frame.f_code in (cli.cmd_run.__code__,cli._finalize_run.__code__):
            cli_entries.append(frame.f_code.co_name)
        if frame.f_code is pipeline_code and event=='return' and value is not None:
            pipeline_results.append(value)
            configs.append(frame.f_locals['config'])
        if frame.f_code is subprocess_code and event=='return' and value is not None:
            arguments=frame.f_locals.get('popenargs',())
            argv=arguments[0] if arguments else frame.f_locals.get('kwargs',{}).get('args',())
            if type(argv) in (list,tuple) and any('raptor-run-lifecycle' in str(part) for part in argv):
                lifecycle_children.append((tuple(map(str,argv)),value.returncode))
            if type(argv) in (list,tuple) and any('raptor-build-checklist' in str(part) for part in argv):
                inventory_children.append((tuple(map(str,argv)),value.returncode))
        if frame.f_code is rejournal_code and event=='return' and value:
            actual=frame.f_locals['result'].outcomes[0]
            committed=primary._require_completion_or_publication(actual)
            seen.append((value,committed.pending.entry.source_hash))
    inherited_handles=tuple(run_lock._HELD)
    from core.inventory.binary_builder import binary_path_key
    argv=['raptor-audit','run',str(target),'--out',str(out),
        '--binary-native-backend',str(backend),'--binary-native-initial-only','--integer-abi','unknown',
        '--budget','1','--pin',binary_path_key(target)+':owned_audit_value',
        '--review-passes','1','--max-cost','0.12','--max-time','120',
        '--no-supervisor-bound','--no-auto-siblings','--no-binary-oracle',
        '--no-study-lib','--codeql-db',str(out/'unused-codeql-db'),
        '--project','-','--max-workers','1']
    monkeypatch.setattr(sys,'argv',argv)
    try:
        sys.setprofile(observe)
        try:
            with isolated_audit_shutdown(orch):
                exit_status=cli.main()
                assert exit_status==0
                assert len(configs)==len(pipeline_results)==1
                config=configs[0]
                result=pipeline_results[0]
                selected=[(entry,item) for entry in config.inventory['files'] for item in entry['items']
                    if item['name']=='owned_audit_value']
                assert len(selected)==1
                entry,item=selected[0]
        finally:
            sys.setprofile(prior_profile)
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
        assert len(inventory_children)==1 and inventory_children[0][1]==0
        assert config.clean_check is False and config.max_refinements==0 and config.deepen_suspicious is False
        assert json.loads((out/'audit-run-config.json').read_text())['binary_native_initial_only'] is True
        assert any('native_binary_initial_only' in value for value in result.processing_limitations)
        assert cli_entries==['cmd_run','_finalize_run']
        actions=[argv[1] for argv,rc in lifecycle_children]
        assert actions==['start','complete']
        assert all(rc==0 for argv,rc in lifecycle_children)
        assert (out/'audit-report.json').is_file() and (out/'audit-report.md').is_file()
        rendered=json.loads((out/'audit-report.json').read_text())
        assert rendered['stats']['reviewed']==1
        scope=rendered['audit_scope']
        assert scope['mode']=='native_binary_initial_only'
        assert scope['selection']=='recorded_run_configuration'
        assert scope['authority']=='scope_disclosure_only'
        assert scope['description']=='Initial binary assessment and guarded final report only.'
        assert scope['excluded_families']==['clean-check','refinement','deepen',
            'auxiliary generations','Full','panel','resume']
        markdown=(out/'audit-report.md').read_text()
        assert 'Recorded audit scope' in markdown
        assert scope['description'] in markdown
        assert 'scope disclosure only' in markdown
        assert 'Clean-check, refinement, deepen, auxiliary generations, Full, panel and resume' in markdown
        assert 'not verification evidence or a persistence failure' in markdown
        assert not any('native_binary_initial_only' in reason
            for reason in rendered['completeness'].get('missing',[]))
        assert load_run_metadata(out)['status']=='completed'
        caps(bundle)
    finally:
        for handle in tuple(run_lock._HELD):
            if all(handle is not prior for prior in inherited_handles):
                handle.release()




@pytest.fixture
def selection_only_binary_paths(tmp_path):
    # These bytes exercise only the CLI's signature-based DATA preflight.
    # They are not an executable or evidence of native backend qualification.
    target=tmp_path/'owned.bin'
    target.write_bytes(b'\x7fELF'+b'owned selection-only input')
    backend=tmp_path/'must-not-run-native-backend'
    backend.write_bytes(b'owned backend path; must never be invoked\n')
    return target,backend


@pytest.mark.parametrize('selection',['panel','source','project','cache','no-initial-mode'])
def test_actual_cmd_run_unsupported_native_selection_has_no_lifecycle_or_wire(
        tmp_path,selection_only_binary_paths,monkeypatch,capsys,selection):
    from core.audit.tests.test_audit_forecast_cli import _load_cli
    from core.audit import pipeline
    cli=_load_cli()
    target,backend=selection_only_binary_paths
    out=tmp_path/'must-not-start'
    extras=[]
    if selection=='panel':extras=['--review-passes','2']
    elif selection=='source':target=tmp_path
    elif selection=='project':
        project=tmp_path/'owned.gpr';project.write_bytes(target.read_bytes());target=project
    elif selection=='cache':
        # An accepted legacy project-shaped input still cannot select native.
        target=tmp_path/'cache.gpr';target.write_text('{}')
    calls=[]
    def wire_tripwire(*args,**kwargs):
        calls.append('client')
        raise AssertionError('unsupported input reached actual client factory')
    monkeypatch.setattr(pipeline,'_make_llm_client',wire_tripwire)
    monkeypatch.setattr(sys,'argv',['raptor-audit','run',str(target),'--out',str(out),
        '--binary-native-backend',str(backend),'--project','-',
        *([] if selection=='no-initial-mode' else ['--binary-native-initial-only']),*extras])
    assert cli.main()==1
    expected_refusal={
        'panel':'native binary first slice excludes panel, resume and imported journal modes',
        'source':'native binary selection requires raw binary and installed backend files',
        'project':'native binary selection requires raw binary and installed backend files',
        'cache':'native binary selection requires raw binary and installed backend files',
        'no-initial-mode':'native binary backend requires explicit initial-only mode',
    }
    assert expected_refusal[selection] in capsys.readouterr().err
    assert calls==[] and not (out/'.raptor-run.json').exists()
    assert not (out/'review-journal.jsonl').exists()


def test_actual_cmd_resume_native_selection_preserves_lifecycle_and_no_wire(
        tmp_path,selection_only_binary_paths,monkeypatch,capsys):
    from core.audit.tests.test_audit_forecast_cli import _load_cli
    from core.audit import pipeline,resume,run_lock
    from core.run.metadata import start_run,complete_run
    cli=_load_cli()
    target,backend=selection_only_binary_paths
    out=tmp_path/'completed'
    # Genuine original lifecycle setup, not a handwritten metadata witness.
    start_run(out,'audit',target=str(target))
    complete_run(out)
    resume.save_run_config(out,{'target_path':str(target.resolve()),
        'binary_native_backend_path':str(backend.resolve())})
    snapshot=(out/'.raptor-run.json').read_bytes()
    calls=[]
    def client_tripwire(*args,**kwargs):
        calls.append('client')
        raise AssertionError('native resume reached client')
    monkeypatch.setattr(pipeline,'_make_llm_client',client_tripwire)
    monkeypatch.setattr(sys,'argv',['raptor-audit','resume',str(out),'--reopen'])
    inherited=tuple(run_lock._HELD)
    try:
        assert cli.main()==1
        assert 'native binary resume is unsupported' in capsys.readouterr().err
        assert calls==[] and (out/'.raptor-run.json').read_bytes()==snapshot
        assert not (out/'review-journal.jsonl').exists()
    finally:
        for handle in tuple(run_lock._HELD):
            if all(handle is not old for old in inherited):handle.release()
