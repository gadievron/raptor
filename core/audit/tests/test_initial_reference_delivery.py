"""Initial language cores are local reading, not another review call."""

import json
import pytest
from core.audit import orchestrator as orch
from core.audit.llm_review import make_review_fn
from core.llm.providers import StructuredResponse
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata


# Real native pipeline/SDK/formatter/accounting lifecycle exceeded the10sfastgate
# under measured n4load(11.65s); retain this genuine integration in slow lane.
@pytest.mark.slow
def test_initial_normal_c_review_receives_conditional_foundation_without_asking(
        sdk_clients, tmp_path, monkeypatch):
    from contextlib import ExitStack
    from core.audit import pipeline, primary_review_input as primary
    from core.audit.reference_foundation import foundation_answers, review_has_current_foundation
    from core.audit.resume import save_run_config
    from core.audit.run_lock import acquire_run_lock
    from core.inventory import build_inventory, save_checklist
    from core.run.metadata import tracked_run
    target,out=tmp_path/'target',tmp_path/'out';target.mkdir()
    source='unsigned short f(unsigned value) { return value; }\n'
    (target/'unit.c').write_text(source)
    inv=build_inventory(str(target),str(out),parallel=False,scope=['unit.c'])
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'max_cost_usd':2.0,'max_calls':1,'max_tokens':300000,'unit_model_call_limit':1,
        'review_passes':1,'max_workers':1})
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k:[])
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k:outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k:outcome)
    lock=acquire_run_lock(out,'native initial C reference fixture')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=1,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        prompts=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence==('unit.c','f',1)
            prompts.append(json.loads(request.content))
        def transform(response):
            payload={'status':'clean','body':'Controlled initial assessment; not a target-safety proof.',
                'hypothesis':'','hypotheses':[],'cwe':'','counter_hypothesis':'',
                'counter_direction':'refutes_vuln','verdict_rationale':'Controlled response.',
                'reading_list':[],'language_reference_requests':[],'caller_context_requests':[]}
            for block in response['content']:
                if block['type']=='tool_use':block['input']=payload
                elif block['type']=='text':block['text']=json.dumps(payload)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=['unit.c'],functions=['f'],pins=['unit.c:f'],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=1,max_tokens=300000,
            unit_model_call_limit=1,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        request,=prompts
        outcome,=result.outcomes
        assert outcome.review_result['status']=='clean'
        text='\n'.join(
            message['content'] if isinstance(message['content'],str) else
            '\n'.join(block.get('text','') for block in message['content'])
            for message in request['messages'])
        answer,=foundation_answers('c',request_id='expected-reading',source=source,file='unit.c')
        rows=outcome.review_result['language_reference_delivery']
        row,=[r for r in rows if any(e['id']=='c.integer-promotion' for e in r['entries'])]
        if row['delivered']:
            assert all(entry.render_core() in text for entry in answer.entries)
            assert review_has_current_foundation(outcome.review_result['review_claims'],source=source,file='unit.c')
        else:
            # Some complete C cores may exceed the explicit glance allowance.
            # Do not weaken the cap or record an undelivered rule as current.
            assert row['reason']=='glance_reference_too_large'
            assert not review_has_current_foundation(outcome.review_result['review_claims'],source=source,file='unit.c')
        assert len(bundle.state['requests'])==1
        assert bundle.client._attempt_reservation_store.pending()==[]




@pytest.mark.parametrize('small', [False, True])
def test_already_delivered_foundation_does_not_buy_an_identical_followup(tmp_path, monkeypatch, small):
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.reference_foundation import review_has_current_foundation
    source='unsigned short f(unsigned n) { return n; }'
    (tmp_path/'unit.c').write_text(source+'\n')
    runtime=AuditKnowledgeRuntime(tmp_path,orch.StudyQueue(),deadline=float('inf'),window=0)
    monkeypatch.setattr('core.audit.llm_review._prompt_budget',lambda *a,**k:100 if small else 100000)
    calls=[]
    class Client:
        _attempt_admission_protocol = 1
        def generate_structured(self,prompt,schema,**kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            calls.append(prompt)
            return StructuredResponse(result={'status':'clean','body':'Scripted assessment',
                'language_reference_requests':[{'topic':'integer promotion'}]},raw='',cost=0,model='scripted')
    ctx={'file':'unit.c','function':'f','line_start':1,'line_end':1,'source':source,'language':'c'}
    config=orch.OrchestratorConfig(target_path=tmp_path,out_dir=tmp_path/'out')
    outcome=runtime.wrap_review(make_review_fn(Client(),escalate_clean=False))(ctx,config)
    assert len(calls)==1
    assert review_has_current_foundation(outcome.review_result['review_claims']) is (not small)
    ready=runtime.ready_continuations(admission=lambda:True)
    if small:
        assert len(ready)==1, 'omitted reading is still useful new information'
        assert not any(e['event']=='reference_already_delivered' for e in runtime.events())
    else:
        assert not ready
        assert any(e['event']=='reference_already_delivered' for e in runtime.events())
    runtime.close()


def test_initial_panel_members_keep_their_actual_foundation_fitting(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.reference_foundation import review_has_current_foundation
    source='unsigned short f(unsigned n) { return n; }'
    (tmp_path/'unit.c').write_text(source+'\n')
    runtime=AuditKnowledgeRuntime(tmp_path,orch.StudyQueue(),deadline=float('inf'))
    ctx={'file':'unit.c','function':'f','line_start':1,'line_end':1,'source':source,'language':'c'}
    config=orch.OrchestratorConfig(target_path=tmp_path,out_dir=tmp_path/'out')
    monkeypatch.setattr('core.audit.llm_review._prompt_budget',lambda _ctx,system:100 if system=='small' else 100000)
    barrier=Barrier(2)
    class Client:
        def generate_structured(self,prompt,schema,**kwargs):
            barrier.wait(timeout=10)
            return StructuredResponse(result={'status':'clean','body':'Scripted panel'},raw='',cost=0,model='scripted')
    small=runtime.wrap_review(make_review_fn(Client(),system_prompt='small',escalate_clean=False))
    large=runtime.wrap_review(make_review_fn(Client(),system_prompt='large',escalate_clean=False))
    with ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(small,ctx,config);b=pool.submit(large,ctx,config)
        left,right=a.result(timeout=15),b.result(timeout=15)
    left_rows=left.review_result['language_reference_delivery'];right_rows=right.review_result['language_reference_delivery']
    assert left_rows[0]['request_id']==right_rows[0]['request_id']
    assert left_rows[0]['delivered'] is False and right_rows[0]['delivered'] is True
    assert not review_has_current_foundation(left.review_result['review_claims'])
    assert review_has_current_foundation(right.review_result['review_claims'])
    runtime.close()


@pytest.mark.parametrize('file,language', [('unit.py','python'),('unit.cpp','cpp'),('unit.h','c'),('unit.C','cpp'),('binary:owned','c')])
def test_initial_foundation_does_not_invent_c_mode_for_other_subjects(tmp_path, file, language):
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    source='int f(void) { return 1; }'
    target=tmp_path
    if file.startswith('binary:'):
        from core.audit.binary_context import assemble_binary_context
        from packages.ghidra.model import REDatabase, REFunction
        target=tmp_path/'owned.bin'
        target.write_bytes(b'owned binary view fixture, not executable')
        database=REDatabase(source_tool='ghidra',binary_path=str(target),functions=[
            REFunction(name='f',address=4096,size=32,source_tool='ghidra',decompilation=source)])
        ctx=assemble_binary_context(target_path=target,file_path=file,function_name='f',db=database)
        # A C-looking view/label still does not establish a source-language
        # translation unit or source/build/module correspondence.
        ctx['language']=language
    else:
        (tmp_path/file).write_text(source+'\n')
        ctx={'file':file,'function':'f','line_start':1,'line_end':1,'source':source,'language':language}
    runtime=AuditKnowledgeRuntime(target,orch.StudyQueue(),deadline=float('inf'))
    class Client:
        def generate_structured(self,prompt,schema,**kwargs):
            assert 'Language reference (context, not proof)' not in prompt
            return StructuredResponse(result={'status':'clean','body':'Scripted subject'},raw='',cost=0,model='scripted')
    config=orch.OrchestratorConfig(target_path=target,out_dir=tmp_path/'out')
    outcome=runtime.wrap_review(make_review_fn(Client(),escalate_clean=False))(ctx,config)
    assert outcome.review_result['language_reference_delivery']==[]
    assert 'reference_inputs' not in outcome.review_result['review_claims']
    runtime.close()


@pytest.mark.parametrize("small", [False, True], ids=["delivered", "omitted"])
def test_initial_reference_artifact_retains_original_material_after_pack_change(tmp_path, monkeypatch, small):
    from dataclasses import asdict, replace
    import hashlib
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.language_reference import c_integer
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr("core.audit.llm_review._prompt_budget", lambda *args: 100 if small else 100000)
    source = "unsigned short f(unsigned n) { return n; }"
    (tmp_path / "unit.c").write_text(source + "\n")
    runtime = AuditKnowledgeRuntime(tmp_path, orch.StudyQueue(), deadline=float("inf"), window=0)
    prompts = []
    class Client:
        def generate_structured(self, prompt, schema, **kwargs):
            prompts.append(prompt)
            return StructuredResponse(result={"status": "clean", "body": "Scripted assessment"},
                                      raw="", cost=0, model="scripted")
    ctx = {"file": "unit.c", "function": "f", "line_start": 1, "line_end": 1,
           "source": source, "language": "c"}
    try:
        outcome = runtime.wrap_review(make_review_fn(Client(), escalate_clean=False))(
            ctx, orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out"))
        answer, = ctx["language_reference_answers"]
        expected = json.loads(json.dumps(asdict(answer)))
        assert len(prompts) == 1
        assert all(entry.render_core() in prompts[0] for entry in answer.entries) is (not small)
        assert outcome.review_result["language_reference_delivery"][0]["delivered"] is (not small)
        assert not runtime.requests()
        monkeypatch.setattr(c_integer, "ENTRIES", tuple(replace(entry, version=entry.version + 1,
            rule=entry.rule + " Changed after review.") for entry in c_integer.ENTRIES))
        out = tmp_path / "out"
        out.mkdir()
        runtime.write_artifacts(out)
        payload = json.loads((out / "knowledge-results.json").read_text())
        snapshots = [event for event in payload["events"] if event["event"] == "initial_reference_answer"]
        assert len(snapshots) == 1
        snapshot = snapshots[0]
        assert snapshot["answer"] == expected
        assert "delivered" not in snapshot
        assert snapshot["answer"]["missing_facts"] == ["language edition"]
        assert snapshot["origin"]["source_identity"]["sha256"] == hashlib.sha256((tmp_path / "unit.c").read_bytes()).hexdigest()
        assessment, = [event for event in payload["events"] if event["event"] == "review_assessment"]
        assert snapshot["attempt_id"] == assessment["attempt_id"]
        assert outcome.review_result["language_reference_delivery"][0]["request_id"] == answer.request_id
        assert payload["role"] == "context_provenance_not_verification_evidence"
    finally:
        runtime.close()


def test_initial_reference_snapshot_survives_failed_review_without_delivery_receipt(tmp_path):
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    source = "int f(void) { return 0; }"
    (tmp_path / "unit.c").write_text(source + "\n")
    runtime = AuditKnowledgeRuntime(tmp_path, orch.StudyQueue(), deadline=float("inf"), window=0)
    ctx = {"file": "unit.c", "function": "f", "line_start": 1, "line_end": 1,
           "source": source, "language": "c"}
    def failed_review(ctx, config):
        raise ValueError("scripted callback failure")
    try:
        with pytest.raises(ValueError, match="scripted callback failure"):
            runtime.wrap_review(failed_review)(ctx, orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out"))
        out = tmp_path / "out"
        out.mkdir()
        runtime.write_artifacts(out)
        payload = json.loads((out / "knowledge-results.json").read_text())
        snapshot, = [event for event in payload["events"] if event["event"] == "initial_reference_answer"]
        failure, = [event for event in payload["events"] if event["event"] == "review_failed"]
        assert snapshot["attempt_id"] == failure["attempt_id"]
        assert snapshot["origin"] == next(event["origin"] for event in payload["events"]
                                          if event["event"] == "review_attempt")
        assert {entry["entry_id"] for entry in snapshot["answer"]["entries"]} == {
            "c.integer-promotion", "c.integer-conversion"}
        assert all(entry["rule"] and entry["conditions"] and entry["citations"] for entry in snapshot["answer"]["entries"])
        assert not any(event["event"] in {"review_assessment", "review_prompt_context"} for event in payload["events"])
        assert "language_reference_delivery" not in ctx
        assert "delivered" not in snapshot
    finally:
        runtime.close()
