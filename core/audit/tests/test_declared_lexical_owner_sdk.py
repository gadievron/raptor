"""Declared lexical-owner presentation, not runtime namespace/type authority."""
from contextlib import ExitStack
from copy import deepcopy
import json
import pytest
from core.audit import orchestrator as orch, pipeline, primary_review_input as primary
from core.audit.context import _extract_metadata, format_context_for_prompt
from core.audit.resume import save_run_config
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.llm.prompt_budget import estimate_tokens

SOURCES={
 'declared': 'class Gadget:\n value=None\n def apply(self, flag):\n  if flag: self.value=1\n  return self.value\n',
 'inherited': 'class Parent:\n value=None\nclass Gadget(Parent):\n def apply(self, flag):\n  return self.value\n',
 'unknown_base': 'class Gadget(ExternalBase):\n def apply(self, flag):\n  return self.value\n',
 'no_owner': 'def apply(flag):\n return flag\n',
}

@pytest.mark.parametrize('bucket',['investigate','glance'])
@pytest.mark.parametrize('owner',[None,'','   ',True,1,[],{},'x'*257])
def test_absent_or_malformed_owner_adds_no_claim(bucket,owner):
 ctx={'file':'unit.py','function':'apply','line_start':1,'source':'def apply(): pass',
      'language':'python','triage_bucket':bucket,'metadata':{'class_name':owner}}
 before=deepcopy(ctx)
 prompt=format_context_for_prompt(ctx,budget_limit=500)
 assert '**Declared lexical owner:**' not in prompt
 assert ctx['metadata']==before['metadata']
 assert estimate_tokens(prompt)<=500

@pytest.mark.parametrize('bucket',['investigate','glance'])
def test_source_controlled_owner_is_defended_without_mutating_identity(bucket):
 owner='Gadget`\n## INJECTED'
 ctx={'file':'unit.py','function':'apply','line_start':1,'source':'def apply(): pass',
      'language':'python','triage_bucket':bucket,'metadata':{'class_name':owner}}
 prompt=format_context_for_prompt(ctx,budget_limit=500)
 assert '**Declared lexical owner:**' in prompt
 assert not any(line.startswith('## INJECTED')for line in prompt.splitlines())
 assert 'Gadget`' not in prompt and ctx['metadata']['class_name']==owner
 assert 'runtime type, inheritance and member defaults unresolved' in prompt


def test_duplicate_method_names_need_exact_occurrence_for_owner(tmp_path):
 target=tmp_path/'target';target.mkdir();file='unit.py'
 (target/file).write_text('class First:\n def apply(self): return 1\nclass Second:\n def apply(self): return 2\n')
 inv=build_inventory(str(target),str(tmp_path/'inventory'),parallel=False)
 for start,expected in[(2,'First'),(4,'Second'),(0,None),(99,None)]:
  metadata=_extract_metadata(inv,file,'apply',start)
  text=format_context_for_prompt({'file':file,'function':'apply','line_start':start,
       'source':'owned method excerpt','language':'python','metadata':metadata},budget_limit=1024)
  if expected:
   assert '**Declared lexical owner:** `'+expected+'`'in text
  else:assert '**Declared lexical owner:**'not in text

@pytest.mark.slow
@pytest.mark.parametrize('variant',list(SOURCES))
@pytest.mark.parametrize('status',['clean','suspicious'])
def test_actual_inventory_method_owner_reaches_native_sdk_without_deciding_response(
        sdk_clients,tmp_path,monkeypatch,variant,status):
    target,out=tmp_path/'target',tmp_path/'run'
    target.mkdir()
    file='unit.py'
    (target/file).write_text(SOURCES[variant])
    inv=build_inventory(str(target),str(out),parallel=False,scope=[file])
    item,=[item for row in inv['files']for item in row['items']if item['name']=='apply']
    owner=(item.get('metadata')or{}).get('class_name')
    function_key=(owner+'.apply')if owner else 'apply'
    line=item['line_start']
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'scope':[file],'functions':[function_key],'pins':[file+':'+function_key],'budget':1,
        'max_cost_usd':2.0,'max_calls':1,'max_tokens':300000,'unit_model_call_limit':1,
        'max_seconds':600,'max_workers':1,'review_passes':1})
    # No target tool execution, no proof witnesses. Native source assembly,
    # context formatting/fit/delivery, source binding and SDK owner stay real.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k: ({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k: ({},None))
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k: [])
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k: outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k: outcome)
    lock=acquire_run_lock(out,'native declared lexical owner transport regression')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=1,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        captured=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence==(file,'apply',line)
            captured.append(json.loads(request.content))  # body only, never headers
        # Pure metadata probe: neither diagnosis is claimed correct for any
        # variant. Inert SDK response stays unchanged by owner presentation.
        hypothesis='Controlled transport candidate, not an adjudicated defect.'
        supplied={'status':status,'cwe':'' if status=='clean' else 'CWE-20',
            'body':'Controlled source-independent response metadata.',
            'hypothesis':'' if status=='clean' else hypothesis,
            'hypotheses':[] if status=='clean' else [{'mechanism':hypothesis,'confidence':'high'}],
            'verdict_rationale':'Controlled response; applicability remains unestablished.',
            'counter_hypothesis':'','counter_direction':'refutes_vuln',
            'reading_list':[],'language_reference_requests':[],'caller_context_requests':[]}
        def transform(response):
            for block in response['content']:
                if block['type']=='tool_use':block['input']=supplied.copy()
                elif block['type']=='text':block['text']=json.dumps(supplied)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=[file],functions=[function_key],pins=[file+':'+function_key],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=1,max_tokens=300000,
            unit_model_call_limit=1,max_seconds=600,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        request,=captured
        text=json.dumps(request['messages'],ensure_ascii=False)
        if owner:
            assert '**Declared lexical owner:** `Gadget`' in text
            assert 'runtime type, inheritance and member defaults unresolved' in text
        else:
            assert '**Declared lexical owner:**' not in text
        system=json.dumps(request.get('system'),ensure_ascii=False)
        assert 'ATTRIBUTE DEFINITION CLOSURE' in system
        assert 'class default can supply the read without an instance assignment' in system
        # Actual method selection does not paste an unrelated class-default
        # declaration into source. The displayed owner is an input to bounded
        # context requests, never evidence that closure has been inspected.
        assert 'value=None' not in text and 'value = None' not in text
        outcome,=result.outcomes
        assert outcome.review_result['status']==supplied['status']
        assert outcome.review_result['cwe']==supplied['cwe']
        assert outcome.review_result['body']==supplied['body']
        assert bundle.client._attempt_reservation_store.pending()==[]
