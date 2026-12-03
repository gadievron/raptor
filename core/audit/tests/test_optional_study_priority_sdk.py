"""Generic source/response noncoercion through original native SDK pipeline.
Controlled replies are transport controls, not fixture verdict labels.
"""
from contextlib import ExitStack
import json
import pytest
from core.audit import orchestrator as orch, pipeline, primary_review_input as primary
from core.audit.resume import save_run_config
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown

def _wire_nonnull_contract(root,node):
    """Resolve only local Pydantic refs and one nullable branch from real wire.

    This is test-only inspection, never response repair/schema substitution.
    Unknown/ambiguous/cyclic/external schemas fail rather than become opaque.
    """
    assert type(root) is dict and type(node) is dict
    node=dict(node);nullable=False;seen=set()
    for _ in range(16):
        if '$ref' in node:
            assert set(node)<={'$ref','description','title','default'}
            pointer=node['$ref'];assert type(pointer) is str
            assert pointer.startswith(('#/$defs/','#/definitions/'))
            assert pointer not in seen;seen.add(pointer)
            target=root
            for token in pointer[2:].split('/'):
                token=token.replace('~1','/').replace('~0','~')
                assert type(target) is dict and token in target
                target=target[token]
            assert type(target) is dict
            node={**target,**{k:v for k,v in node.items() if k!='$ref'}}
            continue
        if 'anyOf' in node:
            assert set(node)<={'anyOf','description','title','default'}
            branches=node['anyOf'];assert type(branches) is list and len(branches)==2
            nulls=[b for b in branches if b=={'type':'null'}]
            rest=[b for b in branches if b!={'type':'null'}]
            assert len(nulls)==len(rest)==1 and type(rest[0]) is dict
            nullable=True
            node={**rest[0],**{k:v for k,v in node.items() if k!='anyOf'}}
            continue
        assert not ({'allOf','oneOf','not','if','then','else'} & set(node))
        assert type(node.get('type')) is str and node['type']!='null'
        return node,nullable
    raise AssertionError('wire schema reference/nullable normalization exceeds bound')

SOURCES={
 'local':'export function inspect_value(value) {\n const local=document.implementation.createHTMLDocument("");\n local.body.innerHTML=value;\n}',
 'passed':'export function inspect_value(value, consume) {\n const local=document.implementation.createHTMLDocument("");\n local.body.innerHTML=value;\n consume(local);\n}',
 'returned':'export function inspect_value(value) {\n const local=document.implementation.createHTMLDocument("");\n local.body.innerHTML=value;\n return local;\n}',
}
def _exercise_optional_priority_phase(
        sdk_clients,tmp_path,monkeypatch,status,*,invalid_priority):
    suffix,variant=".js","local"
    target,out=tmp_path/'target',tmp_path/'run'
    target.mkdir()
    file='unit'+suffix
    (target/file).write_text(SOURCES[variant])
    inv=build_inventory(str(target),str(out),parallel=False,scope=[file])
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'scope':[file],'functions':['inspect_value'],'pins':[file+':inspect_value'],'budget':1,
        'max_cost_usd':2.0,'max_calls':2,'max_tokens':300000,'unit_model_call_limit':2,
        'max_seconds':600,'max_workers':1,'review_passes':1})
    # No target tool execution, no proof witnesses. Native reference creation,
    # context formatting/fit/delivery, source binding and SDK owner stay real.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k: ({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k: ({},None))
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k: [])
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k: outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k: outcome)
    lock=acquire_run_lock(out,'native conditional DOM reference transport regression')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=2,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        captured=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence==(file,'inspect_value',1)
            captured.append(json.loads(request.content))  # body only, never headers
        # Pure metadata probe: neither diagnosis is claimed correct for any
        # variant. Inert SDK response stays unchanged by this reference note.
        hypothesis='Controlled transport candidate, not an adjudicated defect.'
        supplied={'status':status,'cwe':'' if status=='clean' else 'CWE-20',
            'body':'Controlled source-independent response metadata.',
            'hypothesis':'' if status=='clean' else hypothesis,
            'hypotheses':[] if status=='clean' else [{'mechanism':hypothesis,'confidence':'high'}],
            'verdict_rationale':'Controlled response; applicability remains unestablished.',
            'counter_hypothesis':'','counter_direction':'refutes_vuln',
            'reading_list':[{'subject':'inspect_value','resolution':'identifier','context':'Understand this source declaration.',
                'priority':'not-a-valid-priority'}],'language_reference_requests':[],'caller_context_requests':[],
            # Deliberately reports an inferred mismatch with no established
            # contract. The transport must preserve every controlled status;
            # the schema is an obligation, not deterministic verdict coercion.
            'intent_trace':[{'lines':'1-4','intent':'Inferred purpose is unestablished.',
                'actual':'The supplied source is unchanged.','diverges':True}]}
        if not invalid_priority:
            supplied['reading_list']=[]
        def transform(response):
            for block in response['content']:
                if block['type']=='tool_use':block['input']=supplied.copy()
                elif block['type']=='text':block['text']=json.dumps(supplied)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=[file],functions=['inspect_value'],pins=[file+':inspect_value'],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=2,max_tokens=300000,
            unit_model_call_limit=2,max_seconds=600,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        assert captured
        for request in captured:
            text='\n'.join(block['text'] for message in request['messages']
                for block in (message['content'] if isinstance(message['content'],list)
                              else [{'type':'text','text':message['content']}]) if block.get('type')=='text')
            # Both documented source renderings preserve every original byte.
            numbered='\n'.join(f'{line:4d}  {value}' for line,value in enumerate(SOURCES[variant].splitlines(),1))
            assert SOURCES[variant] in text or numbered in text
            if variant=='passed':assert 'consume(local)' in text
            elif variant=='returned':assert 'return local' in text
            system=json.dumps(request.get('system'),ensure_ascii=False)
            schema=json.dumps(request.get('tools',[]),ensure_ascii=False)
            assert 'source-supported defect or anomaly' in system and 'source-supported defect or anomaly' in schema
            assert 'evidenced causal path' in system and 'evidenced causal path' in schema
            assert 'genuinely incomplete scope' in system
            # Assert the actual structured schema reached the genuine SDK wire,
            # rather than merely inspecting a prompt string or imported constant.
            tool_schemas=[tool['input_schema']for tool in request['tools']
                if 'input_schema'in tool and 'intent_trace'in tool['input_schema'].get('properties',{})]
            actual_schema,=tool_schemas
            trace,trace_nullable=_wire_nonnull_contract(actual_schema,actual_schema['properties']['intent_trace'])
            assert trace['type']=='array' and trace_nullable is True
            item,item_nullable=_wire_nonnull_contract(actual_schema,trace['items'])
            assert item['type']=='object' and item_nullable is False
            trace_fields=item['properties']
            assert set(trace_fields)=={'lines','intent','actual','diverges'}
            assert set(item['required'])=={'lines','intent','actual'}
            assert 'intent_trace' not in actual_schema.get('required',[])
            for name in ('lines','intent','actual'):
                field,nullable=_wire_nonnull_contract(actual_schema,trace_fields[name])
                assert field['type']=='string' and nullable is False
            diverges,diverges_nullable=_wire_nonnull_contract(actual_schema,trace_fields['diverges'])
            assert diverges['type']=='boolean' and diverges_nullable is True
            assert 'const' not in diverges and 'enum' not in diverges
            assert 'candidate question, not an established defect or requirement' in trace['description']
            assert 'source-supported contract, data/control-flow violation and security impact' in trace['description']
            assert 'Label inferred intent as inference' in trace_fields['intent']['description']
            assert 'does not establish a defect' in diverges['description']
            assert 'that gap IS the bug' not in schema
        # Observe unchanged actual source and original response across ALL
        # controlled statuses; source variants carry no expected gold verdict.
        assert (target/file).read_text()==SOURCES[variant]
        outcome,=result.outcomes
        assert outcome.review_result['status']==supplied['status']
        assert outcome.review_result['cwe']==supplied['cwe']
        assert outcome.review_result['body']==supplied['body']
        assert outcome.review_result['intent_trace']==supplied['intent_trace']
        assert bundle.client._attempt_reservation_store.pending()==[]

        # Default positive refinement remains enabled. Distinct original review
        # generations and a later unit-limit refusal are genuine pipeline work,
        # not parser retries caused by the optional priority tag.
        from core.audit.source_review_only import limited
        from core.audit.record import load_verified_audit_log
        from core.coverage.journal import require_complete_entries,load_entries,entry_earns_function_coverage
        from core.coverage.ordinary_commit import descriptor,has_descriptor,row_admitted
        from core.coverage.journal_mac import verify_row
        from core.audit.verdict_reuse import outcome_from_entry
        assert len(bundle.state['requests'])==len(captured)
        store=bundle.client._attempt_reservation_store
        paid=store.reported()
        assert 1<=len(paid)<=2 and len(paid)==len(captured)
        assert all(row['call_class']=='review' for row in paid) and store.gap is None
        assert len({row['attempt_id']for row in paid})==len(paid)
        expected={'field':'reading_list','index':0,'reason':'invalid_request_fields','count':1}
        payload=json.loads((out/'knowledge-results.json').read_text())
        rejected=[r for e in payload['events']if e['event']=='requests_registered'for r in e['rejected']]
        if invalid_priority:
            assert outcome.review_result['reading_list'][0]['priority']=='not-a-valid-priority'
            assert limited(outcome) and limited(outcome.review_result['review_claims'])
            assert outcome.review_result['knowledge_request_loss']['rejected']==[expected]
            assert expected in rejected
        else:
            assert outcome.review_result['reading_list']==[]
            assert 'knowledge_request_loss' not in outcome.review_result
            assert not limited(outcome) and rejected==[]
        assert not any(row['kind']=='target_study'for row in payload['requests'])
        entries=[row for row in require_complete_entries(out)if has_descriptor(row)and row_admitted(row,out_dir=out)]
        row,=[row for row in entries if row.file==file and row.function=='inspect_value'and row.line_start==1]
        g=descriptor(row);assert g['accounting_complete']is True
        invoices={}
        for entry in entries:
            native=descriptor(entry)
            assert native['accounting_complete']is True
            for contributor in native['contributors']:
                assert contributor['unknown_holds']==[]
                for invoice in contributor['reported_attempts']:
                    prior=invoices.setdefault(invoice['attempt_id'],invoice)
                    assert prior==invoice
        assert set(invoices)=={invoice['attempt_id']for invoice in paid}
        assert all(invoices[invoice['attempt_id']]['cost_usd']==invoice['cost_usd']for invoice in paid)
        loaded,=[row for row in load_entries(out,fresh=True)if row.file==file and row.function=='inspect_value'and row.line_start==1]
        assert verify_row(loaded.to_dict(),loaded.integrity)
        if invalid_priority:
            assert limited(loaded.review_claims)and not entry_earns_function_coverage(loaded)
        # Actual ordinary G DATA cannot be reenrolled through zero-cost reuse.
        with pytest.raises(ValueError,match='ordinary_G_zero_cost_reuse_and_reemission_unsupported'):
            outcome_from_entry(loaded)
        assert any('knowledge_event'in event for event in load_verified_audit_log(out))
        assert opts.max_calls==2 and opts.unit_model_call_limit==2
        assert bundle.client._attempt_reservation_store.pending()==[]
        return {
            'source':(target/file).read_bytes(),
            'calls':len(paid),'http_requests':len(captured),
            'call_classes':[row['call_class']for row in paid],
            'reported_tokens':[(row['tokens_in'],row['tokens_out'])for row in paid],
            'known_spend_usd':store.known_spend_usd,
            'contributor_work':[(c['kind'],len(c['reported_attempts']),len(c['unknown_holds']))for c in g['contributors']],
            'refusals':[(event['purpose'],event['method'],event['reason'])for event in payload['events']if event['event']=='client_call_refused'],
            'assessment_statuses':[event['status']for event in payload['events']if event['event']=='review_assessment'],
            'raw_status':outcome.review_result['status'],
        }


@pytest.mark.slow
@pytest.mark.parametrize('status',['clean','suspicious','finding'])
def test_invalid_optional_priority_preserves_original_sdk_assessment(
        sdk_clients,tmp_path,monkeypatch,status):
    observations={}
    for phase,invalid in (('baseline',False),('invalid',True)):
        phase_root=tmp_path/phase
        phase_root.mkdir()
        with monkeypatch.context()as owned:
            observations[phase]=_exercise_optional_priority_phase(
                sdk_clients,phase_root,owned,status,invalid_priority=invalid)
    # Only the optional reading-list payload differs. Real source/config/model,
    # reply status/body and default refinements are otherwise matched. Compare
    # actual HTTP/invoice/native-generation work, including any refused child;
    # do not disable refinements or lower the unit budget to force one call.
    assert observations['invalid']==observations['baseline']
