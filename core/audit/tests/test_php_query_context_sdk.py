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

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.slow
@pytest.mark.parametrize('variant',['assigned_length','direct_string'])
@pytest.mark.parametrize('status',['clean','suspicious','finding'])
@pytest.mark.parametrize('stale_capture',[False,True])
def test_query_operand_context_actual_native_sdk_keeps_response(
        sdk_clients,tmp_path,monkeypatch,variant,status,stale_capture):
    return _run_original_query_context(sdk_clients, tmp_path, monkeypatch,
        variant=variant, status=status, stale_capture=stale_capture)


def _run_original_query_context(sdk_clients, tmp_path, monkeypatch, *,
        variant, status, stale_capture=False, shed_observation=False):
    target,out=tmp_path/'target',tmp_path/'run'
    target.mkdir()
    from pathlib import Path
    if variant == 'same_line_owners':
        # Two distinct real physical owners share the terminal name AND line.
        # No fabricated receipt may bypass upstream native ambiguity refusal.
        source = ('<?php\n'
            'class A { public function deleteUser(PDO $pdo, string $s) { '
            '$n = strlen($s); $pdo->exec("DELETE FROM a WHERE id=" . $n); } } '
            'class B { public function deleteUser(PDO $pdo, string $s) { '
            '$n = strlen($s); $pdo->exec("DELETE FROM b WHERE id=" . $n); } }\n')
    else:
        source=(Path(__file__).parent/'data'/'php_query_slot'/(variant+'.php')).read_text()
    file='unit.php'
    (target/file).write_text(source)
    if stale_capture:
        from dataclasses import replace
        from core.audit import refutation_source
        actual_capture = refutation_source._capture_source_snapshot
        def stale_snapshot(*args, **kwargs):
            snapshot = actual_capture(*args, **kwargs)
            if snapshot is None:
                return None
            # Real original owner/capture remains active. Only this test's
            # byte/identity correspondence is corrupted; no owner is forged.
            return replace(snapshot, data=snapshot.data.replace(b"strlen", b"strrev"))
        monkeypatch.setattr(refutation_source, "_capture_source_snapshot", stale_snapshot)
    inv=build_inventory(str(target),str(out),parallel=False,scope=[file])
    save_checklist(out,inv)
    if variant == 'same_line_owners':
        rows = [item for record in inv['files'] for item in record.get('items', [])
                if item.get('name') == 'deleteUser']
        assert len(rows) == 2
        assert {item['line_start'] for item in rows} == {2}
    fit_observations = []
    if shed_observation:
        from core.llm import prompt_budget
        real_fit = prompt_budget.fit_to_budget_report
        def fit_at_mandatory_cost(sections, budget_tokens, **kwargs):
            notes = [part for part in sections
                     if part.label == 'php_query_operand_observation']
            if not notes:
                return real_fit(sections, budget_tokens, **kwargs)
            assert len(notes) == 1 and notes[0].priority == 1
            # Genuine source sections and real fitter, no forged FitReport.
            # Zero reserve is the actual formatter call contract here.
            assert kwargs.get('reserve_tokens', 0) == 0
            tight = sum(part.token_estimate for part in sections if part.priority == 0)
            report = real_fit(sections, tight, **kwargs)
            assert notes[0] in report.shed and notes[0] not in report.kept
            assert not report.elisions and report.overshoot_tokens == 0
            assert any(part.label == 'source' for part in report.kept)
            fit_observations.append(report)
            return report
        monkeypatch.setattr(prompt_budget, 'fit_to_budget_report', fit_at_mandatory_cost)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'scope':[file],'functions':['deleteUser'],'pins':[file+':deleteUser'],'budget':1,
        'max_cost_usd':2.0,'max_calls':1,'max_tokens':300000,'unit_model_call_limit':1,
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
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=1,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        captured=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            line = 2 if variant == 'same_line_owners' else 14 if variant == 'assigned_length' else 3
            assert receipt.owner.occurrence == (file, 'deleteUser', line)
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
            'reading_list':[],'language_reference_requests':[],'caller_context_requests':[],
            # Deliberately reports an inferred mismatch with no established
            # contract. The transport must preserve every controlled status;
            # the schema is an obligation, not deterministic verdict coercion.
            'intent_trace':[{'lines':'1-4','intent':'Inferred purpose is unestablished.',
                'actual':'The supplied source is unchanged.','diverges':True}]}
        def transform(response):
            for block in response['content']:
                if block['type']=='tool_use':block['input']=supplied.copy()
                elif block['type']=='text':block['text']=json.dumps(supplied)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=[file],functions=['deleteUser'],pins=[file+':deleteUser'],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=1,max_tokens=300000,
            unit_model_call_limit=1,max_seconds=600,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        if variant == 'same_line_owners' and not captured:
            # The stronger native owner gate may refuse before formatting.
            # It must not mint a controlled model verdict without a request.
            assert all(not row.review_result for row in result.outcomes)
            return
        request,=captured
        text='\n'.join(block['text'] for message in request['messages']
            for block in (message['content'] if isinstance(message['content'],list)
                          else [{'type':'text','text':message['content']}]) if block.get('type')=='text')
        if variant=='assigned_length' and not stale_capture and not shed_observation:
            assert '### Conditional query-operand source observation' in text
            assert 'nonnegative integer' in text
            assert 'not verification evidence' in text
            from hashlib import sha256
            assert sha256(source.encode()).hexdigest() in text
        else:
            assert '### Conditional query-operand source observation' not in text
        assert '$pdo->exec(' in text
        if shed_observation:
            assert fit_observations
            for report in fit_observations:
                assert not report.elisions and report.overshoot_tokens == 0
                assert any(part.label == 'source' for part in report.kept)
                assert any(part.label == 'php_query_operand_observation' for part in report.shed)
                assert all(part.label != 'php_query_operand_observation' for part in report.kept)
            assert 'not verification evidence' not in text
            assert '$userId2 = strlen($userId);' in text
        if variant == 'same_line_owners':
            assert '### Conditional query-operand source observation' not in text
        # Preserve the raw response and the existing publication gate: this
        # conditional source context cannot authorize a controlled finding.
        assert (target/file).read_text() == source
        outcome, = result.outcomes
        assert outcome.review_result['status'] == supplied['status']
        assert outcome.review_result['cwe'] == supplied['cwe']
        assert outcome.review_result['body'] == supplied['body']
        assert outcome.review_result['intent_trace'] == supplied['intent_trace']
        assert outcome.status == ('suspicious' if status == 'finding' else status)


def test_plain_or_forged_context_has_no_original_owner_observation():
    from core.audit._php_query_context import _original_php_query_context
    assert _original_php_query_context({
        "file":"unit.php", "function":"deleteUser", "language":"php",
        "php_query_operand_observation":{"controlled_operand_domain":"nonnegative-integer"},
    }) == ""


@pytest.mark.slow
def test_same_line_distinct_owners_never_borrow_operand_context(
        sdk_clients, tmp_path, monkeypatch):
    _run_original_query_context(sdk_clients, tmp_path, monkeypatch,
        variant='same_line_owners', status='suspicious')


@pytest.mark.slow
def test_real_original_prompt_fit_sheds_optional_operand_note_without_status_edit(
        sdk_clients, tmp_path, monkeypatch):
    _run_original_query_context(sdk_clients, tmp_path, monkeypatch,
        variant='assigned_length', status='suspicious', shed_observation=True)
