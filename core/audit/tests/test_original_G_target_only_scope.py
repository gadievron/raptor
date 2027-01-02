"""UNRUN real SDK/G target proof when no supplemental input scope was delivered."""
from contextlib import contextmanager
import sys
import pytest
from core.audit import ordinary_primary_publication as publication
from core.audit import ordinary_generation_transition as generation
from core.audit import primary_review_input as primary
from core.audit import orchestrator as orch
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,actual_row,closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_G_default_generations import refinement,clean_check
from core.coverage.ordinary_commit import KEY,row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def original_processing_observer(callback):
    old=sys.getprofile()
    code=publication.original_processing_return.__code__
    def observe(frame,event,arg):
        if old is not None:
            old(frame,event,arg)
        if event=='call' and frame.f_code is code:
            callback(frame.f_locals['outcome'])
    sys.setprofile(observe)
    try:
        yield
    finally:
        sys.setprofile(old)


@pytest.mark.slow
def test_actual_source_only_sdk_has_no_extra_scope_but_real_target_ACK(sdk_clients,tmp_path):
    seen=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        def record(outcome):
            ticket=publication._g_read(publication._epoch(),'ticket')
            native=publication._g_read(ticket,'native')
            seen.append((outcome.review_input_scope,native.review_input_scope))
        with original_processing_observer(record):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        assert seen==[(None,None)]
        receipt,=receipts
        assert receipt.source.source_identity is not None
        assert receipt.owner.primary_input_required is True
        committed=publication.require_original_completion_or_publication(outcome)
        assert committed.pending.ticket.receipt is receipt
        row=actual_row(config)
        assert row_admitted(row,out_dir=config.out_dir)
        assert row.review_claims[KEY]['new_spend_usd']==pytest.approx(bundle.client.reported_spend_usd)
        assert len(bundle.state['requests'])==1
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.fresh_process
@pytest.mark.parametrize('field',['source_inputs','reference_inputs','binary_inputs'])
@pytest.mark.slow
def test_none_scope_cannot_erase_a_declared_supplemental_channel(sdk_clients,tmp_path,field):
    touched=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        def mutate(outcome):
            if not touched:
                assert outcome.review_input_scope is None
                outcome.review_result['review_claims'][field]=None
                touched.append(True)
        with original_processing_observer(mutate):
            with pytest.raises(KnowledgeCallRefused,match='source_or_native_lineage'):
                invoke_actual_processor(runtime,config,bundle)
        assert touched==[True] and len(bundle.state['requests'])==1
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_none_extra_scope_still_rechecks_actual_target_source(sdk_clients,tmp_path):
    touched=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        def mutate(outcome):
            if not touched:
                assert outcome.review_input_scope is None
                target=config.target_path/'unit.py'
                target.write_text(target.read_text()+'# actual post-SDK source change\n')
                touched.append(True)
        with original_processing_observer(mutate):
            with pytest.raises(KnowledgeCallRefused,match='source_or_native_lineage'):
                invoke_actual_processor(runtime,config,bundle)
        assert touched==[True] and len(bundle.state['requests'])==1
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.parametrize('phase',['refinement','clean-check'])
@pytest.mark.slow
def test_real_target_only_generations_seal_without_reviving_old_owner(sdk_clients,tmp_path,monkeypatch,phase):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        configure=refinement if phase=='refinement' else clean_check(monkeypatch)
        statuses=('suspicious','finding') if phase=='refinement' else ('clean','clean')
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=statuses,configure=configure)
        assert len(receipts)==2 and receipts[0].owner is not receipts[1].owner
        assert runtime._assessment_owners.current[receipts[1].owner.occurrence] is receipts[1].owner
        committed=publication.require_original_completion_or_publication(outcome)
        ticket=committed.pending.ticket
        sealed=ticket.generation_projection.generation.predecessor
        assert sealed.scope is None and outcome.review_input_scope is None
        assert generation.sealed_data_current(sealed,physical=True)
        assert not primary.original_published_input_identity_current(receipts[0],receipts[0].context)
        row=actual_row(config)
        assert row.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert len(bundle.state['requests'])==2
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_actual_target_only_postprocessor_keeps_source_proof_and_dependency(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        # No explicit raw concern: retain the actual fallback postprocessor,
        # source proof and predecessor-dependency oracles under the new policy.
        initial,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,status='finding',
            payload_update={'hypothesis': ''})
        assert initial.status=='suspicious' and initial.review_input_scope is None
        prior=publication.require_original_completion_or_publication(initial)
        orch._resolve_gate_demoted(result,config,available_tools={'joern':True})
        outcome=result.outcomes[0]
        assert outcome.review_input_scope is None
        assert publication._g_read(publication._ticket(outcome),'postprocessing') is not None
        assert orch._rejournal_final_statuses(result,config)==1
        committed=publication.require_original_completion_or_publication(outcome)
        assert committed.descriptor['new_spend_usd']==0.0
        assert committed.descriptor['predecessor_commit']['descriptor']['commit_id']==prior.descriptor['commit_id']
        assert len(bundle.state['requests'])==1
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_changed_real_projection_cannot_fall_back_to_target_only(sdk_clients,tmp_path):
    touched=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        def mutate(outcome):
            ticket=publication._g_read(publication._epoch(),'ticket')
            record=publication._g_read(ticket,'generation_projection')
            if record is not None and not touched:
                assert outcome.review_input_scope is None
                assert generation.projected_scope_current(ticket,outcome,physical=True)
                object.__setattr__(record,'role','changed after original real merge')
                assert not generation.projected_scope_current(ticket,outcome,physical=True)
                touched.append(True)
        with original_processing_observer(mutate):
            with pytest.raises(KnowledgeCallRefused,match='source_or_native_lineage'):
                invoke_actual_processor(runtime,config,bundle,statuses=('suspicious','finding'),configure=refinement)
        assert touched==[True] and len(bundle.state['requests'])==2
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
