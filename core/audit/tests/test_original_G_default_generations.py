"""UNRUN actual original SDK/default processor multigeneration controls.

Tool sweep text is a controlled ancillary DATA input; no model return,
normalizer, source owner, real unit lease, original merge or writer is patched.
No test constructs a completion, ACK, private failure record or source scope.
"""
import httpx
import pytest
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_native as native
from core.audit import orchestrator as orch
from core.audit import resume
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, actual_row, closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def refinement(config,shared,gap):
    config.max_refinements=1


def clean_check(monkeypatch):
    # Only ancillary optional sweep output; actual should_clean_check predicate
    # selects an entry point with unknown SLOC using its supported contract.
    monkeypatch.setattr(orch,'_run_clean_check_sweep',lambda *args,**kwargs:'controlled unverified flow DATA')
    def select(config,shared,gap):
        config.clean_check=True
        gap['sloc']=0
        shared.entry_points.add('unit.py:caller')
    return select


def custody(config,bundle,row,*,calls,token_cap=30000):
    assert bundle.client.config.max_cost_per_scan == .12
    assert bundle.client.config.max_tokens_per_scan == token_cap
    assert bundle.client.config.primary_model.max_tokens == 16
    assert len(bundle.state['requests']) == calls
    assert row.cost_usd == pytest.approx(bundle.client.reported_spend_usd)
    assert row_admitted(row,out_dir=config.out_dir)
    assert row.review_claims[KEY]['new_spend_usd']==pytest.approx(bundle.client.reported_spend_usd)
    assert row.review_claims[KEY]['contributors']


@pytest.mark.fresh_process
@pytest.mark.slow
def test_default_actual_native_factory_selects_ordinary_G(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        row=actual_row(config)
        assert row.review_claims[KEY]['version'] == 2
        assert row.review_claims[KEY]['accounting_complete'] is True
        assert row.review_claims[KEY]['disposition'] == 'original-single-native-completion'
        assert primary._require_completion_or_publication(outcome)
        assert result.outcomes == [outcome]
        custody(config,bundle,row,calls=1)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('statuses',[('suspicious','finding'),('finding','clean')],
                         ids=['refined-winner','prior-winner'])
def test_actual_original_merge_keeps_both_native_generations_and_all_money(
        sdk_clients,tmp_path,statuses):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=statuses,configure=refinement)
        assert len(receipts)==2 and receipts[0].owner is not receipts[1].owner
        assert receipts[1].owner.generation > receipts[0].owner.generation
        completion=primary._require_completion_or_publication(outcome)
        ticket=completion.pending.ticket
        record=ticket.generation_projection
        assert record is not None and record.generation.predecessor.ticket.receipt is receipts[0]
        assert ticket.receipt is receipts[1]
        assert record.generation.predecessor.value is not outcome
        assert ticket.native is not outcome and ticket.native.review_result is not outcome.review_result
        assert native.original_primary_outcome_identity_current(ticket.evidence,receipts[1],ticket.native)
        assert not native.original_primary_outcome_identity_current(
            record.generation.predecessor.ticket.evidence,receipts[0],
            record.generation.predecessor.ticket.native)
        row=actual_row(config)
        assert row.review_claims[KEY]['disposition']=='actual-original-refinement-merge'
        assert outcome.tokens_in == 6 and outcome.tokens_out == 6
        custody(config,bundle,row,calls=2)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('second',['finding','clean'],ids=['rescue','retained-clean'])
def test_actual_clean_check_distinct_native_owner_not_latest_only_cost(
        sdk_clients,tmp_path,monkeypatch,second):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('clean',second),configure=clean_check(monkeypatch))
        assert len(receipts)==2 and result.clean_checks == 1
        assert result.clean_check_rescues == int(second!='clean')
        assert primary._require_completion_or_publication(outcome)
        row=actual_row(config)
        assert outcome.tokens_in == 6 and outcome.tokens_out == 6
        assert row.review_claims[KEY]['accounting_complete'] is True
        expected=('actual-original-clean-check-retained-prior' if second=='clean'
                  else 'actual-original-refinement-merge')
        assert row.review_claims[KEY]['disposition']==expected
        custody(config,bundle,row,calls=2)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_caught_known_child_failure_is_retained_DATA_not_new_completion(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=bundle.state['handler']
        def invalid_second(request):
            previous(request)
            if len(bundle.state['requests'])>1:
                # Real native HTTP response, known usage, invalid schema answer.
                bundle.state['transform']=lambda value:{**value,'choices':[{
                    'index':0,'message':{'role':'assistant','content':'{}'},'finish_reason':'stop'}]}
        bundle.state['handler']=invalid_second
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('suspicious','finding'),configure=refinement)
        row=actual_row(config)
        completion=primary._require_completion_or_publication(outcome)
        ticket=completion.pending.ticket
        assert ticket.failure is not None and ticket.failure.receipt is ticket.receipt
        assert ticket.failure.generation.predecessor.ticket.receipt is receipts[0]
        assert ticket.failure.owner is not receipts[0].owner
        assert row.review_claims[KEY]['disposition']=='retained-prior-after-original-failed-generation'
        assert row.review_claims[KEY]['accounting_complete'] is True
        assert row.review_claims[KEY]['new_spend_usd']==pytest.approx(bundle.client.reported_spend_usd)
        assert len(row.review_claims[KEY]['contributors'])==2
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert len(bundle.state['requests'])>=2 and outcome.cost_usd>0
        assert journal.load_entries_checked(config.out_dir,fresh=True).complete


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_timeout_child_keeps_original_holds_and_cold_spend_incomplete(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=bundle.state['handler']
        def fail_second(request):
            previous(request)
            if len(bundle.state['requests'])>1:
                raise httpx.ReadTimeout('controlled native child timeout',request=request)
        bundle.state['handler']=fail_second
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('suspicious','finding'),configure=refinement)
        row=actual_row(config)
        assert primary._require_completion_or_publication(outcome)
        assert row.review_claims[KEY]['accounting_complete'] is False
        assert bundle.client._attempt_reservation_store.pending()
        loaded=journal.load_entries_checked(config.out_dir,fresh=True)
        assert loaded.entries and not loaded.complete
        assert 'ordinary_accounting_incomplete' in loaded.reason
        with pytest.raises(journal.JournalIncomplete,match='ordinary_accounting_incomplete'):
            resume.journal_spend_usd(config.out_dir)
        assert row_admitted(row,out_dir=config.out_dir)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['body','cost_usd','review_result'])
def test_sealed_prior_DATA_mutation_during_real_next_wire_refuses_commit(
        sdk_clients,tmp_path,field):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=bundle.state['handler']; changed=[]
        def mutate_second(request):
            previous(request)
            if len(bundle.state['requests'])==2:
                epoch=publication._epoch(); prior=epoch.next_generation.predecessor.value
                if field=='body': prior.body+=' foreign'
                elif field=='cost_usd': prior.cost_usd+=1
                else: prior.review_result['foreign']='changed sealed DATA'
                changed.append(field)
        bundle.state['handler']=mutate_second
        with pytest.raises((ValueError,RuntimeError)):
            invoke_actual_processor(runtime,config,bundle,
                statuses=('suspicious','finding'),configure=refinement)
        assert changed == [field]
        assert not runtime._assessment_owners.primary_publications
        assert not list((config.out_dir/'ordinary-commits').glob('*.json'))
        assert bundle.client.reported_spend_usd>0


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_postACK_composition_view_does_not_rewrite_signed_semantics(sdk_clients,tmp_path):
    def select(config,shared,gap):gap['from_composition']=True
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,configure=select)
        row=actual_row(config)
        assert outcome.review_result['from_composition'] is True
        assert primary._require_completion_or_publication(outcome)
        assert publication.original_live_acknowledged(outcome,
            primary._require_completion_or_publication(outcome).pending.entry,gap)
        assert row.cost_usd==outcome.cost_usd
        assert len(bundle.state['requests'])==1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_multigeneration_artifact_removed_denies_warm_and_cold(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('suspicious','finding'),configure=refinement)
        row=actual_row(config); commit_id=row.review_claims[KEY]['commit_id']
        (config.out_dir/'ordinary-commits'/f'{commit_id}.json').unlink()
        assert not row_admitted(row,out_dir=config.out_dir)
        loaded=journal.load_entries_checked(config.out_dir,fresh=True)
        assert not loaded.complete and loaded.ordinary_pending==1
        assert journal.reviewed_set(config.out_dir)==set()
        with pytest.raises(journal.JournalIncomplete):resume.journal_spend_usd(config.out_dir)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_haiku_default_two_generation_owner_and_custody(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=40000,provider_kind='anthropic',
            model_name='claude-haiku-4-5-20251001') as (runtime,config,ctx,bundle):
        # Observed selected-source quote35774 exceeds this SUCCESS fixture's
        # former30000 construction bound. Choose explicit40000 BEFORE factory;
        # .12 USD/model16/unit/call governors are unchanged.
        quotes=[]
        previous=bundle.state['handler']
        def observe_actual_haiku_quote(request):
            if previous is not None:
                previous(request)
            pending,=bundle.client._attempt_reservation_store.pending()
            quote=pending['reservation_tokens']
            assert quote==len(request.content)+16 and 0<quote<=40000
            assert 0<=pending['reservation_usd']<=.12
            quotes.append(quote)
        bundle.state['handler']=observe_actual_haiku_quote
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('suspicious','finding'),configure=refinement)
        row=actual_row(config)
        assert len(receipts)==2 and primary._require_completion_or_publication(outcome)
        assert outcome.model=='claude-haiku-4-5-20251001'
        assert bundle.client._attempt_reservation_store.pending()==[]
        custody(config,bundle,row,calls=2,token_cap=40000)
        assert len(quotes)==2


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('remove_parent',[False,True],ids=['retained-concern-correction','revoked-predecessor'])
def test_actual_original_postloop_disposition_and_cold_parent_dependency(
        sdk_clients,tmp_path,remove_parent):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        # No explicit mechanism: exercise ordinary fallback correction, not reasoned retention.
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,status='finding',
            payload_update={'hypothesis': ''})
        first=actual_row(config)
        old_native=primary._require_completion_or_publication(outcome).pending.ticket.native
        before_native=dict(old_native.review_result)
        orch._resolve_gate_demoted(result,config,checklist=config.inventory,available_tools={'joern':False})
        revised=result.outcomes[0]
        assert revised is not outcome and revised.status in ('dark','clean','dormant')
        assert orch._rejournal_final_statuses(result,config)==1
        latest=journal.latest_entry(config.out_dir,'unit.py:caller')
        assert latest.review_claims[KEY]['disposition']=='actual-original-postloop-processing'
        dependency=latest.review_claims[KEY]['predecessor_commit']
        assert dependency['descriptor']['commit_id']==first.review_claims[KEY]['commit_id']
        assert old_native.review_result==before_native and len(bundle.state['requests'])==1
        assert row_admitted(latest,out_dir=config.out_dir)
        assert latest.review_claims[KEY]['new_spend_usd']==0
        assert resume.journal_spend_usd(config.out_dir)==pytest.approx(bundle.client.reported_spend_usd)
        if remove_parent:
            (config.out_dir/'ordinary-commits'/f"{first.review_claims[KEY]['commit_id']}.json").unlink()
            assert not row_admitted(latest,out_dir=config.out_dir)
            loaded=journal.load_entries_checked(config.out_dir,fresh=True)
            assert not loaded.complete and loaded.ordinary_pending>=1
            with pytest.raises(journal.JournalIncomplete):resume.journal_spend_usd(config.out_dir)
        else:
            assert primary._require_completion_or_publication(revised)
            assert journal.load_entries_checked(config.out_dir,fresh=True).complete


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_force_review_failure_restores_committed_prior_DATA_with_current_failed_owner(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        first,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        first_row=actual_row(config)
        reviewed={'unit.py:caller':first}
        previous=bundle.state['handler']
        def timeout_new_review(request):
            previous(request)
            if len(bundle.state['requests'])>1:
                raise httpx.ReadTimeout('controlled replacement failure',request=request)
        bundle.state['handler']=timeout_new_review
        with pytest.raises(Exception):
            invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
        assert len(result.outcomes)==1
        restored=result.outcomes[0]
        assert restored.body==first.body and restored.status==first.status
        assert restored is not first
        completion=primary._require_completion_or_publication(restored)
        assert completion.pending.ticket.failure is not None
        assert completion.pending.ticket.receipt.owner is not receipts[0].owner
        assert completion.pending.ticket.native is not restored
        assert reviewed['unit.py:caller'] is restored
        latest=journal.latest_entry(config.out_dir,'unit.py:caller')
        assert latest.review_claims[KEY]['predecessor_commit']['descriptor']['commit_id']==first_row.review_claims[KEY]['commit_id']
        assert latest.review_claims[KEY]['accounting_complete'] is False
        assert not journal.load_entries_checked(config.out_dir,fresh=True).complete
        assert bundle.client._attempt_reservation_store.pending()
        assert bundle.client.config.max_cost_per_scan==.12


@pytest.mark.fresh_process
@pytest.mark.slow
def test_stale_old_commit_does_not_block_actual_fresh_source_review(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        first,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        target=config.target_path/'unit.py'
        target.write_bytes(target.read_bytes()+b'\n# original controlled new source version\n')
        second,result,gap,new_receipts=invoke_actual_processor(runtime,config,bundle,
            prior_result=result,reviewed_outcomes={'unit.py:caller':first})
        assert len(new_receipts)==1 and len(bundle.state['requests'])==2
        assert new_receipts[0].source.source_identity.sha256!=receipts[0].source.source_identity.sha256
        assert primary._require_completion_or_publication(second)
        latest=journal.latest_entry(config.out_dir,'unit.py:caller')
        assert latest.review_claims[KEY]['predecessor_commit'] is None
        assert latest.review_claims[KEY]['disposition']=='original-single-native-completion'


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('changed',['owner_pass','origin_pass'])
def test_actual_child_issuer_metadata_mutation_refuses_failed_or_successful_rebaseline(
        sdk_clients,tmp_path,changed):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=bundle.state['handler']; observed=[]
        def mutate_issuer(request):
            previous(request)
            if len(bundle.state['requests'])==2:
                receipt=primary._active_primary.get()
                target=receipt.owner if changed=='owner_pass' else receipt.origin
                object.__setattr__(target,'pass_id','foreign-pass-after-original-admission')
                observed.append(changed)
        bundle.state['handler']=mutate_issuer
        with pytest.raises(Exception):
            invoke_actual_processor(runtime,config,bundle,
                statuses=('suspicious','finding'),configure=refinement)
        assert observed==[changed]
        assert not runtime._assessment_owners.primary_publications
        assert not list((config.out_dir/'ordinary-commits').glob('*.json'))
        assert bundle.client.reported_spend_usd>0
