"""Actual warm first pass plus genuinely dispatched original later generations."""
from copy import deepcopy

import pytest
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit.tests.test_original_G_warm_cache import cross_run_case,latest_row
from core.audit.tests.test_original_G_default_generations import clean_check
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata)
from core.coverage.ordinary_commit import KEY,committed_snapshot
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _hybrid_accounting(prior,current,outcome,*,fresh_calls):
    runtime,config,ctx,bundle=current
    row=latest_row(config)
    descriptor=row.review_claims[KEY]
    completion=primary._require_completion_or_publication(outcome)
    assert committed_snapshot(row,out_dir=config.out_dir) is not None
    assert completion is not prior['commit']
    assert descriptor['accounting_complete'] is True
    assert row.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert outcome.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
    assert descriptor['new_spend_usd']==pytest.approx(bundle.client.reported_spend_usd)
    assert bundle.client.reported_spend_usd>0
    assert len(bundle.state['requests'])==fresh_calls
    assert outcome.tokens_in==outcome.tokens_out==3*fresh_calls
    contributors=descriptor['contributors']
    past=[item for item in contributors if item['kind']=='actual-authenticated-past-native-cache']
    fresh=[item for item in contributors if item['kind']=='actual-native-review-generation']
    assert len(past)==1 and len(fresh)==fresh_calls
    assert past[0]['reported_attempts']==[] and past[0]['unknown_holds']==[]
    assert past[0]['parent_commit']['descriptor']==prior['row'].review_claims[KEY]
    assert past[0]['prior_contributors']==prior['row'].review_claims[KEY]['contributors']
    attempts=[item for contributor in fresh for item in contributor['reported_attempts']]
    assert len(attempts)==fresh_calls and len({item['attempt_id'] for item in attempts})==fresh_calls
    assert sum(item['cost_usd'] for item in attempts)==pytest.approx(descriptor['new_spend_usd'])
    assert all(item['unknown_holds']==[] for item in contributors)
    store=bundle.client._attempt_reservation_store
    assert store.known_spend_usd==pytest.approx(descriptor['new_spend_usd'])
    assert store.pending()==[] and bundle.client.pending_usage_reservations==[]
    assert not bundle.client._prepared_resource_reservations and not runtime._unknown_calls
    assert runtime._calls[('unit.py','caller',3)]==fresh_calls+1
    assert bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_tokens_per_scan==30000
    assert bundle.client.config.primary_model.max_tokens==16
    assert bundle.client.config.max_calls_per_scan==8
    assert len(prior['bundle'].state['requests'])==prior.get('calls',1)
    assert prior['bundle'].client.reported_spend_usd==prior['spend']
    return completion,row


@pytest.mark.slow
@pytest.mark.parametrize('second',['clean','finding'],ids=['retained-past','fresh-rescue'])
def test_actual_warm_first_then_original_fresh_clean_check_keeps_both_contributors(
        sdk_clients,tmp_path,monkeypatch,second):
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        original_parent=deepcopy(prior['row'].review_claims[KEY])
        hits=bundle.client.cache_hits
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=(second,),configure=clean_check(monkeypatch))
        assert bundle.client.cache_hits==hits+1
        assert len(receipts)==1 and result.clean_checks==1
        assert result.clean_check_rescues==int(second!='clean')
        completion,row=_hybrid_accounting(prior,current,outcome,fresh_calls=1)
        assert result.outcomes==[outcome] and result.reviewed==1
        assert prior['row'].review_claims[KEY]==original_parent
        if second=='clean':
            # The original retained-clean producer explicitly installs the
            # projection on the REAL fresh successor. The earlier cached pass
            # stays sealed as a past contributor; it is not relabelled fresh.
            ticket=completion.pending.ticket
            assert ticket.past is None and ticket.receipt is receipts[0]
            projection=ticket.generation_projection
            assert projection is not None
            predecessor=projection.generation.predecessor.ticket
            assert predecessor.past is not None
            assert predecessor.receipt is not receipts[0]
            ack=publication.capture_original_flow_member_ack(runtime,config,('unit.py','caller',3))
            assert ack.ticket is ticket and ack.owner is receipts[0].owner
            assert ack.outcome is outcome
            assert publication.original_flow_member_ack_current(ack)
        else:
            # Any fresh lineage is from THIS real accepted SDK child, never
            # from the sealed zero-invoice contributor's past model return.
            assert completion.pending.ticket.past is None
            assert completion.pending.ticket.receipt is receipts[0]
            assert row.review_claims[KEY]['new_spend_usd']>0


@pytest.mark.slow
def test_actual_warm_clean_check_then_original_refinement_seals_three_generations(
        sdk_clients,tmp_path,monkeypatch):
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        original_parent=deepcopy(prior['row'].review_claims[KEY])
        choose_clean_check=clean_check(monkeypatch)
        def choose(config,shared,gap):
            choose_clean_check(config,shared,gap)
            config.max_refinements=1
        hits=bundle.client.cache_hits
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('finding','clean'),configure=choose)
        assert bundle.client.cache_hits==hits+1
        assert result.clean_checks==result.clean_check_rescues==result.refinement_rounds==1
        assert len(receipts)==2 and receipts[0].owner is not receipts[1].owner
        assert receipts[1].owner.generation>receipts[0].owner.generation
        completion,row=_hybrid_accounting(prior,current,outcome,fresh_calls=2)
        assert result.outcomes==[outcome] and result.reviewed==1
        assert prior['row'].review_claims[KEY]==original_parent
        assert completion.pending.ticket.generation_projection is not None


@pytest.mark.slow
def test_actual_oldest_eviction_yields_fresh_first_then_authenticated_warm_child(
        sdk_clients,tmp_path,monkeypatch):
    """Use supported cache housekeeping, not a substituted key or response.

    The seed's third genuine annotated review naturally adds a third key and
    evicts its oldest first-pass entry under cap2. The later-generation entry
    remains untouched. The next client's cap0 is selected BEFORE construction;
    saving its new fresh first pass cannot evict that retained child entry.
    """
    import json
    from core.audit.tests.test_original_ordinary_source_producer import original_native_case
    from core.llm.tests import test_prepared_attempt_reservation as fixture
    original_config=fixture.LLMConfig
    configs=[]
    cache=tmp_path/'actual-evicting-cache'
    def select_factory_cache(**kwargs):
        kwargs['enable_caching']=True
        kwargs['cache_dir']=cache
        kwargs['cache_max_entries']=2 if not configs else 0
        value=original_config(**kwargs)
        configs.append(value)
        return value
    monkeypatch.setattr(fixture,'LLMConfig',select_factory_cache)
    seed=tmp_path/'seed'
    seed.mkdir()
    choose=clean_check(monkeypatch)
    with original_native_case(sdk_clients,seed,token_cap=30000,enable_caching=True) as seeded:
        old_runtime,old_config,old_ctx,old_bundle=seeded
        parent,_,_,_=invoke_actual_processor(old_runtime,old_config,old_bundle,
            statuses=('clean','finding'),configure=choose)
        parent_commit=primary._require_completion_or_publication(parent)
        parent_row=latest_row(old_config)
        assert old_bundle.client.config.cache_max_entries==2
        assert len(old_bundle.state['requests'])==2
        slots=list(cache.glob('structured-*.json'))
        assert len(slots)==2
        initial=next(path for path in slots if json.loads(path.read_bytes())['result']['status']=='clean')
        child=next(path for path in slots if json.loads(path.read_bytes())['result']['status']=='finding')
        child_bytes=child.read_bytes()
        # Actual maintained context producer reads this run's real prior
        # annotation, so this is naturally a DIFFERENT legitimate cache key.
        third,_,_,_=invoke_actual_processor(old_runtime,old_config,old_bundle)
        primary._require_completion_or_publication(third)
        assert len(old_bundle.state['requests'])==3
        assert not initial.exists() and child.read_bytes()==child_bytes
        assert len(list(cache.glob('structured-*.json')))==2
        target=old_config.target_path
        original_source=(target/'unit.py').read_bytes()
        prior={'bundle':old_bundle,'spend':old_bundle.client.reported_spend_usd,
               'row':parent_row,'commit':parent_commit,'calls':3}
    assert old_runtime._closed
    replay=tmp_path/'replay'
    replay.mkdir()
    with original_native_case(sdk_clients,replay,token_cap=30000,enable_caching=True,
            existing_target=target) as current:
        runtime,config,ctx,bundle=current
        assert bundle.client.config.cache_max_entries==0
        hits=bundle.client.cache_hits
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('clean',),configure=choose)
        assert bundle.client.cache_hits==hits+1
        assert len(receipts)==1 and result.clean_checks==result.clean_check_rescues==1
        completion,row=_hybrid_accounting(prior,current,outcome,fresh_calls=1)
        assert completion.pending.ticket.past is not None
        with pytest.raises(ValueError):
            publication.capture_original_flow_member_ack(runtime,config,('unit.py','caller',3))
        assert result.outcomes==[outcome] and result.reviewed==1
        assert child.read_bytes()==child_bytes
        assert (target/'unit.py').read_bytes()==original_source


@pytest.mark.slow
def test_actual_warm_prior_then_timed_out_fresh_child_keeps_unknown_invoice_floor(
        sdk_clients,tmp_path,monkeypatch):
    import httpx
    from core.audit import resume
    from core.coverage import journal
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        original_parent=deepcopy(prior['row'].review_claims[KEY])
        previous=bundle.state['handler']
        def actual_timeout(request):
            previous(request)
            raise httpx.ReadTimeout('owned original fresh child timeout',request=request)
        bundle.state['handler']=actual_timeout
        hits=bundle.client.cache_hits
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
            statuses=('finding',),configure=clean_check(monkeypatch))
        assert bundle.client.cache_hits==hits+1
        assert len(bundle.state['requests'])==1
        initial_checked=journal.load_entries_checked(config.out_dir,fresh=True)
        assert not initial_checked.complete and len(initial_checked.entries)==1
        row=initial_checked.entries[0]
        completion=primary._require_completion_or_publication(outcome)
        assert completion.pending.ticket.failure is not None
        assert completion.pending.ticket.past is not None
        descriptor=row.review_claims[KEY]
        assert descriptor['accounting_complete'] is False
        pending=bundle.client._attempt_reservation_store.pending()
        assert pending and sum(item['reservation_usd'] for item in pending)>0
        assert runtime._calls[('unit.py','caller',3)]>=2
        # The actual observer/WAL knows the accepted call count. Its USD
        # invoice is independently UNKNOWN and remains fully reserved.
        from core.audit.knowledge_resume_runtime_hooks import original_controller
        floor=original_controller(runtime).state.floor(('unit.py','caller',3))
        assert floor['calls']>=2
        unknown=[hold for contributor in descriptor['contributors']
                 for hold in contributor['unknown_holds']]
        assert len(unknown)==len(pending)
        assert {hold['attempt_id']:(hold['reservation_usd'],hold['reservation_tokens'])
                for hold in unknown} == {
            hold['attempt_id']:(hold['reservation_usd'],hold['reservation_tokens'])
            for hold in pending}
        assert all(hold['reservation_tokens']>0 for hold in pending)
        # Zero REPORTED new usage is not zero billed usage; pending holds
        # above and incomplete journal/resume refusal below must survive.
        assert bundle.client._attempt_reservation_store.known_spend_usd==0
        assert bundle.client.reported_spend_usd==0
        assert any(item['unknown_holds'] for item in descriptor['contributors'])
        assert any(item['kind']=='actual-authenticated-past-native-cache'
                   for item in descriptor['contributors'])
        checked=journal.load_entries_checked(config.out_dir,fresh=True)
        assert checked.entries and not checked.complete
        assert 'ordinary_accounting_incomplete' in checked.reason
        with pytest.raises(journal.JournalIncomplete,match='ordinary_accounting_incomplete'):
            resume.journal_spend_usd(config.out_dir)
        with pytest.raises(ValueError):
            publication.capture_original_flow_member_ack(runtime,config,('unit.py','caller',3))
        assert prior['row'].review_claims[KEY]==original_parent
        assert prior['bundle'].client.reported_spend_usd==prior['spend']
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client.config.primary_model.max_tokens==16
        assert bundle.client.config.max_calls_per_scan==8
