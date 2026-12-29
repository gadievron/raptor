"""UNRUN real cross-run cache replay; no journal-induced prompt changes hidden."""
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import pytest
from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_publication as publication
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage.ordinary_commit import KEY,committed_snapshot


def latest_row(config):
    loaded=journal.load_entries_checked(config.out_dir,fresh=True)
    assert loaded.complete and loaded.entries
    return loaded.entries[-1]


@contextmanager
def cross_run_case(sdk_clients,tmp_path,provider='openai',damage=None):
    model='claude-haiku-4-5-20251001' if provider=='anthropic' else None
    token_cap=40000 if provider=='anthropic' else 30000
    # Actual Haiku quote35774 also occurs in the qualified two-generation
    # control; choose its explicit bound BEFORE either factory. Dollar/model/
    # call governors stay .12/16/8, and the shared helper default is unchanged.
    seed=tmp_path/'seed'
    seed.mkdir(mode=0o700)
    with original_native_case(sdk_clients,seed,token_cap=token_cap,enable_caching=True,
            provider_kind=provider,model_name=model) as (runtime,config,ctx,bundle):
        first,_,_,_=invoke_actual_processor(runtime,config,bundle)
        committed=primary._require_completion_or_publication(first)
        row=latest_row(config)
        assert len(bundle.state['requests'])==1 and bundle.client.reported_spend_usd>0
        target=config.target_path
        before=(target/'unit.py').read_bytes()
        links=list((Path(bundle.client.config.cache_dir)/'ordinary-g-links').glob('*.json'))
        assert len(links)==1
        retained={'outcome':first,'commit':committed,'row':row,'bundle':bundle,'config':config,
                  'spend':bundle.client.reported_spend_usd,'link':links[0]}
    assert runtime._closed  # Old owners are not revived by the replay.
    if damage=='link-removed':links[0].unlink()
    elif damage=='link-byte-change':links[0].write_bytes(links[0].read_bytes()+b'foreign')
    elif damage=='artifact-removed':
        (retained['config'].out_dir/'ordinary-commits'/
            (row.review_claims[KEY]['commit_id']+'.json')).unlink()
    if damage=='source-saved-again':
        # The same bytes in a new file, as an editor or a checkout leaves them.
        copy=target/'unit.new'
        copy.write_bytes(before)
        copy.replace(target/'unit.py')
    elif damage=='other-content-with-old-times':
        unit=target/'unit.py'
        old=unit.stat()
        before+=b'# another line\n'
        unit.write_bytes(before)
        os.utime(unit,ns=(old.st_atime_ns,old.st_mtime_ns))
    replay=tmp_path/'replay'
    replay.mkdir(mode=0o700)
    # Same real source/root, different genuine original lifecycle/output. Its
    # empty journal yields the same semantic prompt; nothing is erased from
    # the original run or injected into its context/cache/key/formatter.
    with original_native_case(sdk_clients,replay,token_cap=token_cap,enable_caching=True,
            provider_kind=provider,model_name=model,existing_target=target) as current:
        assert (target/'unit.py').read_bytes()==before
        yield retained,current
        assert (target/'unit.py').read_bytes()==before


@pytest.mark.slow
@pytest.mark.parametrize('provider',['openai','anthropic'])
def test_actual_sdk_cache_hit_is_past_DATA_with_zero_new_invoice(sdk_clients,tmp_path,provider):
    with cross_run_case(sdk_clients,tmp_path,provider) as (prior,current):
        runtime,config,ctx,bundle=current
        hits=bundle.client.cache_hits
        second,_,_,_=invoke_actual_processor(runtime,config,bundle)
        commit=primary._require_completion_or_publication(second)
        row=latest_row(config)
        assert commit is not prior['commit']
        assert bundle.client.cache_hits==hits+1 and bundle.state['requests']==[]
        assert len(prior['bundle'].state['requests'])==1
        assert prior['bundle'].client.reported_spend_usd==prior['spend']
        assert bundle.client.reported_spend_usd==0
        assert not bundle.client._attempt_reservation_store.pending()
        assert second.cost_usd==second.tokens_in==second.tokens_out==0
        assert row.review_claims[KEY]['new_spend_usd']==0
        assert row.review_claims[KEY]['disposition']=='actual-original-authenticated-cache-replay'
        assert row.review_claims[KEY]['predecessor_commit']['descriptor']==prior['row'].review_claims[KEY]
        assert commit.pending.ticket.past is not None
        with pytest.raises(ValueError,match='flow_original_native_member_ack_unavailable'):
            publication.capture_original_flow_member_ack(runtime,config,('unit.py','caller',3))
        assert committed_snapshot(row,out_dir=config.out_dir) is not None
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==(40000 if provider=='anthropic' else 30000)
        assert bundle.client.config.primary_model.max_tokens==16


@pytest.mark.slow
def test_answer_is_still_accepted_after_the_source_was_saved_without_changes(sdk_clients,tmp_path):
    with cross_run_case(sdk_clients,tmp_path,damage='source-saved-again') as (prior,current):
        runtime,config,ctx,bundle=current
        second,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(second)
        row=latest_row(config)
        assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert row.review_claims[KEY]['predecessor_commit']['descriptor']==prior['row'].review_claims[KEY]
        assert committed_snapshot(row,out_dir=config.out_dir) is not None


# Two genuine client lifecycles plus durable cache/journal I/O belong in
# the slow tier; keep the default-tier wall-clock budget unchanged.
@pytest.mark.slow
@pytest.mark.parametrize('damage',['link-removed','artifact-removed','link-byte-change','other-content-with-old-times'])
def test_actual_cache_hit_without_current_typed_parent_never_forces_paid_replay(sdk_clients,tmp_path,damage):
    with cross_run_case(sdk_clients,tmp_path,damage=damage) as (prior,current):
        runtime,config,ctx,bundle=current
        hits=bundle.client.cache_hits
        with pytest.raises(Exception):invoke_actual_processor(runtime,config,bundle)
        assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert bundle.client.cache_hits==hits+1
        assert len(prior['bundle'].state['requests'])==1
        assert prior['bundle'].client.reported_spend_usd==prior['spend']
        assert not bundle.client._attempt_reservation_store.pending()
        assert journal.load_entries(config.out_dir,fresh=True)==[]


@pytest.mark.slow
@pytest.mark.parametrize('field,value',[('body','foreign source callback body'),('status','finding')])
def test_actual_warm_annotation_physical_callback_cannot_rebaseline_model_DATA(sdk_clients,tmp_path,monkeypatch,field,value):
    from core.audit import ordinary_warm_cache as warm,refutation_source
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        actual=refutation_source.capture_source_identity
        changed=[]
        def physical(*args,**kwargs):
            identity=actual(*args,**kwargs)
            frame=sys._getframe(1)
            if frame.f_code is warm._capture_current.__code__:
                parent=frame.f_back
                if parent is not None and parent.f_code is warm.finish_original_warm_annotation.__code__:
                    outcome=parent.f_locals['outcome'];setattr(outcome,field,value);changed.append(outcome)
            return identity
        monkeypatch.setattr(refutation_source,'capture_source_identity',physical)
        with pytest.raises(Exception):invoke_actual_processor(runtime,config,bundle)
        assert changed and bundle.state['requests']==[]
        assert prior['commit'].pending.ticket.native is not changed[-1]
        assert committed_snapshot(prior['row'],out_dir=prior['config'].out_dir)is not None
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.slow
def test_actual_warm_constructor_refuses_body_normalizer_epoch_change_after_normalized(sdk_clients,tmp_path,monkeypatch):
    from core.audit import ordinary_warm_cache as warm,evidence_grade
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        actual_body=evidence_grade.defang_model_body;changed=[]
        def foreign_body(value):return 'foreign normalization'
        previous=sys.getprofile()
        def observe(frame,event,arg):
            if previous is not None:previous(frame,event,arg)
            if event=='return' and frame.f_code is warm.original_warm_normalized.__code__ and not changed:
                monkeypatch.setattr(actual_body,'__code__',foreign_body.__code__);changed.append(True)
        sys.setprofile(observe)
        try:
            with pytest.raises(Exception):invoke_actual_processor(runtime,config,bundle)
        finally:sys.setprofile(previous)
        assert changed and bundle.state['requests']==[]
        assert not bundle.client._attempt_reservation_store.pending()
