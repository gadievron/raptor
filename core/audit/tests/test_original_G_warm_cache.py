"""UNRUN real cross-run cache replay; no journal-induced prompt changes hidden."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time
import pytest
from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_publication as publication
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata)
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage.ordinary_commit import KEY,committed_snapshot


def latest_row(config):
    loaded=journal.load_entries_checked(config.out_dir,fresh=True)
    assert loaded.complete and loaded.entries
    return loaded.entries[-1]


_OTHER_NAMES=('setting-added','setting-removed','setting-added-forged','settings-no-object','name-twice')


def _rename_settings(path,damage):
    """Leave the link as another RAPTOR version, or somebody else, would write it."""
    from core.llm import cache_integrity
    link=json.loads(path.read_bytes())
    token=link.pop('integrity')
    settings=link['configuration']
    if damage in ('setting-added','setting-added-forged'):settings['setting_of_another_version']=1
    elif damage=='setting-removed':settings.pop(sorted(settings)[0])
    elif damage=='settings-no-object':link['configuration']=sorted(settings)
    if damage=='setting-added-forged':link['integrity']=token
    else:link=cache_integrity.stamp('ordinary-g-link-'+path.stem,link)
    text=json.dumps(link)
    if damage=='name-twice':
        # The last one counts for the signature, which therefore still fits.
        text='{"version": 2, '+text[1:]
        assert cache_integrity.verify_entry('ordinary-g-link-'+path.stem,json.loads(text))
    path.write_text(text)


@contextmanager
def cross_run_case(sdk_clients,tmp_path,provider='openai',damage=None,**settings):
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
        prior_target=target=config.target_path
        before=(target/'unit.py').read_bytes()
        links=list((Path(bundle.client.config.cache_dir)/'ordinary-g-links').glob('*.json'))
        assert len(links)==1
        retained={'outcome':first,'commit':committed,'row':row,'bundle':bundle,'config':config,
                  'spend':bundle.client.reported_spend_usd,'link':links[0]}
    assert runtime._closed  # Old owners are not revived by the replay.
    if damage=='link-removed':links[0].unlink()
    elif damage=='link-to-another-function':
        from core.llm import cache_integrity
        link=json.loads(links[0].read_bytes())
        link.pop('integrity')
        link['origin_row']['function']='other'
        links[0].write_text(json.dumps(cache_integrity.stamp('ordinary-g-link-'+links[0].stem,link)))
    elif damage in _OTHER_NAMES:_rename_settings(links[0],damage)
    elif damage=='link-byte-change':links[0].write_bytes(links[0].read_bytes()+b'foreign')
    review=retained['config'].out_dir/'ordinary-commits'/(row.review_claims[KEY]['commit_id']+'.json')
    if damage=='artifact-removed':review.unlink()
    elif damage=='run-removed':shutil.rmtree(retained['config'].out_dir)
    elif damage=='artifact-byte-change':
        review.write_bytes(review.read_bytes().replace(b'"version":1',b'"version":2',1))
    elif damage=='artifact-unreadable':review.chmod(0)
    elif damage=='artifact-folder-replaced':
        review.parent.rename(review.parent.with_name('elsewhere'))
        review.parent.symlink_to('not-there')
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
    elif damage=='other-folder':
        target=tmp_path/'second-copy'
        shutil.copytree(prior_target,target)
    replay=tmp_path/'replay'
    replay.mkdir(mode=0o700)
    # Same real source/root, different genuine original lifecycle/output. Its
    # empty journal yields the same semantic prompt; nothing is erased from
    # the original run or injected into its context/cache/key/formatter.
    with original_native_case(sdk_clients,replay,token_cap=token_cap,enable_caching=True,
            provider_kind=provider,model_name=model,existing_target=target,**settings) as current:
        assert (target/'unit.py').read_bytes()==before
        yield retained,current
        assert (target/'unit.py').read_bytes()==before


@pytest.mark.fresh_process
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


@pytest.mark.fresh_process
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
@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('damage,reason',[
    ('artifact-byte-change','stored_answer_altered'),
    ('artifact-unreadable','stored_answer_altered'),
    ('artifact-folder-replaced','stored_answer_altered'),
    ('link-to-another-function','stored_answer_altered'),
    ('setting-added-forged','stored_answer_altered'),
    ('settings-no-object','stored_answer_altered'),
    ('name-twice','stored_answer_altered'),
    ('link-byte-change','stored_answer_altered')])
def test_actual_cache_hit_without_current_typed_parent_never_forces_paid_replay(sdk_clients,tmp_path,damage,reason):
    with cross_run_case(sdk_clients,tmp_path,damage=damage) as (prior,current):
        runtime,config,ctx,bundle=current
        hits=bundle.client.cache_hits
        hits=bundle.client.cache_hits
        with pytest.raises(KnowledgeCallRefused) as refused:invoke_actual_processor(runtime,config,bundle)
        assert refused.value.reason==reason and bundle.client.cache_hits==hits+1
        assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert bundle.client.cache_hits==hits+1
        assert len(prior['bundle'].state['requests'])==1
        assert prior['bundle'].client.reported_spend_usd==prior['spend']
        assert not bundle.client._attempt_reservation_store.pending()
        assert journal.load_entries(config.out_dir,fresh=True)==[]


@pytest.mark.fresh_process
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


@pytest.mark.fresh_process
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


def _link(client):
    links=list((Path(client.config.cache_dir)/'ordinary-g-links').glob('*.json'))
    return links[0] if links else None


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('damage,settings,why',[
    ('link-removed',{},'no finished review'),('artifact-removed',{},'was deleted'),('run-removed',{},'was deleted'),
    ('other-content-with-old-times',{},'other content'),(None,{'checkpoint_io_timeout_s':29.0},'other settings'),
    ('setting-added',{},'other settings'),('setting-removed',{},'other settings')],
    ids=['link-removed','artifact-removed','run-removed','other-content','other-settings','setting-added','setting-removed'])
def test_model_is_asked_again_when_no_finished_review_fits_the_stored_answer(
        sdk_clients,tmp_path,monkeypatch,caplog,damage,settings,why):
    first=tmp_path/'first'
    first.mkdir(mode=0o700)
    with cross_run_case(sdk_clients,first,damage=damage,**settings) as (prior,current):
        runtime,config,ctx,bundle=current
        links_at_answer=[]
        save=type(bundle.client)._save_structured_to_cache
        monkeypatch.setattr(type(bundle.client),'_save_structured_to_cache',
            lambda self,*args:(links_at_answer.append(_link(self)),save(self,*args))[1])
        second,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(second)
        row=latest_row(config)
        said=[record.getMessage() for record in caplog.records if 'asks the model again for' in record.getMessage()]
        assert len(said)==1 and why in said[0]
        # One normal call, booked at its cost. No old link stands beside the new answer.
        assert len(bundle.state['requests'])==1 and bundle.client.cache_hits==0
        assert bundle.client.reported_spend_usd>0
        assert row.review_claims[KEY]['disposition']!='actual-original-authenticated-cache-replay'
        assert not bundle.client._attempt_reservation_store.pending()
        assert links_at_answer==[None] and _link(bundle.client) is not None
        target=config.target_path
    # The new answer has its own link: the next audit does not pay again.
    third=tmp_path/'third'
    third.mkdir(mode=0o700)
    with original_native_case(sdk_clients,third,token_cap=30000,enable_caching=True,
            existing_target=target,**settings) as (runtime,config,ctx,bundle):
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert bundle.state['requests']==[] and bundle.client.cache_hits==1
        assert latest_row(config).review_claims[KEY]['predecessor_commit']['descriptor']==row.review_claims[KEY]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_a_resume_with_more_calls_for_each_function_keeps_the_stored_answers(sdk_clients,tmp_path):
    def more_calls(config):config.unit_model_call_limit=9
    with cross_run_case(sdk_clients,tmp_path,before_runtime_configure=more_calls) as (prior,current):
        runtime,config,ctx,bundle=current
        assert runtime._policy['max_model_calls']==9
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert bundle.state['requests']==[] and bundle.client.cache_hits==1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('speed',['slow','too-slow','end-of-the-audit'])
def test_stored_answer_waits_for_a_slow_machine_and_is_never_used_unchecked(sdk_clients,tmp_path,monkeypatch,speed):
    from core.audit import knowledge_resume_normal as normal,ordinary_warm_cache as warm
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        read,limits=normal.current_live_normal_fingerprint_context,[]
        if speed!='slow':monkeypatch.setattr(warm,'_SETTINGS_SECONDS',0.0)

        def slowly(*args,deadline_monotonic,**kwargs):
            limits.append(deadline_monotonic-time.monotonic())
            if speed=='end-of-the-audit':monkeypatch.setattr(runtime,'deadline',time.monotonic())
            return read(*args,deadline_monotonic=deadline_monotonic,**kwargs)

        monkeypatch.setattr(normal,'current_live_normal_fingerprint_context',slowly)
        if speed=='slow':
            outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
            primary._require_completion_or_publication(outcome)
            assert latest_row(config).review_claims[KEY]['predecessor_commit'] is not None
            assert 100<limits[0]<=120 and 500<limits[-1]<=600  # An answer in use gets longer.
        else:
            with pytest.raises(KnowledgeCallRefused) as refused:invoke_actual_processor(runtime,config,bundle)
            assert refused.value.reason==('deadline' if speed=='end-of-the-audit' else 'stored_answer_not_compared')
            assert journal.load_entries(config.out_dir,fresh=True)==[]
        assert limits and bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert not bundle.client._attempt_reservation_store.pending()


def test_each_review_keeps_its_own_reason_for_a_failed_record(tmp_path,monkeypatch):
    """One review runs out of time while another one, on the next worker, cannot be written."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from core.audit import ordinary_warm_cache as warm
    from core.audit.collector import Collector
    from core.audit.orchestrator import ReviewOutcome
    together=Barrier(2)

    def fails(_out_dir,_entry,outcome,*_rest):
        together.wait(30)
        raise warm._SettingsNotRead('slow') if outcome.function=='slow' else OSError(28,'No space left on device')

    monkeypatch.setattr(publication,'append_original_ordinary_publication',fails)
    collector=Collector(out_dir=tmp_path,target_path=tmp_path)

    def record(function):
        warm.take_recording_too_slow()
        outcome=ReviewOutcome(file='unit.py',function=function,status='clean',body='')
        row=collector.submit(outcome,{'file':'unit.py','name':function,'line_start':1,'line_end':2})
        together.wait(30)
        return row,warm.take_recording_too_slow()

    with ThreadPoolExecutor(2) as workers:
        for order in (('slow','full'),('full','slow'),('slow','full')):
            assert list(workers.map(record,order))==[(None,function=='slow') for function in order]


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('ending',[False,True])
def test_a_machine_that_gets_slow_later_is_named_as_the_reason(sdk_clients,tmp_path,monkeypatch,ending):
    """The answer is compared again while its review is recorded.

    If only the time of the audit ends, a review whose answer is in use already is still saved.
    """
    from core.audit import knowledge_resume_normal as normal,ordinary_warm_cache as warm
    from core.audit.orchestrator import _classify_error
    from core.coverage.ordinary_commit import row_admitted
    read,limits=normal.current_live_normal_fingerprint_context,('_SETTINGS_SECONDS','_ACCEPTED_SECONDS')
    seconds=[getattr(warm,limit) for limit in limits]
    # Refused, proposed, while the review is written, after it is written.
    for in_time in (1,4,8,12,15):
        folder=tmp_path/str(in_time)
        folder.mkdir(mode=0o700)
        shutil.rmtree(tmp_path/'unused-cache',ignore_errors=True)  # The answers of the last round.
        with cross_run_case(sdk_clients,folder) as (prior,current):
            runtime,config,ctx,bundle=current
            compared=[]

            def slow_later(*args,**kwargs):
                compared.append(True)
                if len(compared)>in_time and ending:monkeypatch.setattr(runtime,'deadline',time.monotonic())
                value=read(*args,**kwargs)
                if len(compared)==in_time and not ending:
                    for limit in limits:monkeypatch.setattr(warm,limit,0.0)
                return value

            monkeypatch.setattr(normal,'current_live_normal_fingerprint_context',slow_later)
            try:reason=invoke_actual_processor(runtime,config,bundle)[0].error_class
            except KnowledgeCallRefused as refused:reason=refused.reason
            except Exception as error:reason=_classify_error(error,config)
            monkeypatch.setattr(normal,'current_live_normal_fingerprint_context',read)
            for limit,value in zip(limits,seconds):monkeypatch.setattr(warm,limit,value)
            assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
            assert len(compared)>in_time
            assert reason==('' if ending else 'stored_answer_not_compared')
            recorded=[row_admitted(row,out_dir=config.out_dir)
                for row in journal.load_entries(config.out_dir,fresh=True)]
            assert recorded==([True] if in_time==15 or ending else [])  # A written review stays valid.


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('change,recorded',[
    ('link-renewed',True),('link-removed',True),('link-altered',False),('review-altered',False)])
def test_an_accepted_answer_outlives_only_a_link_of_another_audit(sdk_clients,tmp_path,change,recorded):
    from core.audit import ordinary_warm_cache as warm
    from core.coverage.ordinary_commit import row_admitted
    from core.llm import cache_integrity
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        path,changed=_link(bundle.client),[]

        def another_audit():
            link=json.loads(path.read_bytes())
            if change=='link-altered':path.write_bytes(path.read_bytes()+b'foreign')
            elif change=='link-renewed':
                link.pop('integrity')
                link['source_version']=[number+1 for number in link['source_version']]
                path.write_text(json.dumps(cache_integrity.stamp('ordinary-g-link-'+path.stem,link)))
            else:path.unlink()
            if change=='review-altered':
                commit=link['origin_row']['review_claims'][KEY]['commit_id']
                review=Path(link['origin_run'])/'ordinary-commits'/(commit+'.json')
                review.write_bytes(review.read_bytes().replace(b'"version":1',b'"version":2',1))

        previous=sys.getprofile()
        def observe(frame,event,arg):
            if previous is not None:previous(frame,event,arg)
            if event=='return' and frame.f_code is warm.original_cached_structured_return.__code__ and not changed:
                changed.append(True)
                another_audit()
        sys.setprofile(observe)
        refusal=None
        try:outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        except KnowledgeCallRefused as refused:refusal=refused.reason
        finally:sys.setprofile(previous)
        assert changed and bundle.state['requests']==[]
        assert refusal==(None if recorded else 'ordinary_G_processed_source_or_native_lineage_changed')
        rows=[row for row in journal.load_entries(config.out_dir,fresh=True)
              if row_admitted(row,out_dir=config.out_dir)]
        assert bool(rows) is recorded
        if recorded:primary._require_completion_or_publication(outcome)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_a_reused_answer_is_recorded_without_a_warning(sdk_clients,tmp_path,monkeypatch):
    from core.audit import orchestrator
    from core.audit.prepared_claim_pipeline import PreparedClaimPipeline
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        config.prepared_claim_pipeline=PreparedClaimPipeline(config.target_path,config.out_dir)
        warnings=[]
        monkeypatch.setattr(orchestrator.logger,'warning',lambda text,*_args,**_kwargs:warnings.append(text))
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert not [text for text in warnings if 'claims' in text]
        assert bundle.state['requests']==[] and latest_row(config).verdict==prior['row'].verdict
        assert config.prepared_claim_pipeline._source_claim_publications==[]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_model_is_not_asked_twice_in_one_audit(sdk_clients,tmp_path,monkeypatch):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,enable_caching=True) as (runtime,config,ctx,bundle):
        # A second review usually tells of the first one. Here both ask the same.
        monkeypatch.setattr(type(bundle.client),'_get_structured_cache_key',lambda *_args,**_kwargs:'a'*64)
        invoke_actual_processor(runtime,config,bundle)
        assert len(bundle.state['requests'])==1
        _link(bundle.client).unlink()
        with pytest.raises(KnowledgeCallRefused) as refused:invoke_actual_processor(runtime,config,bundle)
        assert refused.value.reason=='stored_answer_unfinished'
        assert len(bundle.state['requests'])==1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_copies_of_a_project_keep_their_own_answers(sdk_clients,tmp_path):
    asked=[]
    with cross_run_case(sdk_clients,tmp_path,damage='other-folder') as (prior,current):
        runtime,config,ctx,bundle=current
        copy=config.target_path
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert len(bundle.state['requests'])==1 and bundle.client.cache_hits==0
    for number,target in enumerate((prior['config'].target_path,copy)):
        # Each folder still finds its own answer, whatever the other one did.
        again=tmp_path/f'again{number}'
        again.mkdir(mode=0o700)
        with original_native_case(sdk_clients,again,token_cap=30000,enable_caching=True,
                existing_target=target) as (runtime,config,ctx,bundle):
            outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
            primary._require_completion_or_publication(outcome)
            asked.append((len(bundle.state['requests']),bundle.client.cache_hits))
    assert asked==[(0,1),(0,1)]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_answer_and_link_of_an_audit_that_finished_first_are_kept(sdk_clients,tmp_path,monkeypatch):
    from core.audit import ordinary_warm_cache as warm
    with cross_run_case(sdk_clients,tmp_path) as (prior,current):
        runtime,config,ctx,bundle=current
        link=_link(bundle.client)
        written=link.read_bytes()
        link.unlink()
        answer=link.parent.parent/f'structured-{link.name}'
        stored=answer.read_bytes()
        read,moments=warm._link_bytes,[]

        def other_audit_finishes(root,key):
            # Between the question of this audit and the storing of its answer.
            if bundle.state['requests'] and not moments:
                link.write_bytes(written)
                link.chmod(0o600)
                moments.append(key)
            return read(root,key)

        monkeypatch.setattr(warm,'_link_bytes',other_audit_finishes)
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert len(bundle.state['requests'])==1 and moments
        assert answer.read_bytes()==stored
        # Both audits got the same words here, so the link may lead to either review.
        kept=json.loads(link.read_bytes())
        assert kept['cache_payload_sha256']==json.loads(written)['cache_payload_sha256']
        # It names the function, its line, the file with its content, and the settings.
        assert (kept['file'],kept['source_sha256'])==(
            'unit.py',hashlib.sha256((config.target_path/'unit.py').read_bytes()).hexdigest())
        assert [kept['origin_row'][name] for name in ('file','function','line_start')]==['unit.py','caller',3]
        assert kept['configuration']==json.loads(written)['configuration']


@pytest.mark.fresh_process
@pytest.mark.slow
def test_each_audit_asks_once_and_says_so_while_no_link_can_be_written(sdk_clients,tmp_path,monkeypatch,caplog):
    """A machine too slow for the link pays one question in each new audit, not more."""
    from core.audit import ordinary_warm_cache as warm

    def too_slow(_receipt,_accepted=False):raise ValueError('resume_fingerprint_deadline')

    target=None
    for name in ('one','two'):
        folder=tmp_path/name
        folder.mkdir(mode=0o700)
        caplog.clear()
        with original_native_case(sdk_clients,folder,token_cap=30000,enable_caching=True,
                existing_target=target) as (runtime,config,ctx,bundle), monkeypatch.context() as patch:
            patch.setattr(warm,'_configuration',too_slow)
            outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
            primary._require_completion_or_publication(outcome)
            assert len(bundle.state['requests'])==1 and _link(bundle.client) is None
            told=[row.getMessage() for row in caplog.records if 'could not be kept' in row.getMessage()]
            assert len(told)==1 and 'a time limit passed first' in told[0]
            warm.say_answer_not_kept(bundle.client,'again')
            assert sum('could not be kept' in row.getMessage() for row in caplog.records)==1
            target=config.target_path


@pytest.mark.fresh_process
@pytest.mark.slow
def test_link_is_not_written_beside_the_answer_of_another_audit(sdk_clients,tmp_path,monkeypatch):
    from core.audit import ordinary_warm_cache as warm
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,enable_caching=True) as (runtime,config,ctx,bundle):
        turn=warm._link_turn

        @contextmanager
        def other_audit_stores(root):
            # The first turn stores the answer, the second one writes its link.
            turns.append(root)
            if len(turns)==2:
                key=next(iter(warm._ANSWERED[bundle.client]))[0]
                payload=warm._cache_payload(bundle.client,key)[1]
                from core.json import save_json
                from core.llm import cache_integrity
                name=f'structured-{key}'
                body={k:v for k,v in payload.items() if k!='integrity'}
                save_json(root/f'{name}.json',cache_integrity.stamp(name,{**body,'raw':'another answer'}),mode=0o600)
            with turn(root) as held:yield held

        turns=[]
        monkeypatch.setattr(warm,'_link_turn',other_audit_stores)
        outcome,_,_,_=invoke_actual_processor(runtime,config,bundle)
        primary._require_completion_or_publication(outcome)
        assert len(turns)==2 and _link(bundle.client) is None


def test_other_questions_keep_their_shared_stored_answers(sdk_clients,tmp_path):
    bundle=sdk_clients(run_dir=tmp_path/'run',enable_caching=True)
    schema={'type':'object','properties':{'status':{'type':'string'}},'required':['status']}
    key=bundle.client._get_structured_cache_key('Same question.',None,bundle.client.config.primary_model.model_name,
        schema,{},model_config=bundle.client.config.primary_model)
    from core.audit import ordinary_warm_cache as warm
    assert warm._review_receipt() is None
    bundle.client._save_structured_to_cache(key,warm._StructuredResponse(result={'status':'clean'},raw='{}',
        cost=0.1,tokens_used=1,model='m',provider='openai',duration=0.0))
    found=bundle.client.generate_structured('Same question.',schema)
    assert found.cached is True and bundle.state['requests']==[]
    assert _link(bundle.client) is None
