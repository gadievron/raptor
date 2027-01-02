"""Actual prep/fold/import/signed ACK before workqueue; no fabricated candidate."""
from contextlib import contextmanager
from copy import copy
from pathlib import Path
import sys

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, make_original_source_review)
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, committed_snapshot
from core.inventory import save_checklist
from core.json import save_json
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


class _StopBeforeWorkqueue(BaseException):
    """Only this test's post-import actual write_gaps observation boundary."""


def _only_fold_and_import(config):
    config.prefilter=False
    config.triage=False
    config.iris=False
    config.no_binary_oracle=True
    config.library_replay=False
    config.enable_session_context=False
    config.propagate_constraints=False
    config.open_discovery=False
    config.rank_gaps=False
    config.cross_entry='off'
    config.joern_overrides={'enabled':False}
    config.sweep_validate_findings=False
    config.immediate_verify=False
    config.verdict_reuse=True
    config.cross_run_import=True
    config.force=False
    config.resume=False


@contextmanager
def original_fold_runs(sdk_clients,tmp_path):
    seed = tmp_path/'seed'
    seed.mkdir()
    with original_native_case(sdk_clients,seed,token_cap=30000) as old:
        old_runtime,old_config,old_ctx,old_bundle = old
        from core.audit.strategy import strategies_from_item
        selected_strategies = []
        def select_actual_seed_strategies(actual_config, shared, gap):
            # Same maintained producer and item/file/source inputs as the
            # actual gap-fold _current_strategies closure. This configures the
            # real model briefing BEFORE dispatch; no signed row is rewritten.
            selected = sorted(strategies_from_item(gap, 'unit.py',
                target_path=str(actual_config.target_path)))
            assert selected
            gap['strategies'] = selected
            selected_strategies.extend(selected)
        original,_,_,_ = invoke_actual_processor(old_runtime,old_config,old_bundle,
            configure=select_actual_seed_strategies)
        primary._require_completion_or_publication(original)
        prior_rows = journal.load_entries(old_config.out_dir,fresh=True)
        assert len(prior_rows)==1 and committed_snapshot(prior_rows[0],out_dir=old_config.out_dir)
        assert sorted(prior_rows[0].strategies) == selected_strategies
        target = old_config.target_path
        target_bytes = (target/'unit.py').read_bytes()
        old_spend = old_bundle.client.reported_spend_usd
        assert old_spend>0 and len(old_bundle.state['requests'])==1
        origin = old_config.out_dir
    assert old_runtime._closed
    replay = tmp_path/'next'
    replay.mkdir()
    # Actual maintained project-index writer, not a fabricated eligible row.
    assert journal.merge_into_index(replay,origin)>=1
    with original_native_case(sdk_clients,replay,token_cap=30000,existing_target=target) as current:
        runtime,config,ctx,bundle=current
        item={'kind':'function','name':'caller','line_start':3,'line_end':4,'sloc':2}
        save_checklist(config.out_dir,{'target_path':str(target),'files':[
            {'path':'unit.py','language':'python','items':[item]}]})
        save_json(config.out_dir/'context-map.json',{'call_edges':[], 'entry_points':[],
            'sinks':[], 'trust_boundaries':[], 'unchecked_flows':[]})
        _only_fold_and_import(config)
        assert orch._pinned_or_parent_project_dir(config.out_dir)==replay
        yield old,current
        assert old_runtime._closed and (target/'unit.py').read_bytes()==target_bytes
        assert old_bundle.client.reported_spend_usd==old_spend
        assert len(old_bundle.state['requests'])==1


def _actual_prep_through_early_import(config,bundle,monkeypatch,*,tally_fault=None):
    """Original orchestrator/prep/fold/import; stop after actual persisted gaps.

    Incidental optional detector/Joern adapters return their normal empty-data
    contracts (same established prep-fixture seam). None of the source fold,
    eligible candidate, constructor, signed writer, ACK or formatter is mocked.
    """
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    monkeypatch.setattr('core.audit.capabilities._angr_available',lambda:False)
    seen={}
    prep_code=orch._compute_audit_prep.__code__
    previous=sys.getprofile()
    def observe(frame,event,value):
        if previous is not None:
            previous(frame,event,value)
        if frame.f_code is prep_code and event=='return' and type(value)is dict:
            seen['prep']=value
            seen['provisional']=tuple((gap['file'],gap['name'],gap.get('line_start',0))
                for gap in value['gaps'])
    original_tally=orch._tally_outcome
    def actual_tally(result,outcome,**kwargs):
        value=original_tally(result,outcome,**kwargs)
        if tally_fault is not None:
            from core.audit import verdict_reuse
            frame=sys._getframe(1)
            if frame.f_code is verdict_reuse.import_reused_verdicts.__code__:
                tally_fault(frame.f_locals['acknowledged_imports'])
        return value
    if tally_fault is not None:
        monkeypatch.setattr(orch,'_tally_outcome',actual_tally)
    write=orch.write_gaps
    stop=_StopBeforeWorkqueue()
    def observed_write(gaps,out_dir):
        _value=write(gaps,out_dir)
        frame=sys._getframe(1)
        assert frame.f_code is orch._run_audit_body.__code__
        seen['result']=frame.f_locals['result']
        seen['gaps']=tuple((gap['file'],gap['name'],gap.get('line_start',0)) for gap in gaps)
        seen['remaining_candidates']=dict(frame.f_locals['reuse_candidates'])
        raise stop
    monkeypatch.setattr(orch,'write_gaps',observed_write)
    sys.setprofile(observe)
    try:
        with isolated_audit_shutdown(orch),pytest.raises(_StopBeforeWorkqueue) as caught:
            orch.run_orchestrator(config,make_original_source_review(bundle.client))
        assert caught.value is stop
    finally:
        sys.setprofile(previous)
    assert 'unit.py:caller' in seen['prep']['reuse_candidates']
    assert ('unit.py','caller',3) in seen['provisional']
    assert 'unit.py:caller' not in seen['remaining_candidates']
    return seen


def _zero_invoice(bundle):
    assert bundle.state['requests']==[]
    assert bundle.client.reported_spend_usd==0
    assert bundle.client._attempt_reservation_store.known_spend_usd==0
    assert bundle.client._attempt_reservation_store.pending()==[]
    assert bundle.client.pending_usage_reservations==[]
    assert not bundle.client._prepared_resource_reservations
    assert bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.max_tokens_per_scan==30000
    assert bundle.client.config.max_calls_per_scan==8


@pytest.mark.slow
def test_actual_maintained_fold_import_ACK_precedes_gap_suppression_and_tally(
        sdk_clients,tmp_path,monkeypatch):
    with original_fold_runs(sdk_clients,tmp_path) as (old,current):
        runtime,config,ctx,bundle=current
        seen=_actual_prep_through_early_import(config,bundle,monkeypatch)
        result=seen['result']
        assert result.reused_from_prior==1 and result.reviewed==0
        assert result.total_cost_usd==0 and len(result.outcomes)==1
        outcome=result.outcomes[0]
        assert outcome.reused is True and outcome.cost_usd==0
        assert outcome.tokens_in==outcome.tokens_out==0
        assert ('unit.py','caller',3) not in seen['gaps']
        loaded=journal.load_entries_checked(config.out_dir,fresh=True)
        assert loaded.complete and len(loaded.entries)==1
        entry=loaded.entries[0]
        assert committed_snapshot(entry,out_dir=config.out_dir) is not None
        assert entry.line_start==3 and entry.review_claims[KEY]['new_spend_usd']==0
        assert entry.review_claims[KEY]['disposition']=='actual-maintained-fold-import'
        assert entry.review_claims[KEY]['owner_generation']==0
        assert entry.review_claims[KEY]['predecessor_commit']['origin_run']==str(old[1].out_dir)
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(outcome)
        assert not runtime._calls
        _zero_invoice(bundle)


def _chain(reference):
    names=[]
    while reference is not None:
        names.append(reference['descriptor']['disposition'])
        reference=reference['descriptor']['predecessor_commit']
    return names


@pytest.mark.slow
def test_a_finished_review_is_reused_any_number_of_times(sdk_clients,tmp_path,monkeypatch):
    from core.audit import ordinary_verdict_reuse as reuse
    refer=reuse._original_record
    with original_fold_runs(sdk_clients,tmp_path) as (old,current):
        target=old[1].target_path
        monkeypatch.setattr(reuse,'_original_record',lambda reference:reference)
        with monkeypatch.context() as patches:
            _actual_prep_through_early_import(current[1],current[3],patches)
        previous=current[1].out_dir
    chains,sizes=[],[]
    for number in range(2,10):
        if number==4:  # The first records are nested, as older versions wrote them.
            monkeypatch.setattr(reuse,'_original_record',refer)
        replay=tmp_path/f'next-{number}'
        replay.mkdir()
        assert journal.merge_into_index(replay,previous)>=1
        with original_native_case(sdk_clients,replay,token_cap=30000,existing_target=target) as (
                _runtime,config,_ctx,bundle):
            save_checklist(config.out_dir,{'target_path':str(target),'files':[{'path':'unit.py',
                'language':'python','items':[{'kind':'function','name':'caller','line_start':3,
                                              'line_end':4,'sloc':2}]}]})
            save_json(config.out_dir/'context-map.json',{'call_edges':[], 'entry_points':[],
                'sinks':[], 'trust_boundaries':[], 'unchecked_flows':[]})
            _only_fold_and_import(config)
            with monkeypatch.context() as patches:
                seen=_actual_prep_through_early_import(config,bundle,patches)
            assert seen['result'].reused_from_prior==1,number
            assert ('unit.py','caller',3) not in seen['gaps']
            _zero_invoice(bundle)
            entry,=journal.load_entries(config.out_dir,fresh=True)
            assert committed_snapshot(entry,out_dir=config.out_dir) is not None
            assert entry.body.count('[reused: ')==1
            chains.append(_chain(entry.review_claims[KEY]['predecessor_commit']))
            sizes.append(len(repr(entry.review_claims)))
            previous=config.out_dir
    assert [len(chain) for chain in chains]==[2,3,1,1,1,1,1,1]
    assert all(chain[-1]!='actual-maintained-fold-import' for chain in chains)
    assert max(sizes[2:])-min(sizes[2:])<64  # Only the names of the folders differ.


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_import_signed_artifact_failure_keeps_gap_and_earns_no_tally(
        sdk_clients,tmp_path,monkeypatch):
    import core.atomic_fs as atomic
    with original_fold_runs(sdk_clients,tmp_path) as (old,current):
        runtime,config,ctx,bundle=current
        write=atomic.write_bytes_atomically
        failed=[]
        def actual_write(path,data,**kwargs):
            if Path(path).parent.name=='ordinary-commits':
                failed.append(path)
                raise OSError('owned actual import signed artifact write failure')
            return write(path,data,**kwargs)
        monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
        seen=_actual_prep_through_early_import(config,bundle,monkeypatch)
        assert len(failed)==1
        assert ('unit.py','caller',3) in seen['gaps']
        result=seen['result']
        assert result.outcomes==[] and result.reused_from_prior==result.reviewed==0
        assert result.clean==result.suspicious==result.findings==0
        assert result.total_cost_usd==0
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        assert not runtime._calls
        _zero_invoice(bundle)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault',['copy','map_DATA','row','occurrence','foreign_pin'])
def test_actual_import_ACK_return_mutation_cannot_suppress_other_or_current_gap(
        sdk_clients,tmp_path,monkeypatch,fault):
    callbacks=[]
    class ForeignPin:
        def __eq__(self,other):
            callbacks.append('eq')
            return True
        def __hash__(self):
            callbacks.append('hash')
            return 1
    with original_fold_runs(sdk_clients,tmp_path) as (old,current):
        runtime,config,ctx,bundle=current
        changed=[]
        def actual_returned_ACK(acknowledged):
            assert set(acknowledged)=={'unit.py:caller'}
            receipt=acknowledged['unit.py:caller']
            changed.append(receipt)
            if fault=='copy':
                acknowledged['unit.py:caller']=copy(receipt)
            elif fault=='map_DATA':
                acknowledged['unit.py:caller']={'file':'unit.py','function':'caller','line_start':3}
            elif fault=='row':
                object.__setattr__(receipt.entry,'body','changed returned row after actual ACK')
            elif fault=='occurrence':
                object.__setattr__(receipt,'occurrence',('unit.py','other',99))
            else:
                object.__setattr__(receipt,'row_pin',ForeignPin())
        seen=_actual_prep_through_early_import(config,bundle,monkeypatch,tally_fault=actual_returned_ACK)
        assert len(changed)==1 and callbacks==[]
        assert ('unit.py','caller',3) in seen['gaps']
        assert seen['result'].reused_from_prior==1 and len(seen['result'].outcomes)==1
        assert seen['result'].total_cost_usd==0
        _zero_invoice(bundle)
