"""UNRUN actual original force replacement: two old plus two fresh SDK calls."""
from dataclasses import replace
import sys
import threading

import pytest
from core.audit import orchestrator as orch, original_panel_handoff as panel
from core.audit import ordinary_primary_publication as g, ordinary_generation_transition as generations
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_same_model_panel_sdk import MODEL,select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor,closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.coverage.ordinary_commit import descriptor,row_admitted
from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',[None,'stale-owner','copied-prior','copied-member',
    'source-before','unknown-new','lost-ACK','protected','paid-material','occurrence-foreign',
    'restoration-reused-foreign','restoration-cost-foreign','projection-values-after-check'])
def test_actual_current_panel_force_replacement_preserves_canonical_custody(
        sdk_clients,tmp_path,monkeypatch,fault):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        transport=bundle.state['handler']
        reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,first_receipts=invoke_actual_processor(
                runtime,config,bundle,reviewed_outcomes=reviewed)
            first_receipts=tuple(first_receipts)
            first=g.require_original_completion_or_publication(prior)
            assert first is not None and len(first_receipts)==2
            assert result.outcomes==[prior] and result.reviewed==result.clean==1
            first_material=g._material(prior)
            initial_rows=journal.require_complete_entries(config.out_dir)
            assert len(initial_rows)==1 and row_admitted(initial_rows[0],out_dir=config.out_dir)
            first_descriptor=descriptor(initial_rows[0])
            first_cost=bundle.client.reported_spend_usd
            assert all(receipt.unit_lease.closed.is_set() for receipt in first_receipts)
            assert bundle.client._attempt_reservation_store.pending()==[]
            # This only resets the fixture transport observer. The actual
            # original same-model factories, client key lock and source do not
            # change, nor any current/receipt/SDK/accounting predicate.
            bundle.state['handler']=transport
            marker=LLMBudgetExceededError('owned original forced panel stop')
            observed=[]
            if fault=='stale-owner':runtime._assessment_owners.close()
            if fault=='unknown-new':bundle.state['usage']='missing'
            copied=None
            if fault=='copied-prior':
                copied=replace(prior)
                assert g._ticket(copied) is None
                with result._lock:result.outcomes[:]=[copied]
                reviewed['unit.py:caller']=copied
            previous_profile=sys.getprofile()
            previous_thread_profile=threading.getprofile()
            foreign_callbacks=[]
            class ForeignOccurrence:
                def __eq__(self,other):
                    foreign_callbacks.append('eq')
                    return False
            class ForeignRestoration:
                def __bool__(self):
                    foreign_callbacks.append('bool')
                    return True
                def __radd__(self,other):
                    foreign_callbacks.append('radd')
                    return other
                def __add__(self,other):
                    foreign_callbacks.append('add')
                    return other
            def observe(frame,event,arg):
                if previous_profile is not None:previous_profile(frame,event,arg)
                if (fault=='source-before' and event=='return' and arg is not None
                        and frame.f_code is generations.capture_original_panel_replacement.__code__
                        and len(bundle.state['requests'])==2 and not observed):
                    # Stale only AFTER the original live predecessor/generation
                    # was captured; pre-capture edits may legitimately choose a
                    # new initial review of freshly read source instead.
                    assert type(arg) is generations._Generation
                    target=config.target_path/'unit.py'
                    before=target.read_bytes()
                    selected=b'    return foo_t()\n'
                    assert before.count(selected)==1
                    target.write_bytes(before.replace(selected,b'    return foo_t(1)\n',1))
                    observed.append('source-before')
                if (fault=='projection-values-after-check' and event=='return' and arg is True
                        and frame.f_code is g._same_material.__code__
                        and frame.f_back is not None
                        and frame.f_back.f_code is generations.original_panel_replacement_material.__code__
                        and len(bundle.state['requests'])==4 and not observed):
                    original=frame.f_back.f_locals['values']
                    actual=frame.f_back.f_locals['binding']
                    object.__setattr__(actual,'values',(*original[:5],ForeignOccurrence()))
                    observed.append(fault)
                if (fault in ('restoration-reused-foreign','restoration-cost-foreign')
                        and event=='call' and frame.f_code is panel.publish_original_panel_replacement.__code__
                        and len(bundle.state['requests'])==4 and not observed):
                    force=orch._initial_review_replacement.get()
                    actual=panel._FORCED_RESTORATIONS[id(force)]
                    assert panel._FORCED_RESTORATION_PINS[id(force)] is actual
                    if fault=='restoration-reused-foreign':
                        changed=(*actual[0][:11],ForeignRestoration(),*actual[0][12:])
                        panel._FORCED_RESTORATIONS[id(force)]=(changed,*actual[1:])
                    else:
                        panel._FORCED_RESTORATIONS[id(force)]=(actual[0],
                            (actual[1][0],ForeignRestoration()),*actual[2:])
                    observed.append(fault)
                if (fault=='occurrence-foreign' and event=='call'
                        and frame.f_code is panel.publish_original_panel_replacement.__code__
                        and len(bundle.state['requests'])==4 and not observed):
                    force=orch._initial_review_replacement.get()
                    object.__setattr__(force,'occurrence',ForeignOccurrence())
                    observed.append('occurrence-foreign')
                if (fault=='protected' and frame.f_code is panel.bind_original_panel_outcome.__code__
                        and event=='call' and len(bundle.state['requests'])==4):
                    observed.append('protected')
                    raise marker
                if (fault=='lost-ACK' and frame.f_code is orch._initial_publication_acknowledged.__code__
                        and event=='return' and arg is True and len(bundle.state['requests'])==4
                        and not observed):
                    candidate=frame.f_locals['outcome']
                    ticket=g._ticket(candidate)
                    owner=g._g_read(ticket,'receipt').owner
                    owner.registry.primary_publications.pop(owner.occurrence)
                    observed.append('lost-ACK')
            def observe_worker(frame,event,arg):
                if previous_thread_profile is not None:previous_thread_profile(frame,event,arg)
                if len(bundle.state['requests'])<3:return
                if (fault=='copied-member' and event=='call'
                        and frame.f_code is panel.bind_original_member_dict.__code__ and not observed):
                    member=panel._MEMBERS[id(frame.f_locals['member'])][1]
                    member['receipt']=replace(member['receipt'])
                    observed.append('copied-member')
                if (fault=='paid-material' and event=='call'
                        and frame.f_code is orch._outcome_to_panel_result.__code__ and not observed):
                    frame.f_locals['outcome'].cost_usd+=1.0
                    observed.append('paid-material')
            sys.setprofile(observe)
            threading.setprofile(observe_worker)
            caught=None
            try:
                try:
                    final,_,_,fresh_receipts=invoke_actual_processor(runtime,config,bundle,
                        prior_result=result,reviewed_outcomes=reviewed)
                except (KnowledgeCallRefused,ValueError,LLMBudgetExceededError) as error:
                    caught=error
                    final=None
            finally:
                sys.setprofile(previous_profile)
                threading.setprofile(previous_thread_profile)
            store=bundle.client._attempt_reservation_store
            if fault in (None,'copied-prior'):
                assert caught is None and final is not prior and final.status=='clean'
                assert len(bundle.state['requests'])==4 and len(fresh_receipts)==2
                assert all(r.owner is not old.owner for r in fresh_receipts for old in first_receipts)
                assert all(r.unit_lease is not first_receipts[0].unit_lease for r in fresh_receipts)
                assert fresh_receipts[0].unit_lease is fresh_receipts[1].unit_lease
                assert all(r.unit_lease.closed.is_set() for r in fresh_receipts)
                assert result.outcomes==[final] and reviewed['unit.py:caller'] is final
                assert result.reviewed==result.clean==1 and result.errors==0
                assert len(store.reported())==4 and store.pending()==[]
                committed=g.require_original_completion_or_publication(final)
                assert committed is not None
                rows=journal.require_complete_entries(config.out_dir)
                assert len(rows)==2 and all(row_admitted(row,out_dir=config.out_dir) for row in rows)
                packet=descriptor(rows[-1])
                fresh_cost=sum(row['cost_usd'] for row in store.reported()
                    if row['attempt_id'] not in {item['attempt_id'] for contributor in first_descriptor['contributors']
                        for item in contributor['reported_attempts']})
                if fault is None:
                    assert packet['disposition']=='actual-original-forced-source-panel-replacement'
                    assert packet['predecessor_commit']['descriptor']['commit_id']==first_descriptor['commit_id']
                    assert len(packet['contributors'])==4
                    assert {row['attempt_id'] for c in packet['contributors'] for row in c['reported_attempts']}=={
                        row['attempt_id'] for row in store.reported()}
                else:
                    # A copied historical DTO cannot enroll a predecessor.
                    # Existing original fresh-initial review remains allowed.
                    assert g._ticket(copied) is None
                    assert packet['disposition']=='actual-original-source-panel-completion'
                    assert packet['predecessor_commit'] is None and len(packet['contributors'])==2
                assert packet['new_spend_usd']==pytest.approx(fresh_cost)
                assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
                assert g._same_material(prior,first_material)
            else:
                forced_rows=[row for row in journal.load_entries(config.out_dir,fresh=True)
                    if descriptor(row)['disposition']=='actual-original-forced-source-panel-replacement']
                if fault in ('lost-ACK','occurrence-foreign','restoration-reused-foreign','restoration-cost-foreign'):
                    # Durable historical DATA survives loss of its live owner ACK.
                    assert len(forced_rows)==1
                    assert g._ticket(forced_rows[0]) is None
                else:
                    assert forced_rows==[]
                assert result.outcomes==[prior]
                assert result.reviewed==result.clean==1 and result.errors==0
                assert g._same_material(prior,first_material)
                assert bundle.client.reported_spend_usd>=first_cost
                if fault in ('stale-owner','source-before'):assert len(bundle.state['requests'])==2
                else:assert 3<=len(bundle.state['requests'])<=4
                if fault=='unknown-new':assert store.pending() and len(store.reported())==2
                else:assert store.pending()==[]
                if fault=='protected':
                    assert caught is marker and observed==['protected']
                    assert any(tb.tb_frame.f_code is observe.__code__ for tb in _tracebacks(caught.__traceback__))
                if fault in ('source-before','copied-member','paid-material','lost-ACK'):assert observed==[fault]
                if fault in ('restoration-reused-foreign','restoration-cost-foreign'):
                    assert observed==[fault] and foreign_callbacks==[]
                    assert isinstance(caught,KnowledgeCallRefused)
                    assert caught.reason=='original_panel_replacement_canonical_restoration_custody'
                    assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
                if fault=='projection-values-after-check':
                    assert observed==[fault] and foreign_callbacks==[]
                    assert caught is not None
                    assert len(store.reported())==4 and store.pending()==[]
                if fault=='occurrence-foreign':
                    assert observed==[fault] and foreign_callbacks==[]
                    assert isinstance(caught,KnowledgeCallRefused)
                    assert caught.reason=='original_panel_replacement_canonical_occurrence'
                    assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
            assert bundle.client.config.max_tokens_per_scan==65000
            assert bundle.client.config.max_cost_per_scan==.12
            assert bundle.client.config.max_calls_per_scan==8
            assert bundle.client.config.primary_model.max_tokens==16
            runtime.close('owned original forced panel terminal')
            assert all(mapping=={} for mapping in g._PANEL_METADATA_CUSTODY[1])


def _tracebacks(tb):
    while tb is not None:
        yield tb
        tb=tb.tb_next
