"""UNRUN initial same-model original source/SDK/A-F/G controls."""
import json
from threading import Barrier,Event
import pytest
from core.audit import original_panel_handoff as panel,ordinary_primary_publication as g
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import original_native_case,SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,actual_row
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
MODEL='gpt-4o-mini'

def select_before_factory(config):
    config.models=[MODEL]
    config.multi_model=False
    config.review_passes=2
    config.adversarial=False
    config.profile='deployed'
    config.review_fns_by_model={MODEL:make_review_fn(config.llm_budget_client,
        model_name=MODEL,system_prompt='Inspect supplied source; return bounded source-test JSON.',
        schema=SOURCE_ONLY_REVIEW_SCHEMA,escalate_clean=False,original_review_passes=config.review_passes)}

def no_G(config):
    from core.coverage import journal
    assert journal.load_entries(config.out_dir,fresh=True)==[]

@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_same_model_original_slots_share_wallet_and_publish_full_G(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        # Identical structured keys serialize on the maintained client lock,
        # even with caching disabled; distinct original slots still pay twice.
        seen=[]
        prior=bundle.state['handler']
        def wire(request):
            prior(request)
            from core.audit.primary_review_input import _active_primary
            receipt=_active_primary.get()
            member=panel._MEMBERS[id(panel._WORKER.get())][1]
            handle=member['handle']
            assert handle.model_name==MODEL and handle.real_model==''
            assert handle.slot==member['slot'] and member['model']==MODEL
            assert json.loads(request.content)['model']==MODEL
            assert panel.original_panel_participant_current(receipt.owner)
            seen.append((receipt,handle,member['slot']))
        bundle.state['handler']=wire
        with g._original_ordinary_g_candidate(config,runtime):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
            assert outcome.status=='clean' and g.require_original_completion_or_publication(outcome) is not None
        assert len(bundle.state['requests'])==len(seen)==len(receipts)==2
        assert bundle.state['requests'][0].content==bundle.state['requests'][1].content
        assert {r[2] for r in seen}=={0,1} and seen[0][1] is not seen[1][1]
        assert seen[0][0].owner is not seen[1][0].owner
        assert seen[0][0].owner.pass_id!=seen[1][0].owner.pass_id
        assert seen[0][0].owner.attempt_id!=seen[1][0].owner.attempt_id
        assert seen[0][0].unit_lease is seen[1][0].unit_lease
        store=bundle.client._attempt_reservation_store
        rows=store.reported()
        assert len(rows)==2 and store.pending()==[] and {r['model'] for r in rows}=={MODEL}
        assert store.known_spend_usd==pytest.approx(sum(r['cost_usd'] for r in rows))
        from core.coverage.ordinary_commit import descriptor
        packet=descriptor(actual_row(config))
        assert packet['accounting_complete'] is True and len(packet['contributors'])==2
        assert {c['slot'] for c in packet['contributors']}=={0,1}
        assert {r['attempt_id'] for c in packet['contributors'] for r in c['reported_attempts']}=={r['attempt_id'] for r in rows}
        correlation=next(iter(panel._DECISIONS.values()))[4]
        assert set(correlation['confidence_signals'].values())=={'single_model'}
        assert correlation['self_consistency']['model']==MODEL and correlation['summary']['models']==[MODEL]
        analyses=outcome.review_result['multi_model_analyses']
        assert {r['model'] for r in analyses}=={MODEL} and {r['original_panel_slot'] for r in analyses}=={0,1}
        assert bundle.client.config.max_tokens_per_scan==65000 and bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_calls_per_scan==8 and bundle.client.config.primary_model.max_tokens==16
        runtime.close('actual initial same-model complete')
        assert all(m=={} for m in g._PANEL_METADATA_CUSTODY[1])
        assert not panel.original_panel_participant_current(seen[0][0].owner)

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mutation',['after-factory','copied-factory','factory-code','factory-keywords','changed-role','changed-model'])
def test_actual_same_model_selection_is_original_before_factory(sdk_clients,tmp_path,monkeypatch,mutation):
    from types import FunctionType
    from core.audit.knowledge_calls import KnowledgeCallRefused
    callbacks=[]
    class Foreign:
        def __bool__(self): callbacks.append('bool');raise AssertionError('foreign default')
        def __eq__(self,other): callbacks.append('eq');raise AssertionError('foreign default')
    def prepare(config):
        if mutation!='after-factory':
            select_before_factory(config)
            return
        config.models=[MODEL]
        config.multi_model=False
        config.adversarial=False
        config.profile='deployed'
        config.review_passes=1
        config.review_fns_by_model={MODEL:make_review_fn(config.llm_budget_client,
            model_name=MODEL,schema=SOURCE_ONLY_REVIEW_SCHEMA,escalate_clean=False)}
        config.review_passes=2 # Choice AFTER actual factory, before normal fingerprint.
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=prepare) as (runtime,config,ctx,bundle):
        factory=config.review_fns_by_model[MODEL]
        if mutation=='copied-factory':
            config.review_fns_by_model[MODEL]=FunctionType(factory.__code__,factory.__globals__,
                name=factory.__name__,argdefs=factory.__defaults__,closure=factory.__closure__)
        elif mutation=='factory-code': monkeypatch.setattr(factory,'__code__',factory.__code__.replace(co_name='changed'))
        elif mutation=='factory-keywords': monkeypatch.setattr(factory,'__kwdefaults__',{'foreign':Foreign()})
        elif mutation=='changed-role': config.adversarial=True
        elif mutation=='changed-model': config.models=['gpt-4.1-mini']
        with g._original_ordinary_g_candidate(config,runtime):
            with pytest.raises(KnowledgeCallRefused,match='ordinary_G_required_processing_ticket_unavailable'):
                invoke_actual_processor(runtime,config,bundle)
        assert callbacks==[] and bundle.state['requests']==[]
        no_G(config)
        store=bundle.client._attempt_reservation_store
        assert store.reported()==[] and store.pending()==[] and store.known_spend_usd==0

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['copied-member','changed-paid-role','unknown'])
def test_actual_same_model_paid_failures_preserve_accounting_without_G(sdk_clients,tmp_path,monkeypatch,fault):
    from dataclasses import replace
    from core.audit import orchestrator as orch
    from core.audit.knowledge_calls import KnowledgeCallRefused
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        both=Barrier(2)
        if fault=='unknown':
            # Both tasks are already issued; the maintained identical-key
            # client lock serializes their actual wires. The first answer
            # without usage ends the panel, which may stop the second request
            # before it is sent. Both keep their reservation: they were admitted.
            bundle.state['usage']='missing'
        else:
            actual=orch._outcome_to_panel_result
            def after_native(outcome,model_name,*,member=None):
                both.wait(timeout=15) # Both genuine paid native returns already settled.
                if fault=='copied-member': outcome=replace(outcome)
                else: config.adversarial=True
                return actual(outcome,model_name,member=member)
            monkeypatch.setattr(orch,'_outcome_to_panel_result',after_native)
        with g._original_ordinary_g_candidate(config,runtime):
            try: invoke_actual_processor(runtime,config,bundle)
            except (KnowledgeCallRefused,ValueError): pass
        sent=len(bundle.state['requests'])
        assert bundle.client._governed_calls==2 and sent in ((1,2) if fault=='unknown' else (2,))
        no_G(config)
        store=bundle.client._attempt_reservation_store
        if fault=='unknown':
            assert store.reported()==[] and len(store.pending())==2 and store.known_spend_usd==0
        else:
            assert len(store.reported())==2 and store.pending()==[]
            assert store.known_spend_usd==pytest.approx(sum(r['cost_usd'] for r in store.reported()))

@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_same_model_real_close_revokes_late_workers_through_quiescence(sdk_clients,tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from core.audit import orchestrator as orch
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        first_return,second_response,release=Event(),Event(),Event()
        seen=[]
        prior=bundle.state['handler']
        actual_converter=orch._outcome_to_panel_result
        def after_native(outcome,model_name,*,member=None):
            # Genuine first native outcome has settled and released the
            # structured-key lock. Keep its original review task alive.
            if not first_return.is_set():
                first_return.set()
                assert release.wait(timeout=15)
            return actual_converter(outcome,model_name,member=member)
        monkeypatch.setattr(orch,'_outcome_to_panel_result',after_native)
        def wire(request):
            prior(request)
            from core.audit.primary_review_input import _active_primary
            seen.append(_active_primary.get())
            if len(seen)==2:
                assert first_return.wait(timeout=15)
                # Return through the helper's actual source-current check
                # before pausing the genuine mock response with known usage.
                actual_transform=bundle.state['transform']
                def late_response(value):
                    response=actual_transform(value)
                    second_response.set()
                    assert release.wait(timeout=15)
                    return response
                bundle.state['transform']=late_response
        bundle.state['handler']=wire
        def invoke():
            with g._original_ordinary_g_candidate(config,runtime): return invoke_actual_processor(runtime,config,bundle)
        with ThreadPoolExecutor(max_workers=1) as executor:
            future=executor.submit(invoke)
            try:
                assert first_return.wait(timeout=15) and second_response.wait(timeout=15)
                assert len(seen)==2 and not future.done()
                store=bundle.client._attempt_reservation_store
                held=store.pending()
                assert len(store.reported())==len(held)==1 and store.known_spend_usd>0
                runtime.close('actual late-worker close')
                assert runtime._closed and all(r.unit_lease.closed.is_set() for r in seen)
                no_G(config)
                assert len(store.reported())==1 and store.pending()==held
                # Closing preserves the first actual invoice and second hold.
            finally: release.set()
            try: future.result(timeout=20)
            except Exception: pass
        assert future.done() and len(bundle.state['requests'])==2
        assert len(store.reported())==2 and store.pending()==[]
        assert store.known_spend_usd==pytest.approx(sum(row['cost_usd'] for row in store.reported()))
        assert all(r.unit_lease.closed.is_set() for r in seen)
        from core.coverage import journal,journal_mac
        from core.coverage.ordinary_commit import has_descriptor
        # Original retired workers may append signed ERROR DATA. It grants
        # no model completion or whole-entry publication ACK.
        rows=journal.require_complete_entries(config.out_dir)  # Always fresh.
        assert len(rows)==1 and all(row.verdict=='error' for row in rows)
        assert all(journal_mac.entry_provenance(row)==journal_mac.ROW_VERIFIED for row in rows)
        assert not any(has_descriptor(row) for row in rows)
        assert runtime._assessment_owners.primary_publications=={}
        assert all(m=={} for m in g._PANEL_METADATA_CUSTODY[1])
        assert all(not panel.original_panel_participant_current(r.owner) for r in seen)

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mutation',['replacement','code','keywords'])
def test_actual_same_model_adapter_metadata_denies_before_callback_through_close(sdk_clients,tmp_path,monkeypatch,mutation):
    import builtins
    from core.audit import orchestrator as orch
    from core.audit import multi_review
    from core.audit.knowledge_calls import KnowledgeCallRefused
    callbacks=[]
    class Foreign:
        def __bool__(self): callbacks.append('bool');raise AssertionError('foreign keyword')
        def __eq__(self,other): callbacks.append('eq');raise AssertionError('foreign keyword')
    def foreign(*args,**kwargs):
        import builtins
        builtins._raptor_sc_adapter_callbacks.append('called')
        raise AssertionError('changed adapter executed')
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        both=Barrier(2)
        with monkeypatch.context() as local:
            local.setattr(builtins,'_raptor_sc_adapter_callbacks',callbacks,raising=False)
            original=multi_review.OriginalSelfConsistencyAdapter.correlate
            actual_converter=orch._outcome_to_panel_result
            def after_native(outcome,model_name,*,member=None):
                both.wait(timeout=15)  # Both real SDK/native returns settled; key lock released.
                if mutation=='replacement': local.setattr(multi_review.OriginalSelfConsistencyAdapter,'correlate',foreign)
                elif mutation=='code': local.setattr(original,'__code__',foreign.__code__)
                else: local.setattr(original,'__kwdefaults__',{'foreign':Foreign()})
                return actual_converter(outcome,model_name,member=member)
            local.setattr(orch,'_outcome_to_panel_result',after_native)
            with g._original_ordinary_g_candidate(config,runtime):
                try: invoke_actual_processor(runtime,config,bundle)
                except (KnowledgeCallRefused,ValueError): pass
            assert len(bundle.state['requests'])==2 and callbacks==[]
            store=bundle.client._attempt_reservation_store
            assert len(store.reported())==2 and store.pending()==[]
            no_G(config)
            runtime.close('actual changed adapter custody close')
            assert all(mapping=={} for mapping in g._PANEL_METADATA_CUSTODY[1])
            assert callbacks==[]

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('mutation',['audit-correlate-shadow','subclass-select-shadow','audit-alias'])
def test_actual_paid_same_model_inherited_shadow_and_alias_denied_before_callback(sdk_clients,tmp_path,monkeypatch,mutation):
    import builtins
    from core.audit import orchestrator as orch
    from core.audit import multi_review
    from core.audit.knowledge_calls import KnowledgeCallRefused
    callbacks=[]
    def foreign(*args,**kwargs):
        import builtins
        builtins._raptor_sc_lookup_callbacks.append('called')
        raise AssertionError('foreign inherited lookup executed')
    class ForeignAdapter:
        correlate=foreign
        def __init__(self,*args,**kwargs): foreign()
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        both=Barrier(2)
        with monkeypatch.context() as local:
            local.setattr(builtins,'_raptor_sc_lookup_callbacks',callbacks,raising=False)
            actual_converter=orch._outcome_to_panel_result
            def after_native(outcome,model_name,*,member=None):
                both.wait(timeout=15)  # Both real SDK/native returns settled; key lock released.
                if mutation=='audit-correlate-shadow': local.setattr(multi_review.AuditVerdictAdapter,'correlate',foreign,raising=False)
                elif mutation=='subclass-select-shadow': local.setattr(multi_review.OriginalSelfConsistencyAdapter,'select_primary',foreign,raising=False)
                else: local.setattr(multi_review,'AuditVerdictAdapter',ForeignAdapter)
                return actual_converter(outcome,model_name,member=member)
            local.setattr(orch,'_outcome_to_panel_result',after_native)
            with g._original_ordinary_g_candidate(config,runtime):
                try: invoke_actual_processor(runtime,config,bundle)
                except (KnowledgeCallRefused,ValueError): pass
            assert len(bundle.state['requests'])==2 and callbacks==[]
            store=bundle.client._attempt_reservation_store
            assert len(store.reported())==2 and store.pending()==[]
            no_G(config)
            runtime.close('actual inherited lookup rejection close')
            assert all(mapping=={} for mapping in g._PANEL_METADATA_CUSTODY[1])
            assert callbacks==[]

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('traffic',['same-model','cross-model'])
@pytest.mark.parametrize('mutation',['ctor-replacement','ctor-code','ctor-keydict','ctor-keyvalue','audit-alias'])
def test_actual_original_constructor_and_alias_validation_precedes_calls(sdk_clients,tmp_path,monkeypatch,traffic,mutation):
    import builtins
    from core.audit import multi_review
    from core.audit.knowledge_calls import KnowledgeCallRefused
    from core.audit.tests.test_original_panel_handoff_sdk import configure_panel_width,configure_panel
    callbacks=[]
    def foreign_ctor(*args,**kwargs):
        import builtins
        builtins._raptor_sc_ctor_callbacks.append('called')
        raise AssertionError('foreign original constructor executed')
    class Foreign:
        def __bool__(self): callbacks.append('truth');raise AssertionError('foreign keyword')
        def __eq__(self,other): callbacks.append('equality');raise AssertionError('foreign keyword')
    class ForeignAdapter:
        __init__=foreign_ctor
        correlate=foreign_ctor
    prepare=select_before_factory if traffic=='same-model' else configure_panel_width
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=prepare,
            additional_model_names=('gpt-4.1-mini',)) as (runtime,config,ctx,bundle):
        constructor=multi_review.AuditVerdictAdapter.__init__
        assert type(constructor.__kwdefaults__) is dict
        assert constructor.__kwdefaults__=={'scorecard':None,'priors_by_class':None}
        with monkeypatch.context() as local:
            local.setattr(builtins,'_raptor_sc_ctor_callbacks',callbacks,raising=False)
            if mutation=='ctor-replacement': local.setattr(multi_review.AuditVerdictAdapter,'__init__',foreign_ctor)
            elif mutation=='ctor-code': local.setattr(constructor,'__code__',foreign_ctor.__code__)
            elif mutation=='ctor-keydict': local.setattr(constructor,'__kwdefaults__',dict(constructor.__kwdefaults__))
            elif mutation=='ctor-keyvalue': local.setitem(constructor.__kwdefaults__,'scorecard',Foreign())
            else: local.setattr(multi_review,'AuditVerdictAdapter',ForeignAdapter)
            with g._original_ordinary_g_candidate(config,runtime):
                with pytest.raises((ValueError,KnowledgeCallRefused)):
                    invoke_actual_processor(runtime,config,bundle,
                        configure=(lambda c,s,k:configure_panel(bundle,c,s,k)) if traffic=='cross-model' else None)
            assert callbacks==[] and bundle.state['requests']==[]
            no_G(config)
            store=bundle.client._attempt_reservation_store
            assert store.reported()==[] and store.pending()==[] and store.known_spend_usd==0
        # Real original defaults/aliases restored before unrelated fixture close.

def test_authentic_original_constructor_None_keyword_dictionary_is_supported():
    from core.audit import multi_review
    constructor=multi_review.AuditVerdictAdapter.__init__
    assert constructor.__defaults__ is None
    assert constructor.__kwdefaults__=={'scorecard':None,'priors_by_class':None}
    assert g._original_panel_bound('original_self_consistency_selected') is panel.original_self_consistency_selected

@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize(('phase','mutation'),[
    ('dispatch','audit-shadow'),('dispatch','audit-alias'),
    ('dispatch','instance-merge'),('dispatch','ctor-derived-item_id'),
    ('merge','instance-item_id'),('unique','instance-correlate'),
])
def test_actual_original_return_windows_revalidate_adapter_before_each_call(
        sdk_clients,tmp_path,monkeypatch,phase,mutation):
    import sys
    import builtins
    from core.audit import multi_review
    from core.llm.multi_model import dispatch
    from core.audit.knowledge_calls import KnowledgeCallRefused
    callbacks,changed=[],[]
    def foreign(*args,**kwargs):
        import builtins
        builtins._raptor_sc_return_callbacks.append('called')
        raise AssertionError('post-return foreign adapter executed')
    class ForeignAdapter:
        correlate=foreign
    codes={'dispatch':dispatch._dispatch_parallel.__code__,
        'merge':multi_review.AuditVerdictAdapter.merge.__code__,
        'unique':multi_review.AuditVerdictAdapter.item_id.__code__}
    previous=sys.getprofile()
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        with monkeypatch.context() as local:
            local.setattr(builtins,'_raptor_sc_return_callbacks',callbacks,raising=False)
            def after_original_return(frame,event,arg):
                if previous is not None: previous(frame,event,arg)
                parent=frame.f_back
                if (not changed and event=='return' and frame.f_code is codes[phase]
                        and parent is not None and parent.f_code is dispatch.run_multi_model.__code__
                        and parent.f_locals.get('original_panel_session') is not None):
                    store=bundle.client._attempt_reservation_store
                    assert len(bundle.state['requests'])==2 and len(store.reported())==2 and store.pending()==[]
                    adapter=parent.f_locals['adapter']
                    assert type(adapter) is multi_review.OriginalSelfConsistencyAdapter
                    changed.append(True)
                    if mutation=='audit-shadow': local.setattr(multi_review.AuditVerdictAdapter,'correlate',foreign,raising=False)
                    elif mutation=='audit-alias': local.setattr(multi_review,'AuditVerdictAdapter',ForeignAdapter)
                    elif mutation=='instance-merge': local.setattr(adapter,'merge',foreign)
                    elif mutation in ('ctor-derived-item_id','instance-item_id'): local.setattr(adapter,'item_id',foreign)
                    else: local.setattr(adapter,'correlate',foreign)
            sys.setprofile(after_original_return)
            try:
                with g._original_ordinary_g_candidate(config,runtime):
                    try: invoke_actual_processor(runtime,config,bundle)
                    except (KnowledgeCallRefused,ValueError): pass
            finally: sys.setprofile(previous)
            assert changed==[True] and callbacks==[]
            assert len(bundle.state['requests'])==2
            store=bundle.client._attempt_reservation_store
            assert len(store.reported())==2 and store.pending()==[]
            assert store.known_spend_usd==pytest.approx(sum(row['cost_usd'] for row in store.reported()))
            no_G(config)
            runtime.close('actual post-return adapter invalidation close')
            assert all(mapping=={} for mapping in g._PANEL_METADATA_CUSTODY[1])
            assert callbacks==[]
