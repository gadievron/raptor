"""An unrelated genuine active SDK invoice must not disable warm source DATA."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event,local
from time import monotonic
import ast
import json

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_publication as publication
from core.audit.knowledge_calls import _current,_Scope
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case,make_original_source_review,SOURCE_ONLY_REVIEW_SCHEMA)
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor,closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.coverage.ordinary_commit import KEY,committed_snapshot
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


MODEL='gpt-4o-mini'  # Existing real local price quote; no fake estimator or cap.
CALLER=('unit.py','caller',3)
OTHER=('unit.py','unrelated',6)


def _processor_options(config):
    config.prefilter=False
    config.triage=False
    config.clean_check=False
    config.max_refinements=0
    config.sage_recall=False
    config.sweep_validate_findings=False
    config.immediate_verify=False
    config.automatic_witnesses=False
    config.dynamic_validation=False
    config.propagate_constraints=False
    config.critique_interval=0
    config.blind_first_pass=True


@pytest.mark.slow
def test_actual_active_other_unit_settles_after_warm_caller_zero_invoice_ACK(
        sdk_clients,tmp_path):
    seed=tmp_path/'seed'
    seed.mkdir()
    with original_native_case(sdk_clients,seed,token_cap=30000,model_name=MODEL,
            enable_caching=True,include_unrelated=True) as seeded:
        prior_runtime,prior_config,_,prior_bundle=seeded
        inventory=prior_config.inventory
        def actual_inventory(config,shared,gap):
            config.inventory=inventory
            shared.checklist=inventory
        parent,_,_,_=invoke_actual_processor(prior_runtime,prior_config,prior_bundle,
            configure=actual_inventory)
        primary._require_completion_or_publication(parent)
        prior_row,=journal.load_entries(prior_config.out_dir,fresh=True)
        assert committed_snapshot(prior_row,out_dir=prior_config.out_dir) is not None
        target=prior_config.target_path
        expected=(target/'unit.py').read_bytes()
        functions={node.name:(node.lineno,node.end_lineno) for node in ast.parse(expected).body
                   if isinstance(node,ast.FunctionDef)}
        assert functions=={'caller':(3,4),'unrelated':(6,7)}
        prior_spend=prior_bundle.client.reported_spend_usd
        assert prior_spend>0 and len(prior_bundle.state['requests'])==1
    assert prior_runtime._closed
    replay=tmp_path/'replay'
    replay.mkdir()
    with original_native_case(sdk_clients,replay,token_cap=30000,model_name=MODEL,
            enable_caching=True,existing_target=target,include_unrelated=True) as current:
        runtime,config,ctx,bundle=current
        _processor_options(config)
        shared=SharedState(checklist=config.inventory)
        store=bundle.client._attempt_reservation_store
        controller=original_controller(runtime)
        entered,release=Event(),Event()
        thread=local()
        before_handler=bundle.state['handler']
        accepted=[]
        def actual_wire(request):
            before_handler(request)
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            scope=_current.get()
            assert type(scope)is _Scope and not scope.closed.is_set()
            with bundle.client._stats_lock:
                active=tuple(bundle.client._prepared_resource_reservations)
            rows=[row for row in store.pending() if row['attempt_id'] in active
                  and row['work_id']==scope.work_id
                  and tuple(row['beneficiaries'])==scope.beneficiaries]
            assert len(rows)==1
            row=rows[0]
            thread.occurrence=receipt.owner.occurrence
            accepted.append((thread.occurrence,row['attempt_id'],row['work_id'],
                             row['reservation_usd'],row['reservation_tokens']))
            if thread.occurrence==OTHER:
                # A real low-priced model keeps the ORIGINAL prospective .10
                # precheck affordable, so this reaches the targeted warm
                # context fingerprint instead of an unrelated funding stop.
                assert 0<row['reservation_usd']<.02
                entered.set()
                assert release.wait(120),'warm caller did not complete before release'
        def fixed_actual_response(response):
            assert thread.occurrence in (CALLER,OTHER)
            payload={'status':'clean','body':'Owned source-only G control.' if thread.occurrence==CALLER
                     else 'Owned unrelated source control.','reading_list':[]}
            if thread.occurrence==CALLER:
                payload['hypothesis']=''
            message=response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
            else:
                message['content']=json.dumps(payload)
            return response
        # Both callbacks stay FIXED until the real worker finishes. The actual
        # Scope/primary receipt determines the per-thread response, not a
        # mutable global mode or prompt-substring matching.
        bundle.state['handler']=actual_wire
        bundle.state['transform']=fixed_actual_response
        other_ctx={'file':'unit.py','function':'unrelated','line_start':6,'line_end':7,
                   'source':'def unrelated():\n    return 0\n','language':'python'}
        other_selected=runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        leases=[]
        def actual_other_unit(gap):
            lease=runtime._resume_original_issued_unit(runtime._gap_key(gap))
            assert lease is not None and lease.runtime is runtime
            leases.append(lease)
            return other_selected(other_ctx,config)
        other_unit=runtime.wrap_unit(actual_other_unit)
        # Exact maintained original processor reviewer/schema/system arguments
        # used for the seed; no cache key, formatter or holder is substituted.
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['clean','finding','suspicious']},
            'hypothesis':{'type':'string'}}}
        caller_reviewer=make_review_fn(bundle.client,
            system_prompt='Inspect supplied source; return bounded source-test JSON.',
            schema=schema,escalate_clean=False)
        caller_unit=runtime.wrap_unit(orch.review_one_function)
        caller_gap={'file':'unit.py','name':'caller','kind':'function','line_start':3,
                    'line_end':4,'sloc':2,'force_review':True}
        result=orch.OrchestratorResult()
        hits=bundle.client.cache_hits
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(other_unit,{'file':'unit.py','name':'unrelated','line_start':6})
            try:
                assert entered.wait(120),'actual unrelated accepted SDK wire not reached'
                assert len(store.pending())==1 and not future.done()
                pending=store.pending()[0]
                assert pending['attempt_id']==accepted[0][1]
                assert pending['billing_state']=='unknown'
                # Strict checkpoint/restoration still refuses unsettled usage.
                # The later live fingerprint path must not weaken this gate.
                from core.audit.knowledge_resume_normal import current_normal_checkpoint_context
                with pytest.raises(ValueError,match='^resume_prior_attempt_settlement_unknown$'):
                    current_normal_checkpoint_context(runtime,config,files=('unit.py',),
                        deadline_monotonic=min(runtime.deadline,monotonic()+10))
                strict_pending=store.pending()
                assert len(strict_pending)==1 and strict_pending[0]['attempt_id']==pending['attempt_id']
                assert strict_pending[0]['reservation_usd']==pending['reservation_usd']
                assert strict_pending[0]['reservation_tokens']==pending['reservation_tokens']
                outcome=caller_unit(caller_gap,shared,config,caller_reviewer,result,
                    start_time=monotonic(),knowledge_runtime=runtime)
                assert not future.done() and not release.is_set()
                completion=primary._require_completion_or_publication(outcome)
                row,=journal.load_entries(config.out_dir,fresh=True)
                assert committed_snapshot(row,out_dir=config.out_dir) is not None
                assert row.review_claims[KEY]['new_spend_usd']==0
                assert row.review_claims[KEY]['accounting_complete'] is True
                assert completion.pending.ticket.past is not None
                assert result.outcomes==[outcome] and result.reviewed==1
                assert outcome.cost_usd==outcome.tokens_in==outcome.tokens_out==0
                assert bundle.client.cache_hits==hits+1
                assert bundle.client.reported_spend_usd==store.known_spend_usd==0
                assert len(bundle.state['requests'])==1
                retained=store.pending()
                assert len(retained)==1 and retained[0]['attempt_id']==pending['attempt_id']
                assert retained[0]['reservation_usd']==pending['reservation_usd']>0
                assert retained[0]['reservation_tokens']==pending['reservation_tokens']>0
                assert runtime._calls[CALLER]==runtime._calls[OTHER]==1
                assert controller.state.floor(CALLER)['calls']==controller.state.floor(OTHER)['calls']==1
                with pytest.raises(ValueError):
                    publication.capture_original_flow_member_ack(runtime,config,CALLER)
            finally:
                release.set()
            other_outcome=future.result(timeout=120)
        assert other_outcome.cost_usd>0 and other_outcome.tokens_in==other_outcome.tokens_out==3
        assert bundle.client.reported_spend_usd==store.known_spend_usd==other_outcome.cost_usd
        assert store.pending()==[] and bundle.client.pending_usage_reservations==[]
        assert not bundle.client._prepared_resource_reservations
        assert len(leases)==1 and leases[0].retired.is_set() and leases[0].lease.closed.is_set()
        assert len(accepted)==1 and accepted[0][0]==OTHER
        assert len(bundle.state['requests'])==1
        assert runtime._calls[CALLER]==runtime._calls[OTHER]==1
        assert controller.state.floor(CALLER)['calls']==controller.state.floor(OTHER)['calls']==1
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client.config.primary_model.max_tokens==16
        assert bundle.client.config.max_calls_per_scan==8
        assert (target/'unit.py').read_bytes()==expected
        assert prior_runtime._closed and prior_bundle.client.reported_spend_usd==prior_spend
        assert len(prior_bundle.state['requests'])==1
