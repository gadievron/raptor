"""UNRUN original SDK/merge/G2 demotion retains per-outcome usage provenance."""
from contextlib import contextmanager
import sys
import pytest
from core.audit import orchestrator as orch,primary_review_input as primary
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,actual_row,closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_G_default_generations import refinement,clean_check
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

_FIELDS=('tokens_in','tokens_out','cache_read_tokens','cache_write_tokens')


@contextmanager
def observe_original_demotion(seen):
    original=sys.getprofile()
    code=orch._demote_outcome.__code__
    before={}
    def observe(frame,event,arg):
        if original is not None:
            original(frame,event,arg)
        if frame.f_code is code:
            if event=='call':
                before[id(frame)]=tuple(getattr(frame.f_locals['outcome'],name) for name in _FIELDS)
            elif event=='return' and arg is not None:
                seen.append((before.pop(id(frame)),tuple(getattr(arg,name) for name in _FIELDS)))
    sys.setprofile(observe)
    try:
        yield
    finally:
        sys.setprofile(original)
        before.clear()


@pytest.mark.slow
@pytest.mark.parametrize('phase',['single','refined-winner','prior-winner','clean-check-rescue'])
def test_actual_original_G2_demotion_preserves_actual_SDK_usage(sdk_clients,tmp_path,monkeypatch,phase):
    seen=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        if phase=='single':
            statuses=('finding',);configure=None
        elif phase=='refined-winner':
            statuses=('suspicious','finding');configure=refinement
        elif phase=='prior-winner':
            statuses=('finding','clean');configure=refinement
        else:
            statuses=('clean','finding');configure=clean_check(monkeypatch)
        with observe_original_demotion(seen):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
                statuses=statuses,configure=configure)
        calls=len(statuses)
        expected=(3*calls,3*calls,0,0)
        assert seen and all(before==after for before,after in seen)
        assert seen[-1][0]==expected
        assert tuple(getattr(outcome,name) for name in _FIELDS)==expected
        assert outcome.status=='suspicious' and outcome.body.startswith('[gate violation: G2:')
        assert len(receipts)==calls and primary._require_completion_or_publication(outcome)
        row=actual_row(config)
        assert row.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert outcome.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert len(bundle.state['requests'])==calls
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client.config.primary_model.max_tokens==16
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_real_Anthropic_cache_usage_survives_original_merge_and_demotion(sdk_clients,tmp_path):
    seen=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=40000,provider_kind='anthropic',
            model_name='claude-haiku-4-5-20251001') as (runtime,config,ctx,bundle):
        # These are real SDK usage fields in the HTTPXMock Anthropic response,
        # distinct from local response-cache reuse (which stays disabled).
        bundle.state['cache_read']=7
        bundle.state['cache_write']=11
        with observe_original_demotion(seen):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,
                statuses=('suspicious','finding'),configure=refinement)
        expected=(6,6,14,22)
        assert seen and seen[-1]==(expected,expected)
        assert tuple(getattr(outcome,name) for name in _FIELDS)==expected
        assert len(receipts)==2 and primary._require_completion_or_publication(outcome)
        assert outcome.cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        assert actual_row(config).cost_usd==pytest.approx(outcome.cost_usd)
        assert len(bundle.state['requests'])==2
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==40000
        assert bundle.client.config.primary_model.max_tokens==16
        assert bundle.client.config.enable_caching is False
        assert bundle.client._attempt_reservation_store.pending()==[]
