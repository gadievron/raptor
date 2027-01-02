"""Actual differential publication; no global profiling or fake producer frames."""
from copy import copy
from contextlib import contextmanager
import json
import sys

import pytest
from core.audit import ordinary_primary_publication as g
from core.audit import ordinary_generation_transition as generation
from core.audit import original_differential_ownership as differential
from core.audit.tests.test_original_differential_native import native_family, run_native, native_rows
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401
from core.coverage.ordinary_commit import KEY


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['none','descriptor-copy','review-body','qualification',
    'weaknesses','verification-tier','ticket-copy','reader-alias','processor-alias','collector-alias'])
def test_actual_G_owned_differential_material_is_not_arbitrary_data(sdk_clients,tmp_path,fault):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        assert run_native(runtime,config,result,[lead])==[]
        outcome=result.outcomes[0]
        assert outcome is not originals[0] and outcome.status=='finding'
        assert len(bundle.state['requests'])==5 and len(quotes)==5
        assert g.require_original_completion_or_publication(outcome)
        ticket=g._ticket(outcome)
        record=g._g_read(ticket,'postprocessing')
        proof=generation._record_field(record,'differential')
        material=differential._PROOFS[proof][12]
        assert differential._installed_projection_current(ticket,material) is True
        if fault=='none':return
        old_review=outcome.review_result
        old_qualification=outcome.function_qualified
        old_weaknesses=outcome.weaknesses
        old_tier=outcome.verification_tier
        aliases={name:getattr(g,name) for name in ('_ticket','original_processing_return','original_collector_fields')}
        touched=[]
        try:
            if fault=='descriptor-copy':
                history={**old_review['review_claims'],KEY:dict(old_review['review_claims'][KEY])}
                object.__setattr__(outcome,'review_result',{**old_review,'review_claims':history})
            elif fault=='review-body':object.__setattr__(outcome,'review_result',{**old_review,'body':'unissued replacement'})
            elif fault=='qualification':object.__setattr__(outcome,'function_qualified','unissued::qualified')
            elif fault=='weaknesses':object.__setattr__(outcome,'weaknesses',['unissued'])
            elif fault=='verification-tier':object.__setattr__(outcome,'verification_tier','unissued')
            elif fault=='ticket-copy':ticket=copy(ticket)
            else:
                name={'reader-alias':'_ticket','processor-alias':'original_processing_return',
                    'collector-alias':'original_collector_fields'}[fault]
                def foreign(*args,**kwargs):
                    touched.append('called')
                    return True
                setattr(g,name,foreign)
            assert differential._installed_projection_current(ticket,material) is False
            assert touched==[]
        finally:
            for name,original in aliases.items():setattr(g,name,original)
            object.__setattr__(outcome,'review_result',old_review)
            object.__setattr__(outcome,'function_qualified',old_qualification)
            object.__setattr__(outcome,'weaknesses',old_weaknesses)
            object.__setattr__(outcome,'verification_tier',old_tier)
        assert g.require_original_completion_or_publication(outcome)
        assert len(bundle.state['requests'])==5 and not bundle.client._attempt_reservation_store.pending()


@contextmanager
def _local_original_ticket_returns(callback):
    # Per-code monitoring only: no setprofile/settrace or global event mask.
    monitoring=getattr(sys,'monitoring',None)
    if monitoring is None:pytest.skip('requires CPython local code monitoring')
    tool=next((index for index in range(5,-1,-1) if monitoring.get_tool(index) is None),None)
    assert tool is not None
    code=g._ticket.__code__
    monitoring.use_tool_id(tool,'original-differential-local-return-control')
    try:
        monitoring.register_callback(tool,monitoring.events.PY_RETURN,callback)
        monitoring.set_local_events(tool,code,monitoring.events.PY_RETURN)
        yield
    finally:
        monitoring.set_local_events(tool,code,0)
        monitoring.register_callback(tool,monitoring.events.PY_RETURN,None)
        monitoring.free_tool_id(tool)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('phase',['completed','processing','collector'])
def test_actual_original_ticket_return_cannot_jointly_rebaseline_material(sdk_clients,tmp_path,phase):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        before_rows=len(native_rows(config))
        observed=[];errors=[];restore=[]
        producer=(g.original_processing_return.__code__ if phase=='processing'
            else g.original_collector_fields.__code__)
        def returned(code,offset,ticket):
            if ticket is None or observed:return
            frame=sys._getframe(1);helper=None;owned=False
            for _ in range(32):
                if frame is None:break
                if frame.f_code is differential._installed_projection_current.__code__:helper=frame
                if frame.f_code is producer:owned=True
                frame=frame.f_back
            if helper is None or (phase!='completed' and not owned):return
            try:
                value=g._g_read(ticket,'outcome')
                assert helper.f_locals['ticket'] is ticket and helper.f_locals['value'] is value
                restore.append((ticket,g._g_read(ticket,'material'),value,value.function_qualified))
                observed.append('actual-original-ticket-return:'+phase)
                object.__setattr__(value,'function_qualified','unissued_joint_return')
                object.__setattr__(ticket,'material',g._material(value))
            except Exception as error:
                errors.append(type(error).__name__)
        try:
            if phase=='completed':
                assert run_native(runtime,config,result,[lead])==[]
                outcome=result.outcomes[0]
                assert outcome.status=='finding' and g.require_original_completion_or_publication(outcome)
                ticket=g._ticket(outcome)
                record=g._g_read(ticket,'postprocessing')
                proof=generation._record_field(record,'differential')
                material=differential._PROOFS[proof][12]
                with _local_original_ticket_returns(returned):
                    assert differential._installed_projection_current(ticket,material) is False
                assert g._ticket(outcome) is None  # Original independent issuance rejects forged ticket material.
            else:
                with _local_original_ticket_returns(returned):
                    if phase=='processing':
                        with pytest.raises(KnowledgeCallRefused,match='ordinary_G_processing_return_CAS_changed'):
                            run_native(runtime,config,result,[lead])
                    else:
                        assert run_native(runtime,config,result,[lead])==[]
                assert result.outcomes[0] is originals[0]
                assert len(native_rows(config))==before_rows
                assert len(list((config.out_dir/'differential-witnesses').glob('*/*.json')))==4
                if phase=='collector':
                    records=json.loads((config.out_dir/'differential-results.json').read_text())
                    assert records[0]['fold']['applied']=='none'
                    assert records[0]['fold']['refusal_code']=='ordinary_G_collector_transition_not_current'
            assert observed==['actual-original-ticket-return:'+phase] and errors==[]
            assert len(bundle.state['requests'])==5 and len(quotes)==5
            assert not bundle.client._attempt_reservation_store.pending() and not runtime._unknown_calls
        finally:
            for ticket,material,value,qualification in restore:
                object.__setattr__(ticket,'material',material)
                object.__setattr__(value,'function_qualified',qualification)
