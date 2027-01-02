"""Real issued postprocessing envelopes; no synthetic authority or model predicates."""
from copy import copy
import sys

import pytest
# Native issuer controls enter through the real audit bootstrap, as their
# canonical-retry and differential fixtures do, before reading sealed internals.
from core.audit import orchestrator as _bootstrap  # noqa: F401
from core.audit import ordinary_generation_transition as generation
from core.audit import ordinary_primary_publication as g
from core.audit import original_panel_publication as panel
from core.audit.tests.test_original_differential_native import native_family, run_native
from core.audit.tests.test_original_panel_canonical_retry import (
    test_actual_panel_canonical_retry_uses_new_G_after_only_confirmed_durable_abort as actual_retry,
    sdk_clients as sdk_clients,  # noqa: F401
)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', ['none', 'copy-record', 'copy-pin', 'pin-values',
    'reader-return-pin', 'reader-return-registry', 'reader-return-issuance', 'foreign-reader'])
def test_actual_differential_record_is_not_a_retry(sdk_clients,tmp_path,fault):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        assert run_native(runtime,config,result,[lead])==[]
        assert len(bundle.state['requests'])==5 and len(quotes)==5
        outcome=result.outcomes[0]
        assert outcome is not originals[0] and outcome.status=='finding'
        assert g.require_original_completion_or_publication(outcome)
        ticket=g._ticket(outcome)
        record=g._g_read(ticket,'postprocessing')
        pin=generation._record_field(record,'_pin')
        held=generation._record_field(pin,'values')
        assert len(held)==8
        assert panel._original_retry_cap(ticket) is None
        assert panel.original_retry_record_current(record) is None
        assert panel._issued_nonretry_postprocessing(record,ticket) is True
        if fault=='none':return
        entry=generation._POSTPROCESSING[id(ticket)]
        issuance=generation._POSTPROCESSING_ISSUANCE[id(ticket)]
        reader=generation.original_issued_nonretry_postprocessing
        original=sys.getprofile()
        observed=[];foreign=[]
        def mutate():
            if fault in ('pin-values','reader-return-pin'):
                object.__setattr__(pin,'values',held[:7])
            elif fault=='reader-return-registry':
                generation._POSTPROCESSING[id(ticket)]=tuple([*entry])
            elif fault=='reader-return-issuance':
                generation._POSTPROCESSING_ISSUANCE[id(ticket)]=tuple([*issuance])
        def profile(frame,event,value):
            if frame.f_code is reader.__code__ and event=='return' and value is True and not observed:
                observed.append('actual-reader-return')
                mutate()
        try:
            if fault=='copy-record':object.__setattr__(ticket,'postprocessing',copy(record))
            elif fault=='copy-pin':object.__setattr__(record,'_pin',copy(pin))
            elif fault=='pin-values':mutate()
            elif fault=='foreign-reader':
                def changed(*args,**kwargs):
                    foreign.append('called')
                    return True
                generation.original_issued_nonretry_postprocessing=changed
            else:
                assert original is None
                sys.setprofile(profile)
            with pytest.raises(ValueError):panel._original_retry_cap(ticket)
            assert foreign==[]
            if fault.startswith('reader-return'):assert observed==['actual-reader-return']
        finally:
            sys.setprofile(original)
            generation.original_issued_nonretry_postprocessing=reader
            object.__setattr__(ticket,'postprocessing',record)
            object.__setattr__(record,'_pin',pin)
            object.__setattr__(pin,'values',held)
            generation._POSTPROCESSING[id(ticket)]=entry
            generation._POSTPROCESSING_ISSUANCE[id(ticket)]=issuance
        assert len(bundle.state['requests'])==5 and not bundle.client._attempt_reservation_store.pending()


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['erase-marker','copy-pin','copy-record','truncate-six'])
def test_actual_original_retry_cannot_be_downgraded_to_scalar(
        sdk_clients,tmp_path,monkeypatch,fault):
    observed=[]
    actual_retry(sdk_clients,tmp_path,monkeypatch,'confirmed-abort',
        issuance_observations=observed)
    assert len(observed)==1
    ticket,record,pin=observed[0]
    held=generation._record_field(pin,'values')
    assert len(held)==7 and held[6][0]=='original-panel-publication-retry'
    assert generation.original_issued_nonretry_postprocessing(record,ticket) is False
    try:
        if fault=='truncate-six':object.__setattr__(pin,'values',held[:6])
        elif fault=='erase-marker':object.__setattr__(pin,'values',held[:6]+(None,))
        elif fault=='copy-pin':
            replacement=copy(pin)
            object.__setattr__(replacement,'values',held[:6]+(None,))
            object.__setattr__(record,'_pin',replacement)
        else:
            replacement=copy(record)
            replacement_pin=copy(pin)
            object.__setattr__(replacement_pin,'values',held[:6]+(None,))
            object.__setattr__(replacement,'_pin',replacement_pin)
            object.__setattr__(ticket,'postprocessing',replacement)
        selected=g._g_read(ticket,'postprocessing')
        assert panel._issued_nonretry_postprocessing(selected,ticket) is False
        assert panel.original_retry_record_current(selected) is False
        expected=('original_panel_retry_record_shape' if fault=='truncate-six'
            else 'original_panel_retry_record_marker')
        with pytest.raises(ValueError,match=expected):
            panel._original_retry_cap(ticket)
    finally:
        object.__setattr__(ticket,'postprocessing',record)
        object.__setattr__(record,'_pin',pin)
        object.__setattr__(pin,'values',held)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('which',['registry','issuance'])
@pytest.mark.parametrize('when',['before-reader','reader-return'])
def test_actual_identity_map_foreign_collision_runs_no_equality(sdk_clients,tmp_path,which,when):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        assert run_native(runtime,config,result,[lead])==[]
        outcome=result.outcomes[0]
        assert outcome.status=='finding' and g.require_original_completion_or_publication(outcome)
        ticket=g._ticket(outcome)
        record=g._g_read(ticket,'postprocessing')
        registry=(generation._POSTPROCESSING if which=='registry' else generation._POSTPROCESSING_ISSUANCE)
        saved=dict.copy(registry)
        touched=[];observed=[]
        class Collision:
            def __hash__(self):return id(ticket)
            def __eq__(self,other):
                touched.append('foreign-equality')
                return False
        foreign=Collision()
        def insert():
            # Setup insertion is outside measured lookup; discard its comparisons.
            registry[foreign]=object()
            touched.clear()
        reader=generation.original_issued_nonretry_postprocessing
        original=sys.getprofile()
        def profile(frame,event,value):
            if frame.f_code is reader.__code__ and event=='return' and value is True and not observed:
                observed.append('actual-original-reader-return')
                insert()
        try:
            if when=='before-reader':insert()
            else:
                assert original is None
                sys.setprofile(profile)
            if when=='before-reader':
                assert generation.original_issued_nonretry_postprocessing(record,ticket) is False
            with pytest.raises(ValueError,match='original_panel_postprocessing_definition_changed'):
                panel._original_retry_cap(ticket)
            assert touched==[]
            if when=='reader-return':assert observed==['actual-original-reader-return']
        finally:
            sys.setprofile(original)
            dict.clear(registry)
            dict.update(registry,saved)
        assert len(bundle.state['requests'])==5 and not bundle.client._attempt_reservation_store.pending()
