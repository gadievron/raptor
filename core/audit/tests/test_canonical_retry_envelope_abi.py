"""Genuine two-SDK canonical retry; shared envelope distinguishes original issuer."""
from copy import copy

import pytest
from core.audit.tests.test_original_panel_canonical_retry import (
    test_actual_panel_canonical_retry_uses_new_G_after_only_confirmed_durable_abort as actual_retry,
    sdk_clients as sdk_clients,  # noqa: F401
)
from core.audit import ordinary_generation_transition as generation
from core.audit import ordinary_primary_publication as g


@pytest.mark.slow
@pytest.mark.parametrize('fault',['healthy','copied-pin','copied-record','erased-marker',
    'truncated-six','foreign-binary'])
def test_actual_retry_seventh_field_is_not_a_binary_capability(
        sdk_clients,tmp_path,monkeypatch,fault):
    observed=[];callbacks=[]
    class Foreign:
        def __getattribute__(self,name):
            callbacks.append(name)
            raise AssertionError('foreign binary-capability getter')
        def __eq__(self,other):
            callbacks.append('eq')
            raise AssertionError('foreign binary-capability equality')
    def live(ticket):
        record=g._g_read(ticket,'postprocessing')
        pin=generation._record_field(record,'_pin')
        held=generation._record_field(pin,'values')
        binary=generation._record_field(record,'binary')
        row=generation._POSTPROCESSING_ISSUANCE[id(ticket)]
        assert row[0]() is ticket and row[1]() is record and row[2]() is pin and row[3]=='retry'
        assert len(held)==7 and held[6][0]=='original-panel-publication-retry'
        assert g._g_read(ticket,'stage')=='processed'
        assert binary is None and generation._record_field(record,'differential') is None
        assert generation.postprocessing_current(ticket,physical=False) is True
        observed.append('actual-original-installer-return-retry-current')
        if fault=='healthy':return
        try:
            if fault=='copied-pin':object.__setattr__(record,'_pin',copy(pin))
            elif fault=='copied-record':object.__setattr__(ticket,'postprocessing',copy(record))
            elif fault=='erased-marker':object.__setattr__(pin,'values',held[:6]+(None,))
            elif fault=='truncated-six':object.__setattr__(pin,'values',held[:6])
            else:
                foreign=Foreign()
                object.__setattr__(record,'binary',foreign)
                object.__setattr__(pin,'values',held[:6]+(foreign,))
            assert generation.postprocessing_current(ticket,physical=False) is False
            assert callbacks==[]
        finally:
            object.__setattr__(ticket,'postprocessing',record)
            object.__setattr__(record,'_pin',pin)
            object.__setattr__(pin,'values',held)
            object.__setattr__(record,'binary',binary)
        # The original reader can recover only the restored same live record;
        # no owner/newer generation, source, ACK, history or accounting is rolled back.
        assert generation.postprocessing_current(ticket,physical=False) is True
    actual_retry(sdk_clients,tmp_path,monkeypatch,'confirmed-abort',live_retry_checks=live)
    assert observed==['actual-original-installer-return-retry-current'] and callbacks==[]
