"""Original cold copy metadata; real copied capabilities retain no authority."""
from copy import copy
import copyreg

import pytest
from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import original_differential_ownership as differential
from core.audit import primary_review_input as primary
from core.audit.tests.test_original_differential_native import native_family, run_native, native_rows
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401


def test_original_copy_cache_is_initialized_before_class_custody():
    assert g._original_differential_definition_current() is True
    rows=differential._COPY_CACHE_CUSTODY
    assert type(rows) is tuple and rows
    assert any(row[0] is orch.ReviewOutcome for row in rows)
    assert any(row[0] is primary.PrimaryReviewInput for row in rows)
    for cls,mro,cache,names in rows:
        assert type.__getattribute__(cls,'__mro__') is mro
        assert type(cache) is list and tuple(cache)==names
        assert copyreg._slotnames(cls) is cache
    assert g._original_differential_definition_current() is True


@pytest.mark.parametrize('fault',['inplace-append','replace-list','property','foreign-item','list-subclass','delete'])
def test_late_copy_cache_mutation_is_refused_without_foreign_callbacks(fault):
    assert g._original_differential_definition_current() is True
    cls,mro,cache,names=next(row for row in differential._COPY_CACHE_CUSTODY if row[0] is orch.ReviewOutcome)
    touched=[]
    class Foreign:
        def __eq__(self,other):
            touched.append('equality')
            raise AssertionError('foreign cache equality')
        def __getattribute__(self,name):
            touched.append('getter')
            raise AssertionError('foreign cache getter')
    class ForeignList(list):
        def __iter__(self):
            touched.append('iteration')
            raise AssertionError('foreign cache iterator')
    def getter(instance):
        touched.append('property')
        raise AssertionError('foreign cache property')
    try:
        if fault=='inplace-append':cache.append('unissued_slot')
        elif fault=='replace-list':type.__setattr__(cls,'__slotnames__',list(names))
        elif fault=='property':type.__setattr__(cls,'__slotnames__',property(getter))
        elif fault=='foreign-item':cache.append(Foreign())
        elif fault=='list-subclass':type.__setattr__(cls,'__slotnames__',ForeignList(names))
        else:type.__delattr__(cls,'__slotnames__')
        assert g._original_differential_definition_current() is False
        assert touched==[]
    finally:
        cache[:]=names
        type.__setattr__(cls,'__slotnames__',cache)
    assert g._original_differential_definition_current() is True


@pytest.mark.slow
def test_actual_benign_copy_preserves_definition_and_next_sdk_but_not_capability(sdk_clients,tmp_path):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        ticket=g._ticket(originals[0])
        receipt=g._g_read(ticket,'receipt')
        before=len(native_rows(config))
        copied_outcome=copy(originals[0])
        copied_receipt=copy(receipt)
        assert copied_outcome is not originals[0] and copied_receipt is not receipt
        assert g._original_differential_definition_current() is True
        with pytest.raises(primary.SourceFoundationUnavailable):
            g.require_original_completion_or_publication(copied_outcome)
        assert primary.original_published_input_identity_current(copied_receipt,receipt.context) is False
        assert len(bundle.state['requests'])==4
        assert run_native(runtime,config,result,[lead])==[]
        outcome=result.outcomes[0]
        assert outcome is not originals[0] and outcome.status=='finding'
        assert g.require_original_completion_or_publication(outcome)
        assert len(native_rows(config))==before+1
        assert len(bundle.state['requests'])==5 and len(quotes)==5
        assert len(list((config.out_dir/'differential-witnesses').glob('*/*.json')))==4
        assert not bundle.client._attempt_reservation_store.pending() and not runtime._unknown_calls
        assert not runtime._reserving
        assert g._original_differential_definition_current() is True
