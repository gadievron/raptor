"""UNRUN paid-SDK callback0 controls for original definition endpoint bindings.

Mutations occur only after a genuine physical read with real native evidence.
No private catalog, issuer, receipt, completion or accounting row is populated.
"""
import sys

import pytest

from core.audit import original_binary_input as binary
from core.audit import ordinary_primary_native as native
from core.audit import primary_review_input as primary
from core.audit import binary_context
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.audit.assessment_publication import _RUN_OWNER_LOCK
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor, closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes, binary_case, invoke, caps
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


CALLBACKS=[]


def _start_endpoint_return_observer(callback, checker_code, accessor_code, previous):
    """Keep prior-profile forwarding order; otherwise target exact return codes."""
    if previous is not None:
        sys.setprofile(callback)
        return None
    return TargetedFrameObserver(
        callback,
        ((checker_code, frozenset({'return'})),
         (accessor_code, frozenset({'return'}))),
    ).start()


def foreign_reader(*args,**kwargs):
    # No closure: the code is also valid for an exact __code__ replacement.
    from core.audit.tests import test_original_native_binary_endpoint_metadata as own
    own.CALLBACKS.append(('reader',own._RUN_OWNER_LOCK._is_owned()))
    return True


class ForeignDefault:
    def __bool__(self):
        CALLBACKS.append(('default-bool',_RUN_OWNER_LOCK._is_owned()))
        return True
    def __eq__(self,other):
        CALLBACKS.append(('default-eq',_RUN_OWNER_LOCK._is_owned()))
        return True


@pytest.mark.parametrize('traffic',['ordinary',pytest.param('binary',marks=pytest.mark.slow)])
@pytest.mark.parametrize('endpoint',['is_binary_source','binary_native_current','original_binary_postloop_current'])
@pytest.mark.parametrize('mutation',['replacement','code','kwdefaults'])
def test_actual_paid_source_read_endpoint_drift_never_executes_callback_or_ACK(
        sdk_clients,tmp_path,owned_executable_bytes,traffic,endpoint,mutation,window="physical"):
    CALLBACKS.clear()
    case=(original_native_case(sdk_clients,tmp_path,token_cap=30000)
          if traffic=='ordinary' else binary_case(sdk_clients,tmp_path,owned_executable_bytes))
    with case as values:
        if traffic=='ordinary':
            runtime,config,_ctx,bundle=values
        else:
            runtime,config,bundle,gap,checklist,_module,_read=values
        injected=[]
        armed=[]
        from core.audit import binary_endpoint_registry as registry
        previous=sys.getprofile()
        # Restore function metadata BEFORE the original runtime/producer exits;
        # a failed original capture must stay denied even after restoration.
        with pytest.MonkeyPatch.context() as patch:
            original=(primary.capture_source_identity if traffic=='ordinary'
                      else binary_context._target_content_sha)
            def inject_original_endpoint():
                actual=getattr(binary,endpoint)
                assert actual.__defaults__ is None and actual.__kwdefaults__ is None
                if mutation.startswith('accessor-'):
                    accessor=registry.get_original_endpoint
                    if mutation=='accessor-alias':patch.setattr(registry,'get_original_endpoint',foreign_reader)
                    elif mutation=='accessor-code':
                        patch.setattr(accessor,'__code__',accessor.__code__.replace(co_name='changed_original_accessor'))
                    else:patch.setattr(accessor,'__kwdefaults__',{'foreign':ForeignDefault()})
                elif mutation in ('replacement','joint-profile'):
                    patch.setattr(binary,endpoint,foreign_reader)
                    if mutation=='joint-profile':
                        catalog=registry.PEERS['core.audit.original_binary_input']
                        original_profiles=catalog[4][endpoint]
                        assert original_profiles[0][2] is actual
                        forged=(vars(binary),endpoint,foreign_reader,foreign_reader.__code__,
                            foreign_reader.__globals__,None,None,(),None,(),None)
                        patch.setitem(catalog[4],endpoint,(forged,))
                elif mutation=='code':
                    assert actual.__closure__ is None and foreign_reader.__closure__ is None
                    patch.setattr(actual,'__code__',foreign_reader.__code__)
                else:patch.setattr(actual,'__kwdefaults__',{'physical':ForeignDefault()})
                injected.append(actual)
            def original_return_window(frame,event,value):
                if previous is not None:previous(frame,event,value)
                if not armed or injected or event!='return':return
                selected=(frame.f_locals.get('name')==endpoint
                    or endpoint in frame.f_locals.get('names',()))
                expected_code=(registry.binding_current.__code__ if window=='checker-return'
                    else registry.get_original_endpoint.__code__)
                if frame.f_code is expected_code and selected:
                    if window=='checker-return':assert value is True
                    else:assert value[0][2] is getattr(binary,endpoint)
                    assert len(bundle.state['requests'])==1
                    assert len(bundle.client._attempt_reservation_store.reported())==1
                    inject_original_endpoint()
            def after_real_measurement(*args,**kwargs):
                measured=original(*args,**kwargs)
                frame=sys._getframe(1)
                for _ in range(40):
                    if frame is None:
                        break
                    if frame.f_code is native.original_primary_outcome_physical_current.__code__ and not injected:
                        evidence=frame.f_locals['evidence']
                        receipt=frame.f_locals['receipt']
                        assert native._evidence_issued(evidence,receipt,frame.f_locals['outcome'])
                        if window=='physical':inject_original_endpoint()
                        else:armed.append((evidence,receipt))
                        break
                    frame=frame.f_back
                return measured
            if traffic=='ordinary':
                patch.setattr(primary,'capture_source_identity',after_real_measurement)
            else:
                patch.setattr(binary_context,'_target_content_sha',after_real_measurement)
            return_observer=None
            if window!='physical':
                return_observer=_start_endpoint_return_observer(
                    original_return_window,registry.binding_current.__code__,
                    registry.get_original_endpoint.__code__,previous)
            try:
                if window!='physical':
                    print('endpoint_return_observer_mode='+(
                        return_observer.mode if return_observer is not None
                        else 'original-prior-profile'),flush=True)
                if traffic=='ordinary':
                    outcome,_result,_gap,_receipts=invoke_actual_processor(runtime,config,bundle)
                else:
                    outcome,_result,_receipts=invoke(runtime,config,bundle,gap,checklist)
            except (KnowledgeCallRefused,ValueError):
                outcome=None
            finally:
                if return_observer is not None:return_observer.close()
                else:sys.setprofile(previous)
            assert len(injected)==len(bundle.state['requests'])==1
            assert CALLBACKS==[]
            assert outcome is None or outcome.status=='error'
            assert bundle.client.reported_spend_usd>0
            assert bundle.client._attempt_reservation_store.pending()==[]
            assert journal.load_entries(config.out_dir,fresh=True)==[]
            assert not runtime._assessment_owners.primary_publications
            caps(bundle)
        # Original one-use/native refusal is not refreshed by restored code.
        if outcome is not None:
            with pytest.raises(primary.SourceFoundationUnavailable):
                primary._require_completion_or_publication(outcome)


@pytest.mark.parametrize('traffic',['ordinary',pytest.param('binary',marks=pytest.mark.slow)])
@pytest.mark.parametrize('window',['checker-return','accessor-return'])
@pytest.mark.parametrize('mutation',['replacement','code','kwdefaults','joint-profile'])
def test_actual_paid_original_endpoint_return_window_rejects_replacement_and_joint_catalog(
        sdk_clients,tmp_path,owned_executable_bytes,traffic,window,mutation):
    # Reuse the actual backend/owned native/paid SDK/physical-read body. The
    # exact checker or private accessor really returns before substitution.
    test_actual_paid_source_read_endpoint_drift_never_executes_callback_or_ACK(
        sdk_clients,tmp_path,owned_executable_bytes,traffic,'is_binary_source',mutation,window)


@pytest.mark.parametrize('traffic',['ordinary',pytest.param('binary',marks=pytest.mark.slow)])
@pytest.mark.parametrize('mutation',['accessor-alias','accessor-code','accessor-kwdefaults'])
def test_actual_paid_checker_return_revalidates_original_accessor_before_invocation(
        sdk_clients,tmp_path,owned_executable_bytes,traffic,mutation):
    test_actual_paid_source_read_endpoint_drift_never_executes_callback_or_ACK(
        sdk_clients,tmp_path,owned_executable_bytes,traffic,'is_binary_source',mutation,'checker-return')


def test_endpoint_return_observer_preserves_actual_frame_value_and_boundary():
    previous=sys.getprofile()
    if previous is not None:
        pytest.skip('no-prior-profile path requires an unoccupied profile hook')
    events=[]
    marker=object()
    def checker():
        events.append('body')
        return marker
    def accessor():
        return None
    def callback(frame,event,value):
        assert event=='return' and frame.f_code is checker.__code__
        assert value is marker
        events.append('observed')
    observer=_start_endpoint_return_observer(
        callback,checker.__code__,accessor.__code__,previous)
    assert observer is not None
    try:
        result=checker()
        events.append('caller-resumed')
        assert result is marker
        assert events==['body','observed','caller-resumed']
        assert observer.mode in ('monitoring','profile')
        print('endpoint_toy_return_observer_mode='+observer.mode,flush=True)
    finally:
        observer.close()
    assert sys.getprofile() is previous


def test_endpoint_return_observer_keeps_original_prior_profile_order():
    ambient=sys.getprofile()
    events=[]
    def checker():
        return 17
    def accessor():
        return None
    def prior(frame,event,value):
        if frame.f_code is checker.__code__ and event=='return':
            events.append(('prior',value))
    def callback(frame,event,value):
        prior(frame,event,value)
        if frame.f_code is checker.__code__ and event=='return':
            events.append(('mutation-window',value))
    sys.setprofile(prior)
    try:
        observer=_start_endpoint_return_observer(
            callback,checker.__code__,accessor.__code__,prior)
        assert observer is None and sys.getprofile() is callback
        assert checker()==17
        assert events==[('prior',17),('mutation-window',17)]
    finally:
        sys.setprofile(ambient)
    assert sys.getprofile() is ambient


def test_endpoint_return_observer_preserves_exception_unwind_return():
    previous=sys.getprofile()
    if previous is not None:
        pytest.skip('no-prior-profile path requires an unoccupied profile hook')
    events=[]
    def checker():
        raise ValueError('owned-toy-unwind')
    def accessor():
        return None
    def callback(frame,event,value):
        if frame.f_code is checker.__code__:
            assert event=='return' and value is None
            events.append('unwind')
    observer=_start_endpoint_return_observer(
        callback,checker.__code__,accessor.__code__,previous)
    assert observer is not None
    try:
        with pytest.raises(ValueError,match='owned-toy-unwind'):
            checker()
        assert events==['unwind']
    finally:
        observer.close()
    assert sys.getprofile() is previous
