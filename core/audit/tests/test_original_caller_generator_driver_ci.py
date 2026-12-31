"""Caller-generation SDK profile hooks preserve code and globals identity.

Only the installed profile callback is chained; production methods are not
wrapped. Initial ``None`` hooks retain their original meaning.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from types import CodeType, FunctionType, ModuleType
import sys
import threading
import pytest
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as caller
from core.audit import original_study_failure_data as failure
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests import _targeted_frame_observer as targeted
from core.audit.tests.test_original_caller_panel_continuation_sdk import (
    test_actual_original_caller_panel_keeps_reservation_and_both_histories as exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def chain(monkeypatch, injection):
    assert sys.getprofile() is None and threading.getprofile() is None
    system, threads = sys.setprofile, threading.setprofile
    code, = (c for c in exercise.__code__.co_consts if type(c) is CodeType and c.co_name == 'observe')
    hooks = {}
    seen = {'entered': False, 'retired': False, 'foreign': 0, 'injected': False}
    def rewrite(callback):
        if not (type(callback) is FunctionType and callback.__code__ is code and callback.__globals__ is exercise.__globals__):
            return callback
        if id(callback) not in hooks:
            def observe(frame, event, value):
                callback(frame, event, value)
                if event == 'return' and frame.f_code is caller._MainProcessing.__enter__.__code__ and value is not None:
                    state = frame.f_locals.get('_driver_state')
                    if state is not None and state[0] is not None:
                        assert not seen['entered']
                        epoch, tokens, _ = state[0]
                        driver = frame.f_locals['_driver_frame']
                        data = state[1]
                        seen.update(entered=True, state=state, driver=driver, epoch=epoch, tokens=tokens,
                            variables=(driver.f_locals['epoch_variable'], driver.f_locals['active_variable']),
                            processing=frame.f_locals['self'], runtime=data['runtime'], config=data['config'],
                            result=data['result'], prior=data['prior'])
                if seen['entered'] and frame is seen['driver'] and event == 'return' and seen['state'][0] is None:
                    seen.update(retired=True, private=frame.f_locals.get('_caller_private_error'), public=frame.f_locals.get('_caller_public_error'))
                    assert frame.f_locals['epoch_variable'].get() is not seen['epoch']
                    assert frame.f_locals['active_variable'].get() is not seen['processing'].value
                injection(frame, event, value, seen)
            hooks[id(callback)] = callback, observe
        assert hooks[id(callback)][0] is callback
        return hooks[id(callback)][1]
    def unavailable(_observer):
        raise targeted.AllThreadMonitoringUnavailable('the chained callback needs every frame')
    with monkeypatch.context() as owned:
        # The targeted observer sees only its own functions. Without it the
        # exercise installs the profile callback that is chained here.
        owned.setattr(targeted.TargetedFrameObserver, 'start', unavailable)
        owned.setattr(sys, 'setprofile', lambda callback: system(rewrite(callback)))
        owned.setattr(threading, 'setprofile', lambda callback: threads(rewrite(callback)))
        try:
            yield seen
        finally:
            assert sys.getprofile() is None and threading.getprofile() is None
    assert sys.setprofile is system and threading.setprofile is threads and hooks


def closed(seen, error=None, prior_only=True):
    assert seen['entered'] and seen['state'][0] is None and seen['epoch'].active is False
    runtime = seen['runtime']
    assert runtime._closed and not runtime._active and not runtime._active_units
    assert not caller._ISSUED and not caller._HANDOFF_PINS and not caller._SCHEDULED
    for variable, token in zip(seen['variables'], seen['tokens']):
        with pytest.raises(RuntimeError):
            ContextVar.reset(variable, token)
    if error is not None:
        trace = BaseException.__traceback__.__get__(error)
        while trace is not None and trace.tb_frame.f_code is not exercise.__code__:
            trace = trace.tb_next
        assert trace is not None
        actual = trace.tb_frame.f_locals
        bundle = actual['bundle']; store = bundle.client._attempt_reservation_store
        assert len(bundle.state['requests']) == len(store.reported()) == len(actual['seen']['native_returns']) == 4
        assert not store.pending() and actual['seen']['runtime'] is runtime
        if prior_only:
            assert actual['seen']['booked_result'].outcomes == [actual['seen']['prior']]
        else:
            outcomes = actual['seen']['booked_result'].outcomes
            assert len(outcomes) == len(seen['selected_outcomes'])
            assert all(a is b for a, b in zip(outcomes, seen['selected_outcomes']))
        assert actual['seen']['booked_result'].total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)


@pytest.mark.slow
@pytest.mark.parametrize('fault', [None, 'counter-handoff-reservation', 'caller-after-ACK', 'owner-after-ACK', 'protected-stop'])
def test_original_driver_healthy_strict_DATA_and_budget_oracles(tmp_path, monkeypatch, sdk_clients, fault):
    exercise(tmp_path, monkeypatch, sdk_clients, fault)


@pytest.mark.slow
@pytest.mark.parametrize('mutation', ['joint', 'g', 'family', 'main', 'exit-call', 'copy', 'stale'])
def test_actual_original_driver_custody_and_cleanup(tmp_path, monkeypatch, sdk_clients, mutation):
    original_g, original_family = caller.g, caller._context_panel_family
    original_codes, original_functions = caller._CODES, caller._FUNCTIONS
    main_namespace = original_functions[0].__globals__
    original_main = main_namespace['_re_review_study_enriched']
    custody = g._CALLER_PANEL_CLASS_CUSTODY
    exit_fn = caller._MainProcessing.__exit__; defaults = exit_fn.__defaults__
    marker = KeyboardInterrupt('owned original exit CALL stop')
    cleanup, originals, stale, selected = [], [], [], []
    if mutation == 'stale':
        first = tmp_path / 'first'; first.mkdir()
        with chain(monkeypatch, lambda *args: None) as old:
            exercise(first, monkeypatch, sdk_clients, 'counter-handoff-reservation')
        stale.append(old['private']); closed(old)
    target = tmp_path / 'current'; target.mkdir()

    def foreign_main(value, outcome):
        with caller.original_caller_processing_driver(value, outcome):
            selected.append('FOREIGN_YIELDED')

    def inject(frame, event, value, seen):
        if seen['injected']:
            return
        if mutation == 'main' and event == 'call' and frame.f_code is caller._MainProcessing.__enter__.__code__:
            processing = frame.f_locals['self']
            if processing.value is None:
                return
            seen['injected'] = True
            row = caller._HANDOFF_PINS[id(processing.value)]
            caller._CODES = (foreign_main.__code__, *original_codes[1:])
            caller._FUNCTIONS = (foreign_main, original_functions[1], original_functions[2])
            main_namespace['_re_review_study_enriched'] = foreign_main
            try:
                with pytest.raises(ValueError) as caught:
                    foreign_main(processing.value, processing.outcome)
                assert type(caught.value) is ValueError and caught.value.args == ('original_caller_driver_main_changed',)
                assert caller._HANDOFF_PINS[id(processing.value)] is row and frame.f_locals['_driver_state'][0] is None
                selected.append('REFUSED')
            finally:
                caller._CODES, caller._FUNCTIONS = original_codes, original_functions
                main_namespace['_re_review_study_enriched'] = original_main
        elif mutation == 'exit-call' and seen['entered'] and event == 'call' and frame.f_code is exit_fn.__code__:
            seen['injected'] = True
            runtime = seen['runtime']; originals.append((runtime, runtime.write_artifacts))
            seen['selected_outcomes'] = tuple(seen['result'].outcomes)
            def broken_artifacts(*args, **kwargs):
                cleanup.append(True)
                raise RuntimeError('owned artifact cleanup fault')
            runtime.write_artifacts = broken_artifacts
            raise marker
        elif mutation in ('copy', 'stale') and event == 'call' and frame.f_code is caller.original_caller_driver_transport.__code__:
            seen['injected'] = True
            original = frame.f_locals['error']; selected.append(original)
            assert type(original) is failure._RequiredStudySourceFailure and frame.f_back.f_locals['source_primary'] is original
            changed = stale[0] if stale else failure._RequiredStudySourceFailure(*BaseException.args.__get__(original, type(original)))
            if not stale:
                BaseException.__cause__.__set__(changed, BaseException.__cause__.__get__(original))
                BaseException.__traceback__.__set__(changed, BaseException.__traceback__.__get__(original))
            assert changed is not original
            frame.f_locals['error'] = changed
        elif mutation in ('joint', 'g', 'family') and seen['entered'] and event == 'return' and frame.f_code is caller.publish_original_caller_panel.__code__ and value == 'committed_review_not_selected':
            seen['injected'] = True
            assert frame.f_locals['value'] is seen['processing'].value and seen['state'][0] is not None
            if mutation == 'joint':
                def foreign_resolver(*args):
                    seen['foreign'] += 1
                    return seen['driver'].f_locals['main_frame']
                row = (foreign_resolver, foreign_resolver.__code__, foreign_resolver.__globals__, None, None, None, ())
                exit_fn.__defaults__ = (*defaults[:-1], row)
                g._CALLER_PANEL_CLASS_CUSTODY = (custody[0], (*custody[1][:-1],
                    (exit_fn, exit_fn.__code__, exit_fn.__globals__, exit_fn.__defaults__, exit_fn.__kwdefaults__)))
            elif mutation == 'g':
                foreign = ModuleType('owned_foreign_g'); foreign.__dict__.update(original_g.__dict__)
                def fields(*args, **kwargs):
                    seen['foreign'] += 1
                    return original_g._read_g_fields(*args, **kwargs)
                foreign._read_g_fields = fields; caller.g = foreign
            else:
                def family(packet):
                    seen['foreign'] += 1
                    return original_family(packet)
                caller._context_panel_family = family

    try:
        with chain(monkeypatch, inject) as seen:
            if mutation == 'exit-call':
                with pytest.raises(KeyboardInterrupt) as caught:
                    exercise(target, monkeypatch, sdk_clients, None)
                assert caught.value is marker
                closed(seen, caught.value, prior_only=False)
            elif mutation in ('copy', 'stale'):
                with pytest.raises(failure._RequiredStudySourceFailure) as caught:
                    exercise(target, monkeypatch, sdk_clients, 'counter-handoff-reservation')
                assert caught.value is selected[0] and type(caught.value) is failure._RequiredStudySourceFailure
                closed(seen, caught.value)
                assert caller.original_caller_driver_transport(caught.value, seen['config'], seen['result'], seen['runtime']) is None
            else:
                exercise(target, monkeypatch, sdk_clients, None if mutation == 'main' else 'counter-handoff-reservation')
                closed(seen)
        assert seen['injected'] and seen['foreign'] == 0
        if mutation == 'main':
            assert selected == ['REFUSED']
        elif mutation == 'exit-call':
            assert cleanup
        elif mutation in ('joint', 'g', 'family'):
            assert seen['retired'] and type(seen['private']) is failure._RequiredStudySourceFailure
            assert type(seen['public']) is SourceFoundationUnavailable
            assert BaseException.__cause__.__get__(seen['private']) is seen['public']
    finally:
        caller.g, caller._context_panel_family = original_g, original_family
        caller._CODES, caller._FUNCTIONS = original_codes, original_functions
        main_namespace['_re_review_study_enriched'] = original_main
        exit_fn.__defaults__ = defaults; g._CALLER_PANEL_CLASS_CUSTODY = custody
        for runtime, method in originals:
            runtime.write_artifacts = method
