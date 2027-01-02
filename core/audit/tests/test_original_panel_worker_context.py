"""Real panel task ABI controls; observations and faults issue no authority."""
from contextlib import contextmanager
import sys
import threading
from types import GetSetDescriptorType

import pytest
from core.audit import orchestrator as _bootstrap  # noqa: F401
from core.audit import ordinary_primary_publication as g, original_panel_handoff as panel
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_panel_task_lifetimes import (
    MODEL, _actual_original_workitem_frame, assert_caps_and_known,
    invoke_actual_processor, lifetime_before_factory,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,  # noqa: F401
)
from core.audit.tests.test_original_source_callee_followup import _start_callee_frame_observer
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401


@contextmanager
def _observe_actual(callback, targets):
    previous, previous_thread = sys.getprofile(), threading.getprofile()
    main = threading.get_ident()
    def observe(frame, event, value):
        prior = previous if threading.get_ident() == main else previous_thread
        if prior is not None:
            prior(frame, event, value)
        callback(frame, event, value)
    selected = _start_callee_frame_observer(observe, targets, previous, previous_thread)
    try:
        yield
    finally:
        if selected is None:
            sys.setprofile(previous)
            threading.setprofile(previous_thread)
        else:
            selected.close()


@pytest.mark.parametrize('name', [
    'capture_original_panel_submission', 'start_original_panel_task',
    'bind_original_panel_future', 'original_panel_task_quiescent',
])
def test_original_panel_lookup_preserves_requested_endpoint(name):
    # Return only the enrolled original function. No endpoint is invoked and
    # no owner/receipt/START/completion is constructed by this lookup control.
    selected = g._PANEL_LOOKUP_BINDING[2](name)
    assert selected is vars(panel)[name]
    assert selected.__name__ == name
    with pytest.raises(ValueError, match='original_panel_reader_name_not_enrolled'):
        g._PANEL_LOOKUP_BINDING[2]('prepare_context')


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_panel_start_retains_real_workitem_frame_and_future(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=65000, model_name=MODEL,
            include_unrelated=True, before_runtime_configure=lifetime_before_factory) as (runtime, config, ctx, bundle):
        observations, errors = [], []
        code = panel.start_original_panel_task.__code__
        def observe(frame, event, value):
            if frame.f_code is not code or event != 'return' or value is None:
                return
            try:
                task = frame.f_back
                actual_frame = _actual_original_workitem_frame(task)
                actual = actual_frame.f_locals['self']
                state = value[2]
                assert value[0] is panel._SUBMISSION_CONTEXT.get()
                assert state[1] == id(task)
                assert state[2][0]() is actual and state[2][1] == id(actual_frame)
                assert state[0] is actual.future
                observations.append((id(value[0]), id(actual), id(actual_frame), id(state[0])))
            except BaseException as error:
                errors.append((type(error).__name__, str(error)))
        with g._original_ordinary_g_candidate(config, runtime):
            with _observe_actual(observe, [(code, {'return'})]):
                outcome, result, _, receipts = invoke_actual_processor(runtime, config, bundle)
            assert errors == [] and len(observations) == 2
            assert len({row[0] for row in observations}) == 2
            assert result.outcomes == [outcome] and outcome.status == 'clean'
            assert len(receipts) == 2
            assert g.require_original_completion_or_publication(outcome) is not None
            rows = journal.require_complete_entries(config.out_dir)
            assert len(rows) == 1 and row_admitted(rows[0], out_dir=config.out_dir)
            assert_caps_and_known(bundle, 2)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', [
    'executor-resolver', 'executor-context-factory', 'worker-run', 'worker-prepare',
])
def test_actual_panel_worker_factory_drift_refuses_before_enqueue(
        sdk_clients, tmp_path, monkeypatch, fault):
    worker = panel._LIFETIME_CUSTODY[22][3]
    if worker is None:
        pytest.skip('WorkerContext ABI is not present in this interpreter; legacy positives run separately')
    with original_native_case(sdk_clients, tmp_path, token_cap=65000, model_name=MODEL,
            include_unrelated=True, before_runtime_configure=lifetime_before_factory) as (runtime, config, ctx, bundle):
        original_wire = bundle.state['handler']
        reviewed = {}
        with g._original_ordinary_g_candidate(config, runtime):
            prior, result, _, _ = invoke_actual_processor(runtime, config, bundle, reviewed_outcomes=reviewed)
            prior_material = g._material(prior)
            bundle.state['handler'] = original_wire
            observed, errors, foreign_calls = [], [], []
            pending_capture, capture_refusals = [], []
            code = panel.capture_original_panel_submission.__code__
            def foreign(*args, **kwargs):
                foreign_calls.append(True)
                raise AssertionError('foreign WorkerContext factory executed')
            with monkeypatch.context() as change:
                def observe(frame, event, value):
                    if frame.f_code is not code:
                        return
                    if event == 'return' and pending_capture == [id(frame)]:
                        # The original capture must really refuse the drift.
                        # Restore global class DATA only after its unwinding,
                        # so original outer FORCE cleanup can restore prior G.
                        # A persistent global definition change correctly
                        # denies even that separately authenticated cleanup.
                        capture_refusals.append((id(frame), value is None))
                        if value is not None:
                            errors.append(('UnexpectedSuccessfulCapture', 'factory drift admitted submission'))
                        if fault in ('worker-run', 'worker-prepare'):
                            change.undo()
                        pending_capture.clear()
                        return
                    if event != 'call' or observed:
                        return
                    try:
                        executor = frame.f_back.f_locals['ex']
                        assert type(executor) is worker[7][0]
                        if fault == 'executor-resolver':
                            change.setattr(executor, '_resolve_work_item_task', foreign)
                        elif fault == 'executor-context-factory':
                            change.setattr(executor, '_create_worker_context', foreign)
                        elif fault == 'worker-run':
                            change.setattr(worker[0], 'run', foreign)
                        else:
                            change.setattr(worker[0], 'prepare', classmethod(foreign))
                        observed.append(id(executor))
                        pending_capture.append(id(frame))
                    except BaseException as error:
                        errors.append((type(error).__name__, str(error)))
                with _observe_actual(observe, [(code, {'call', 'return'})]):
                    with pytest.raises((KnowledgeCallRefused, ValueError)):
                        invoke_actual_processor(runtime, config, bundle,
                            prior_result=result, reviewed_outcomes=reviewed)
            assert len(observed) == 1 and errors == [] and foreign_calls == []
            assert len(capture_refusals) == 1 and capture_refusals[0][1] is True
            assert pending_capture == []
            assert result.outcomes == [prior] and reviewed['unit.py:caller'] is prior
            assert result.reviewed == result.clean == 1 and result.errors == 0
            assert g._same_material(prior, prior_material)
            assert len(journal.require_complete_entries(config.out_dir)) == 1
            assert_caps_and_known(bundle, 2)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', ['copied-workitem-task', 'different-context', 'copied-worker-task-local'])
def test_actual_panel_start_requires_exact_context_and_task_identity(
        sdk_clients, tmp_path, fault):
    worker = panel._LIFETIME_CUSTODY[22][3]
    if worker is None:
        pytest.skip('WorkerContext ABI is not present in this interpreter; legacy positives run separately')
    with original_native_case(sdk_clients, tmp_path, token_cap=65000, model_name=MODEL,
            include_unrelated=True, before_runtime_configure=lifetime_before_factory) as (runtime, config, ctx, bundle):
        original_wire = bundle.state['handler']
        reviewed = {}
        with g._original_ordinary_g_candidate(config, runtime):
            prior, result, _, _ = invoke_actual_processor(runtime, config, bundle, reviewed_outcomes=reviewed)
            prior_material = g._material(prior)
            bundle.state['handler'] = original_wire
            observed, errors, pending = [], [], {}
            code = panel.start_original_panel_task.__code__
            def restore(frame):
                row = pending.pop(id(frame), None)
                if row is not None:
                    mapping, key, original = row
                    mapping[key] = original
            def observe(frame, event, value):
                if frame.f_code is not code:
                    return
                if event == 'return':
                    # Genuine START has refused already. Restore only the
                    # deliberate DATA fault before retained FINALLY proves
                    # actual physical exit; never forge a successful START.
                    if id(frame) in pending and value is not None:
                        errors.append(('UnexpectedSuccessfulSTART', 'DATA fault admitted START'))
                    restore(frame)
                    return
                if event != 'call':
                    return
                try:
                    task = frame.f_back
                    worker_frame = task.f_back
                    actual_frame = _actual_original_workitem_frame(task)
                    actual = actual_frame.f_locals['self']
                    if fault == 'copied-workitem-task':
                        layout = panel._LIFETIME_CUSTODY[4]
                        mapping = GetSetDescriptorType.__get__(layout[3], actual, layout[0])
                        key = 'task'
                    elif fault == 'different-context':
                        mapping, key = actual_frame.f_locals, 'ctx'
                    else:
                        mapping, key = worker_frame.f_locals, 'task'
                    original = mapping[key]
                    pending[id(frame)] = (mapping, key, original)
                    mapping[key] = object() if fault == 'different-context' else tuple(list(original))
                    observed.append(id(actual))
                except BaseException as error:
                    restore(frame)
                    errors.append((type(error).__name__, str(error)))
            try:
                with _observe_actual(observe, [(code, {'call', 'return'})]):
                    with pytest.raises((KnowledgeCallRefused, ValueError)):
                        invoke_actual_processor(runtime, config, bundle,
                            prior_result=result, reviewed_outcomes=reviewed)
            finally:
                for mapping, key, original in tuple(pending.values()):
                    mapping[key] = original
                pending.clear()
            assert observed and len(observed) <= 2 and errors == []
            assert result.outcomes == [prior] and reviewed['unit.py:caller'] is prior
            assert result.reviewed == result.clean == 1 and result.errors == 0
            assert g._same_material(prior, prior_material)
            assert len(journal.require_complete_entries(config.out_dir)) == 1
            assert_caps_and_known(bundle, 2)
