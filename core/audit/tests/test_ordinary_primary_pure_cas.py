"""UNRUN genuine SDK controls for serializer-free A-F final owner CAS."""
import json
import sys

import pytest

from core.audit import ordinary_primary_native as native
from core.audit import primary_review_input as primary
from core.audit.assessment_publication import _RUN_OWNER_LOCK
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response, make_original_source_review,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.parametrize('provider,model', [
    ('openai', None), ('anthropic', 'claude-haiku-4-5-20251001'),
])
@pytest.mark.slow
def test_actual_annotation_and_consume_never_serialize_under_owner_locks(
        tmp_path, sdk_clients, monkeypatch, provider, model):
    with original_native_case(sdk_clients, tmp_path, provider_kind=provider,
            model_name=model, token_cap=40000) as (runtime, config, ctx, bundle):
        bundle.state['transform'] = _reading_response
        original_encoder = json.JSONEncoder.iterencode
        serialized = []
        def observed_encoder(self, value, *args, **kwargs):
            # Observation/delegation only: no guard, lock or producer replaced.
            assert not _RUN_OWNER_LOCK._is_owned()
            serialized.append(type(value))
            return original_encoder(self, value, *args, **kwargs)
        monkeypatch.setattr(json.JSONEncoder, 'iterencode', observed_encoder)
        original_handler = bundle.state['handler']
        receipts = []
        def wire(request):
            original_handler(request)
            receipts.append(primary.native_primary_input(ctx))
        bundle.state['handler'] = wire
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        seen = []
        codes = {native.begin_original_primary_annotation.__code__: 'begin',
            native.finish_original_primary_annotation.__code__: 'finish',
            native.consume_original_primary_outcome.__code__: 'consume'}
        def observe_original_calls(frame, event, arg):
            if event == 'call' and frame.f_code in codes:
                seen.append(codes[frame.f_code])
        def actual_unit(gap):
            outcome = selected(ctx, config)
            receipt, = receipts
            evidence = native.consume_original_primary_outcome(receipt, outcome)
            assert evidence is not None
            assert native.original_primary_outcome_identity_current(evidence, receipt, outcome)
            assert native.original_primary_outcome_physical_current(evidence, receipt, outcome)
            assert native.consume_original_primary_outcome(receipt, outcome) is None
            return outcome
        previous = sys.getprofile()
        sys.setprofile(observe_original_calls)
        try:
            outcome = runtime.wrap_unit(actual_unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        finally:
            sys.setprofile(previous)
        assert serialized and {'begin', 'finish', 'consume'} <= set(seen)
        assert outcome is not None and len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 40000
        assert bundle.client._attempt_reservation_store.pending() == []
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(outcome)  # No G enablement.


@pytest.mark.parametrize('change', ['body', 'runtime_history', 'raw_metadata'])
def test_actual_finish_physical_callback_mutation_never_rebaselines_pure_pin(
        tmp_path, sdk_clients, monkeypatch, change):
    original_finish = native.finish_original_primary_annotation
    original_source = primary.capture_source_identity
    phase = {}
    changes = []
    def during_actual_finish(runtime, ctx, config, outcome, origin, attempt_id, event, history):
        phase.update(outcome=outcome, event=event)
        try:
            return original_finish(runtime, ctx, config, outcome, origin, attempt_id, event, history)
        finally:
            phase.clear()
    def after_original_source(*args, **kwargs):
        value = original_source(*args, **kwargs)
        if phase and not changes:
            assert not _RUN_OWNER_LOCK._is_owned()
            outcome, event = phase['outcome'], phase['event']
            if change == 'body':
                outcome.body += ' changed after original physical check'
            elif change == 'runtime_history':
                outcome.review_result['review_claims']['foreign_after_physical'] = True
            else:
                row, = native._joined(event.capture)
                row[0]().raw += ' changed after physical check'
            changes.append(change)
        return value
    monkeypatch.setattr(native, 'finish_original_primary_annotation', during_actual_finish)
    monkeypatch.setattr(primary, 'capture_source_identity', after_original_source)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        bundle.state['transform'] = _reading_response
        original_handler = bundle.state['handler']
        receipts = []
        def wire(request):
            original_handler(request)
            receipts.append(primary.native_primary_input(ctx))
        bundle.state['handler'] = wire
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        evidence = []
        def actual_unit(gap):
            outcome = selected(ctx, config)
            evidence.append(native.consume_original_primary_outcome(receipts[0], outcome))
            return outcome
        outcome = runtime.wrap_unit(actual_unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        assert changes == [change] and evidence == [None]
        assert receipts[0].deliveries.native_capture.state.failed is not None
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 10000
        assert bundle.client._attempt_reservation_store.pending() == []
        assert native._observe_original_primary_producer(receipts[0], outcome)['observed'] is False


@pytest.mark.parametrize('value', [
    {'key': object()}, {'key': [0] * 20001}, {'key': 'x' * (2 * 1024 * 1024 + 1)},
    {'key': 1 << 128}, {'key': float('inf')}, {1: 'wrong key type'},
])
def test_pure_pin_retains_original_closed_data_bounds(value):
    with pytest.raises(ValueError):
        native._builtin_pin(value)


@pytest.mark.parametrize('container_kind', ['list', 'dict'])
def test_foreign_insert_during_actual_traversal_never_becomes_equality_member(container_kind):
    callbacks = []
    class Foreign:
        __hash__ = object.__hash__
        def __eq__(self, other):
            callbacks.append('eq')
            raise AssertionError('foreign equality')
        def __lt__(self, other):
            callbacks.append('lt')
            raise AssertionError('foreign ordering')
        __gt__ = __lt__
    value = ['safe'] if container_kind == 'list' else {'safe': 1}
    changed = []
    def trace(frame, event, arg):
        if (event == 'call' and frame.f_code.co_name in ('visit', 'freeze')
                and frame.f_globals is vars(native)
                and frame.f_locals.get('item') is value and not changed):
            if container_kind == 'list':
                value.append(Foreign())
            else:
                value[Foreign()] = 1
            changed.append(True)
        return trace
    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        with pytest.raises(ValueError):
            native._builtin_pin(value)
    finally:
        sys.settrace(previous)
    assert changed == [True] and callbacks == []


@pytest.mark.parametrize('field', ['response_raw', 'outcome_body', 'material_witness'])
@pytest.mark.slow
def test_actual_postphysical_injected_property_refused_without_getter(
        tmp_path, sdk_clients, monkeypatch, field):
    from core.llm.providers import StructuredResponse
    from core.audit.orchestrator import ReviewOutcome
    from core.audit.original_glance_members import _NormalizedOutcomeMaterial
    from core.audit.tests.test_ordinary_primary_native import _invoke
    original_finish, original_source = native.finish_original_primary_annotation, primary.capture_source_identity
    phase, changed, getters = [], [], []
    def finish(*args, **kwargs):
        phase.append(True)
        try:
            return original_finish(*args, **kwargs)
        finally:
            phase.clear()
    def source(*args, **kwargs):
        value = original_source(*args, **kwargs)
        if phase and not changed:
            assert not _RUN_OWNER_LOCK._is_owned()
            cls, name = {'response_raw': (StructuredResponse, 'raw'),
                'outcome_body': (ReviewOutcome, 'body'),
                'material_witness': (_NormalizedOutcomeMaterial, 'witness')}[field]
            def forbidden(self):
                getters.append(_RUN_OWNER_LOCK._is_owned())
                raise AssertionError('injected getter must never execute')
            monkeypatch.setattr(cls, name, property(forbidden), raising=False)
            changed.append(field)
        return value
    monkeypatch.setattr(native, 'finish_original_primary_annotation', finish)
    monkeypatch.setattr(primary, 'capture_source_identity', source)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert changed == [field] and getters == []
        assert observations[0]['observed'] is False
        assert receipts[0].deliveries.native_capture.state.failed is not None
        assert native.consume_original_primary_outcome(receipts[0], outcome) is None
        assert getters == [] and len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_actual_refused_result_cycle_is_not_owned_by_global_pins(tmp_path, sdk_clients, monkeypatch):
    import gc
    from weakref import ref
    from core.audit.tests.test_ordinary_primary_native import _invoke
    original = native.record_original_primary_outcome
    watched = []
    def returned(ctx, config, result, outcome):
        original(ctx, config, result, outcome)
        receipt = primary.native_primary_input(ctx)
        assert receipt is not None
        outcome.review_result['foreign'] = receipt
        watched.extend((ref(receipt), ref(receipt.deliveries.native_capture), ref(receipt.runtime), ref(outcome)))
    monkeypatch.setattr(native, 'record_original_primary_outcome', returned)
    def one_case():
        with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
            outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
            assert observations[0]['observed'] is False
            assert receipts[0].deliveries.native_capture.state.failed is not None
            assert len(bundle.state['requests']) == 1
            assert bundle.client.reported_spend_usd > 0
            assert bundle.client._attempt_reservation_store.pending() == []
            # The shared SDKMock fixture intentionally retains its last wire
            # observer; detach that test-owned receipt list before testing GC.
            bundle.state['handler'] = None
            bundle.state['transform'] = None
    one_case()
    assert len(watched) == 4
    gc.collect()
    assert all(pointer() is None for pointer in watched)


@pytest.mark.parametrize('phase', ['coercer', 'after_annotation'])
def test_actual_raw_result_and_mutable_pin_cannot_both_rebaseline_to_equal_copy(
        tmp_path, sdk_clients, monkeypatch, phase):
    from core.audit.tests.test_ordinary_primary_native import _invoke
    original = native.record_original_primary_sdk_return
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        def replace_both(receipt, response, result):
            capture = receipt.deliveries.native_capture
            row, = native._native_rows(capture)
            copied = dict(result)
            response.result = copied
            object.__setattr__(row[1](), 'value', copied)
            assert copied is not result
            return copied
        def coercer(client, response, result, *, cost, model):
            copied = replace_both(primary.native_primary_input(ctx), response, result)
            return original(client, response, copied, cost=cost, model=model)
        if phase == 'coercer':
            monkeypatch.setattr(native, 'record_original_primary_sdk_return', coercer)
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        if phase == 'after_annotation':
            assert observations[0]['observed'] is True
            row, = native._native_rows(receipts[0].deliveries.native_capture)
            replace_both(receipts[0], row[0](), native._result_value(row[1]()))
        assert native._observe_original_primary_producer(receipts[0], outcome)['observed'] is False
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client._attempt_reservation_store.pending() == []



def test_real_postphysical_toolset_mutation_never_runs_foreign_comparison(
        tmp_path, sdk_clients, monkeypatch):
    import inspect
    from core.audit.tests.test_ordinary_primary_native import _invoke
    callbacks, changed, injected, phase = [], [], [], {}
    class Foreign:
        __hash__ = object.__hash__
        def __lt__(self, other):
            callbacks.append(_RUN_OWNER_LOCK._is_owned())
            raise AssertionError('foreign tool ordering must never run')
        __gt__ = __lt__
        __eq__ = __lt__
    original_finish, original_source = native.finish_original_primary_annotation, primary.capture_source_identity
    lines, first = inspect.getsourcelines(native._outcome_pin)
    target, = [first + offset for offset, line in enumerate(lines) if 'values[name] = sorted' in line]
    def trace(frame, event, arg):
        if (event == 'line' and frame.f_code is native._outcome_pin.__code__
                and frame.f_lineno == target and frame.f_locals.get('name') == 'tools_dispatched'
                and _RUN_OWNER_LOCK._is_owned() and not injected):
            # Insert AFTER validated snapshot and BEFORE actual original sort.
            # Only the live set changes; the captured immutable tuple stays pure.
            phase['tools'].add(Foreign())
            injected.append(True)
        return trace
    def finish(runtime, ctx, config, outcome, origin, attempt_id, event, history):
        phase['outcome'] = outcome
        try:
            return original_finish(runtime, ctx, config, outcome, origin, attempt_id, event, history)
        finally:
            phase.pop('outcome', None)
    def source(*args, **kwargs):
        value = original_source(*args, **kwargs)
        if 'outcome' in phase and not changed:
            assert not _RUN_OWNER_LOCK._is_owned()
            phase['tools'] = {'safe'}
            phase['outcome'].tools_dispatched = phase['tools']
            changed.append(True)
            sys.settrace(trace)
        return value
    monkeypatch.setattr(native, 'finish_original_primary_annotation', finish)
    monkeypatch.setattr(primary, 'capture_source_identity', source)
    previous = sys.gettrace()
    try:
        with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
            outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
            assert changed == [True] and injected == [True] and callbacks == []
            assert observations[0]['observed'] is False
            assert receipts[0].deliveries.native_capture.state.failed is not None
            assert native.consume_original_primary_outcome(receipts[0], outcome) is None
            assert len(bundle.state['requests']) == 1
            assert bundle.client.reported_spend_usd > 0
            assert bundle.client.config.max_cost_per_scan == .12
            assert bundle.client._attempt_reservation_store.pending() == []
    finally:
        sys.settrace(previous)
