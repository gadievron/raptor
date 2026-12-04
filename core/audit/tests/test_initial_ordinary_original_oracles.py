"""UNRUN finite f738 ordinary INITIAL residual controls, actual SDK/original producers.

No completion, owner, Scope, unit, registry or ACK is constructed by these tests.
The SDK fixture retains .12 USD/30000 tokens/16 output tokens and MockTransport.
Only optional metadata is closed; deliberate faults use actual fitter/processor
boundaries and never replace a completion or family-admission predicate.
"""
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import json
from threading import Barrier
from time import monotonic

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import llm_review as review, ordinary_primary_native as native
from core.audit import collector as collector_module
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response, SOURCE_ONLY_REVIEW_SCHEMA)
from core.audit.tests.test_ordinary_primary_durable_G import actual_row, closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


# Bounded adaptation of test_ordinary_primary_durable_G.invoke_actual_processor:
# pass a REAL Collector (for nonvacuous zero-submit), retain actual wrapper and
# original make_review_fn, and expose only supported gap/config inputs.
def _invoke(runtime, config, bundle, *, configure=None, collector=None):
    for name in ('prefilter', 'triage', 'clean_check', 'sage_recall',
                 'sweep_validate_findings', 'immediate_verify', 'automatic_witnesses',
                 'dynamic_validation', 'propagate_constraints'):
        setattr(config, name, False)
    config.max_refinements = config.critique_interval = 0
    config.blind_first_pass = True
    item = {'kind':'function', 'name':'caller', 'line_start':3, 'line_end':4, 'sloc':2}
    gap = {'file':'unit.py', **item, 'force_review':True}
    checklist = {'files':[{'path':'unit.py', 'items':[item]}]}
    config.inventory = checklist
    bundle.state['transform'] = _reading_response
    reviewer = make_review_fn(bundle.client,
        system_prompt='Inspect only supplied source; return bounded source-test JSON.',
        schema=SOURCE_ONLY_REVIEW_SCHEMA, escalate_clean=False)
    shared = SharedState(checklist=checklist)
    if configure is not None:
        configure(config, shared, gap)
    receipts = []
    previous = bundle.state['handler']
    def wire(request):
        receipt = primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        receipts.append(receipt)
        if previous is not None:
            previous(request)
    bundle.state['handler'] = wire
    result = orch.OrchestratorResult()
    outcome = runtime.wrap_unit(orch.review_one_function)(gap, shared, config, reviewer,
        result, start_time=monotonic(), knowledge_runtime=runtime, collector=collector)
    assert bundle.client.config.max_cost_per_scan == .12
    assert bundle.client.config.max_tokens_per_scan == 30000
    assert bundle.client.config.primary_model.max_tokens == 16
    assert bundle.client._attempt_reservation_store.pending() == []
    return outcome, result, gap, receipts


@pytest.mark.slow
def test_original_sdk_partial_primary_ACK_keeps_original_extent(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        # Replace only the fixture's whole-function wire assertion: the actual
        # SDK must receive the deliberately selected source prefix, not line4.
        def partial_wire(request):
            body = json.loads(request.content)
            user = '\n'.join(m['content'] for m in body['messages']
                if m['role']=='user' and type(m['content']) is str)
            assert 'def caller():' in user and 'return foo_t()' not in user
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row['reservation_tokens'] <= 30000
            assert 0 <= row['reservation_usd'] <= .12
        bundle.state['handler'] = partial_wire
        def prefix(config, shared, gap):
            gap['line_end'] = 3
        outcome, result, gap, receipts = _invoke(runtime, config, bundle, configure=prefix)
        assert outcome.status == 'clean' and result.outcomes == [outcome]
        assert len(receipts) == len(bundle.state['requests']) == 1
        row = actual_row(config)
        assert receipts[0].origin.line_start == receipts[0].origin.line_end == 3
        assert row.line_start == row.line_end == 3
        assert gap['line_end'] == 3
        assert primary._require_completion_or_publication(outcome)


@pytest.mark.slow
def test_original_shared_context_conflicting_real_fitter_transactions_cannot_borrow_completion(
        sdk_clients, tmp_path, monkeypatch):
    actual_formatter = review.format_context_for_prompt
    seen, errors, receipts = [], [], []
    rendezvous = Barrier(2)
    def raced(local, *args, **kwargs):
        receipt = primary.native_primary_input(local)
        assert receipt is not None
        receipts.append(receipt)
        real_sink = kwargs['primary_delivery_sink']
        # Both workers execute the actual fitter on the SAME original context
        # and share this invocation's original sink; no event is authored.
        def fit(limit):
            def observe(row):
                seen.append((limit, row['complete'], row['source_material']))
                rendezvous.wait(timeout=5)
                return real_sink(row)
            options = dict(kwargs, budget_limit=limit, primary_delivery_sink=observe)
            return actual_formatter(local, *args, **options)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(copy_context().run, fit, limit) for limit in (1, 100000)]
            values = []
            for job in jobs:
                try:
                    values.append(job.result(timeout=10))
                except primary.SourceFoundationUnavailable as error:
                    errors.append(error)
        assert sorted((limit, complete) for limit, complete, _ in seen) == [(1, False), (100000, True)]
        assert errors and len(values) == 1
        # Surface the actual original second-event refusal. Swallowing it would
        # incorrectly let whichever formatter wins choose this transaction.
        raise errors[0]
    monkeypatch.setattr(review, 'format_context_for_prompt', raced)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        with pytest.raises(KnowledgeCallRefused,
                match='ordinary_G_required_processing_ticket_unavailable') as caught:
            _invoke(runtime, config, bundle)
        assert type(caught.value) is KnowledgeCallRefused
        assert errors and str(errors[0]) == 'original_formatter_event_repeated'
        assert len(receipts) == 1 and len(seen) == 2
        assert bundle.state['requests'] == []
        assert journal.load_entries(config.out_dir, fresh=True) == []
        assert not runtime._assessment_owners.published
        assert not primary._primary_delivery_complete(receipts[0])


@pytest.mark.slow
def test_original_late_fitter_sink_cannot_refresh_completed_binding(sdk_clients, tmp_path, monkeypatch):
    actual_formatter = review.format_context_for_prompt
    actual_annotation = native.finish_original_primary_annotation
    saved, late = [], []
    def formatting(local, *args, **kwargs):
        actual_sink = kwargs['primary_delivery_sink']
        def observe(row):
            saved.append((actual_sink, row, primary.native_primary_input(local)))
            return actual_sink(row)
        return actual_formatter(local, *args, **dict(kwargs, primary_delivery_sink=observe))
    def after_original_annotation(*args, **kwargs):
        value = actual_annotation(*args, **kwargs)
        sink, row, receipt = saved[0]
        before = receipt.deliveries.rows
        # Replay the actual original fitter row AFTER real native annotation;
        # its closed transaction cannot enroll another delivery or refresh it.
        with pytest.raises(primary.SourceFoundationUnavailable):
            sink(row)
        assert receipt.deliveries.rows == before
        late.append((receipt, before))
        return value
    monkeypatch.setattr(review, 'format_context_for_prompt', formatting)
    monkeypatch.setattr(native, 'finish_original_primary_annotation', after_original_annotation)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        outcome, result, _, receipts = _invoke(runtime, config, bundle)
        assert len(late) == len(receipts) == len(bundle.state['requests']) == 1
        assert outcome.status == 'clean' and result.outcomes == [outcome]
        completion = primary._require_completion_or_publication(outcome)
        assert completion.pending.ticket.receipt is late[0][0]
        assert receipts[0].deliveries.rows == late[0][1]
        assert actual_row(config).body == outcome.body


@pytest.mark.slow
def test_original_actual_processor_held_panel_early_denial_never_submits(
        sdk_clients, tmp_path, monkeypatch):
    actual_panel = orch._multi_pass_review
    actual_submit = collector_module.Collector.submit
    entered, returned, submissions = [], [], []
    def panel(*args, **kwargs):
        # Marker BEFORE delegation makes early refusal nonvacuous.
        entered.append((args, kwargs))
        value = actual_panel(*args, **kwargs)
        returned.append(value)
        return value
    def submit(self, *args, **kwargs):
        submissions.append(args[0])
        return actual_submit(self, *args, **kwargs)
    monkeypatch.setattr(orch, '_multi_pass_review', panel)
    monkeypatch.setattr(collector_module.Collector, 'submit', submit)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        collector = collector_module.Collector(config.out_dir, config.target_path, config.out_dir.name)
        def select(config, shared, gap):
            config.review_passes = 2
        with pytest.raises(KnowledgeCallRefused,
                match='ordinary_G_required_processing_ticket_unavailable') as caught:
            _invoke(runtime, config, bundle, configure=select, collector=collector)
        assert type(caught.value) is KnowledgeCallRefused
        assert len(entered) == len(returned) == 1
        assert returned[0].status == 'error'
        assert entered[0][1]['knowledge_runtime'] is runtime
        assert bundle.state['requests'] == [] and submissions == []
        assert journal.load_entries(config.out_dir, fresh=True) == []
        assert not runtime._assessment_owners.published
        assert not runtime._assessment_owners.primary_publications
        assert bundle.client.reported_spend_usd == 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000


@pytest.mark.slow
def test_original_normal_processor_actual_wire_owner_loss_never_submits(
        sdk_clients, tmp_path, monkeypatch):
    # A held panel cannot reach a genuine owned aggregate. Exercise its lost
    # owner obligation on the actual reachable normal 1-pass producer instead.
    actual_submit = collector_module.Collector.submit
    submissions, forgotten = [], []
    def submit(self, *args, **kwargs):
        submissions.append(args[0])
        return actual_submit(self, *args, **kwargs)
    monkeypatch.setattr(collector_module.Collector, 'submit', submit)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        actual_wire = bundle.state['handler']
        def forget_actual_owner(request):
            actual_wire(request)  # Keep original quote/prompt/cap assertions.
            receipt = primary._active_primary.get()
            assert receipt is not None and receipt.runtime is runtime
            owner = receipt.owner
            registry = runtime._assessment_owners
            assert owner.registry is registry
            with registry.lock:
                assert registry.current.get(owner.occurrence) is owner
                del registry.current[owner.occurrence]
            forgotten.append((receipt, owner))
        bundle.state['handler'] = forget_actual_owner
        collector = collector_module.Collector(config.out_dir, config.target_path, config.out_dir.name)
        with pytest.raises(KnowledgeCallRefused,
                match='ordinary_G_required_native_completion_unavailable') as caught:
            _invoke(runtime, config, bundle, collector=collector)
        assert type(caught.value) is KnowledgeCallRefused
        assert len(forgotten) == len(bundle.state['requests']) == 1
        receipt, owner = forgotten[0]
        assert not receipt.current(receipt.context)
        assert runtime._assessment_owners.current.get(owner.occurrence) is not owner
        assert submissions == []
        assert journal.load_entries(config.out_dir, fresh=True) == []
        assert not runtime._assessment_owners.published
        assert not runtime._assessment_owners.primary_publications
        # Real MockTransport supplied known paid usage; custody must not be
        # refunded merely because its actual issued source owner disappeared.
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.primary_model.max_tokens == 16
