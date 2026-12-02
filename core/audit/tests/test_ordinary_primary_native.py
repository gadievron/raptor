"""Actual native SDK producer attribution, deliberately no completion grant."""
from dataclasses import replace

import pytest

from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_native as native
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response, make_original_source_review,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _invoke(runtime, config, ctx, bundle, *, during_wire=None):
    bundle.state['transform'] = _reading_response
    original_handler = bundle.state['handler']
    receipts = []
    def wire(request):
        original_handler(request)
        receipt = primary.native_primary_input(ctx)
        assert receipt is not None
        receipts.append(receipt)
        if during_wire is not None:
            during_wire(receipt)
    bundle.state['handler'] = wire
    selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
    observations = []
    def actual_unit(gap):
        issued = runtime._resume_original_issued_unit(runtime._gap_key(gap))
        assert issued is not None and issued.runtime is runtime
        outcome = selected(ctx, config)
        if receipts:
            observations.append(native._observe_original_primary_producer(receipts[0], outcome))
        return outcome
    outcome = runtime.wrap_unit(actual_unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
    return outcome, receipts, observations


def test_real_sdk_normalization_and_runtime_annotation_are_causally_joined(tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert len(bundle.state['requests']) == len(receipts) == len(observations) == 1
        assert observations[0] == {'observed': True, 'authority': False,
                                   'completion_enabled': False, 'cached_supported': False}
        capture = receipts[0].deliveries.native_capture
        assert capture.state.outcome is outcome
        assert capture.state.annotation.completed
        assert capture.state.annotation.history is outcome.review_result['review_claims']
        assert capture.state.annotation.incoming is not outcome.review_result
        assert capture.state.material.result is outcome.review_result
        assert len(capture.state.observers) == len(capture.state.joined) == 1
        assert capture.state.joined[0][4] is capture.state.observers[0]
        assert capture.state.joined[0][4].issued is capture.issued
        assert capture.store is bundle.client._attempt_reservation_store
        assert capture.store.pending() == []
        assert bundle.client.reported_spend_usd > 0
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(outcome)


@pytest.mark.parametrize('change', ['copied_result', 'cached_flag', 'raw_metadata'])
def test_actual_sdk_return_cannot_be_replaced_at_coercer_join(tmp_path, sdk_clients, monkeypatch, change):
    original = native.record_original_primary_sdk_return
    def changed(client, response, result, *, cost, model):
        if change == 'copied_result':
            result = dict(result)
        elif change == 'cached_flag':
            # Real network response marked cached after its measured return;
            # not a claim this synthetic mutation exercises the cache loader.
            response.cached = True
        else:
            response.raw += ' changed after original SDK return'
        return original(client, response, result, cost=cost, model=model)
    monkeypatch.setattr(native, 'record_original_primary_sdk_return', changed)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert outcome is not None and len(bundle.state['requests']) == 1
        assert observations and observations[0]['observed'] is False
        assert observations[0]['authority'] is False
        assert receipts[0].deliveries.native_capture.state.failed is not None
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd > 0


def test_copied_capture_never_enrolls_from_equal_fields(tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        def copied(receipt):
            original = receipt.deliveries.native_capture
            duplicate = replace(original)
            assert duplicate is not original and not native._registered(duplicate)
            receipt.deliveries.native_capture = duplicate
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle, during_wire=copied)
        assert outcome is not None and len(bundle.state['requests']) == 1
        assert observations == [{'observed': False, 'authority': False}]
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.parametrize('change', ['copied_normalized', 'outcome_field', 'runtime_history'])
def test_actual_annotation_refuses_foreign_transition(tmp_path, sdk_clients, monkeypatch, change):
    if change == 'copied_normalized':
        original = native.record_original_primary_outcome
        def changed(ctx, config, result, outcome):
            original(ctx, config, result, outcome)
            outcome.review_result = dict(outcome.review_result)
        monkeypatch.setattr(native, 'record_original_primary_outcome', changed)
    else:
        original = native.finish_original_primary_annotation
        def changed(runtime, ctx, config, outcome, origin, attempt_id, event, history):
            if change == 'outcome_field':
                outcome.body += ' foreign edit before annotation'
            else:
                outcome.review_result['review_claims'] = dict(history)
            return original(runtime, ctx, config, outcome, origin, attempt_id, event, history)
        monkeypatch.setattr(native, 'finish_original_primary_annotation', changed)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert len(bundle.state['requests']) == 1
        assert observations[0]['observed'] is False and observations[0]['authority'] is False
        assert receipts[0].deliveries.native_capture.state.failed is not None
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd > 0


def test_stale_source_during_actual_wire_never_yields_producer_evidence(tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        def stale(receipt):
            (config.target_path / 'unit.py').write_text('def caller():\n    return None\n')
        from core.audit.knowledge_calls import KnowledgeCallRefused
        from core.llm.budget_errors import LLMCallAdmissionRefused
        outcome = None
        try:
            outcome, receipts, observations = _invoke(runtime, config, ctx, bundle, during_wire=stale)
        except (KnowledgeCallRefused, LLMCallAdmissionRefused):
            # A genuine original post-wire accounting/source guard may refuse
            # earlier than the optional diagnostic producer join.
            pass
        assert len(bundle.state['requests']) == 1
        if outcome is not None:
            assert observations[0]['observed'] is False and observations[0]['authority'] is False
        assert bundle.client.reported_spend_usd > 0 or bundle.client._attempt_reservation_store.pending()


def test_actual_after_wal_source_change_preserves_floor_and_refuses_wire(tmp_path, sdk_clients, monkeypatch):
    from core.audit import knowledge_resume_journal as journal
    from core.audit import knowledge_resume_runtime_hooks as hooks
    from core.audit.knowledge_calls import KnowledgeCallRefused
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        controller = hooks.original_controller(runtime)
        key = ('unit.py', 'caller', 3)
        before = controller.state.floor(key)['calls']
        original = journal.OriginalJournal._append
        changed = []
        def after_real_wal(self, kind, body, deadline):
            row = original(self, kind, body, deadline)
            if self is controller and kind == 'consumption_reserved' and not changed:
                (config.target_path / 'unit.py').write_text('def caller():\n    return None\n')
                changed.append(kind)
            return row
        monkeypatch.setattr(journal.OriginalJournal, '_append', after_real_wal)
        with pytest.raises(KnowledgeCallRefused):
            _invoke(runtime, config, ctx, bundle)
        assert changed == ['consumption_reserved']
        assert bundle.state['requests'] == []
        assert controller.state.floor(key)['calls'] >= before + 1
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd == 0


def test_copied_outcome_does_not_inherit_actual_producer(tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert observations[0]['observed'] is True
        copied = replace(outcome)
        assert copied is not outcome
        assert native._observe_original_primary_producer(receipts[0], copied)['observed'] is False
        assert native._observe_original_primary_producer(receipts[0], outcome)['observed'] is True


def test_callback_contract_flag_cannot_replace_original_private_producer(tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        bundle.state['transform'] = _reading_response
        maintained = make_original_source_review(bundle.client)
        # Invoke the actual underlying formatter/worker but bypass ONLY the new
        # private producer wrapper. Copying public flags cannot restore it.
        unselected = maintained.__wrapped__
        setattr(unselected, '_knowledge_observed_client_contract', True)
        setattr(unselected, '_knowledge_single_call_contract', True)
        selected = runtime.wrap_primary_source_review(unselected)
        receipts = []
        original_handler = bundle.state['handler']
        def wire(request):
            original_handler(request)
            receipts.append(primary.native_primary_input(ctx))
        bundle.state['handler'] = wire
        outcome = runtime.wrap_unit(lambda gap: selected(ctx, config))(
            {'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        assert len(bundle.state['requests']) == len(receipts) == 1
        assert native._observe_original_primary_producer(receipts[0], outcome)['observed'] is False
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.reported_spend_usd > 0


@pytest.mark.parametrize('stop_name', ['budget', 'admission'])
def test_post_native_return_preserves_exact_typed_stop_and_traceback(
        tmp_path, sdk_clients, monkeypatch, stop_name):
    import inspect
    from core.audit import knowledge_resume_auxiliary as auxiliary
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    stop = (LLMBudgetExceededError if stop_name == 'budget' else LLMCallAdmissionRefused)('owned typed stop')
    original = auxiliary._OriginalAuxiliaryObservation._current
    injected = []
    def at_actual_return(observer):
        frame = inspect.currentframe().f_back
        if frame.f_code.co_name == 'invoke' and frame.f_code.co_filename == native.__file__:
            injected.append(observer)
            raise stop
        return original(observer)
    monkeypatch.setattr(auxiliary._OriginalAuxiliaryObservation, '_current', at_actual_return)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        with pytest.raises(type(stop)) as caught:
            _invoke(runtime, config, ctx, bundle)
        assert caught.value is stop and len(injected) == 1
        names = []
        tb = caught.value.__traceback__
        while tb is not None:
            names.append(tb.tb_frame.f_code.co_name)
            tb = tb.tb_next
        assert 'at_actual_return' in names and 'invoke' in names
        assert len(bundle.state['requests']) == 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.parametrize('stop', [KeyboardInterrupt('owned keyboard interrupt'), SystemExit(71)])
def test_foreign_capture_state_cannot_mask_original_protected_unwind(tmp_path, sdk_clients, stop):
    saved = []
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        def fail_during_wire(receipt):
            capture = receipt.deliveries.native_capture
            saved.append(capture.state)
            object.__setattr__(capture, 'state', object())
            raise stop
        with pytest.raises(type(stop)) as caught:
            _invoke(runtime, config, ctx, bundle, during_wire=fail_during_wire)
        assert caught.value is stop and len(saved) == 1
        assert saved[0].sealed is True
        frames = []
        tb = caught.value.__traceback__
        while tb is not None:
            frames.append(tb.tb_frame.f_code.co_name)
            tb = tb.tb_next
        assert 'fail_during_wire' in frames
        assert len(bundle.state['requests']) == 1


@pytest.mark.parametrize('replace_name', ['drop_pipeline_owned', 'defang_model_fields', 'defang_model_body'])
def test_replaced_original_normalizer_cannot_authenticate_native_lineage(
        tmp_path, sdk_clients, monkeypatch, replace_name):
    from core.audit import evidence_grade
    original = getattr(evidence_grade, replace_name)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        def replacement(value):
            # Preserve API shape while altering semantics; no exception oracle.
            if replace_name == 'defang_model_body':
                return 'Foreign body replacement'
            return {'status': 'clean', 'body': 'Foreign normalizer replacement', 'reading_list': []}
        with monkeypatch.context() as scoped:
            scoped.setattr(evidence_grade, replace_name, replacement)
            outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
            assert observations[0]['observed'] is False and observations[0]['authority'] is False
        assert getattr(evidence_grade, replace_name) is original
        # Restoring the function and clearing a public mutable diagnostic flag
        # cannot erase the permanent private refusal.
        capture = receipts[0].deliveries.native_capture
        capture.state.failed = None
        assert native._observe_original_primary_producer(receipts[0], outcome)['observed'] is False
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.parametrize('change', ['raw_non_json', 'metadata_type', 'outcome_non_json'])
def test_diagnostic_contains_malformed_return_and_permanently_refuses(tmp_path, sdk_clients, change):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome, receipts, observations = _invoke(runtime, config, ctx, bundle)
        assert observations[0]['observed'] is True
        receipt = receipts[0]
        capture = receipt.deliveries.native_capture
        response = capture.state.joined[0][0]
        if change == 'raw_non_json':
            response.result['foreign'] = object()
        elif change == 'metadata_type':
            response.cost = object()
        else:
            outcome.review_result['foreign'] = object()
        denied = native._observe_original_primary_producer(receipt, outcome)
        assert denied['observed'] is False and denied['authority'] is False
        capture.state.failed = None
        assert native._observe_original_primary_producer(receipt, outcome)['observed'] is False


def test_private_one_use_join_requires_actual_annotation_and_refuses_copied_evidence(
        tmp_path, sdk_clients):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        bundle.state['transform'] = _reading_response
        saved = []
        original_handler = bundle.state['handler']
        def wire(request):
            original_handler(request)
            receipt = primary.native_primary_input(ctx)
            assert native.consume_original_primary_outcome(receipt, object()) is None
            saved.append(receipt)
        bundle.state['handler'] = wire
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        joined = []
        def actual_unit(gap):
            outcome = selected(ctx, config)
            receipt = saved[0]
            evidence = native.consume_original_primary_outcome(receipt, outcome)
            assert evidence is not None
            assert native.consume_original_primary_outcome(receipt, outcome) is None
            assert native.original_primary_outcome_identity_current(evidence, receipt, outcome)
            assert native.original_primary_outcome_physical_current(evidence, receipt, outcome)
            assert not native.original_primary_outcome_identity_current(replace(evidence), receipt, outcome)
            with pytest.raises(primary.SourceFoundationUnavailable):
                primary._require_completion_or_publication(outcome)
            joined.append((evidence, receipt, outcome))
            return outcome
        runtime.wrap_unit(actual_unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        evidence, receipt, outcome = joined[0]
        # Legitimate dispatch lease retirement does not recreate/replace owner.
        assert native.original_primary_outcome_identity_current(evidence, receipt, outcome)
        assert native.original_primary_outcome_physical_current(evidence, receipt, outcome)
        outcome.body += ' later unmeasured processing'
        assert not native.original_primary_outcome_identity_current(evidence, receipt, outcome)
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []



def test_actual_haiku_sdk_private_producer_annotation_and_one_use_join(tmp_path, sdk_clients):
    # Fixed provider/model/token limits are selected BEFORE client/runtime
    # construction. No governor is enlarged after an admission refusal.
    with original_native_case(sdk_clients, tmp_path, provider_kind="anthropic",
            model_name="claude-haiku-4-5-20251001", token_cap=30000) as (
            runtime, config, ctx, bundle):
        client = bundle.client
        assert client.config.primary_model.provider == "anthropic"
        assert client.config.primary_model.model_name == "claude-haiku-4-5-20251001"
        assert client.config.max_cost_per_scan == 0.12
        assert client.config.max_tokens_per_scan == 30000
        assert client.config.max_calls_per_scan == 8
        assert client.config.primary_model.max_tokens == 16
        bundle.state["transform"] = _reading_response
        original_handler = bundle.state["handler"]
        receipts, joins = [], []
        def wire(request):
            original_handler(request)  # Actual PreparedQuote/store/source checks.
            receipt = primary.native_primary_input(ctx)
            assert receipt is not None
            receipts.append(receipt)
        bundle.state["handler"] = wire
        selected = runtime.wrap_primary_source_review(make_original_source_review(client))
        def actual_unit(gap):
            issued = runtime._resume_original_issued_unit(runtime._gap_key(gap))
            assert issued is not None and issued.runtime is runtime
            outcome = selected(ctx, config)
            receipt, = receipts
            capture = receipt.deliveries.native_capture
            assert capture.issued is issued and capture.client is client
            assert capture.store is client._attempt_reservation_store
            assert capture.state.annotation.completed
            assert capture.state.annotation.history is outcome.review_result["review_claims"]
            assert capture.state.annotation.incoming is not outcome.review_result
            assert capture.state.material.result is outcome.review_result
            assert len(capture.state.observers) == len(capture.state.joined) == 1
            response, _, _, metadata, observer, returned, consumed, _ = capture.state.joined[0]
            assert consumed and returned and response.cached is False
            assert observer is capture.state.observers[0] and observer.issued is issued
            assert observer.client is client and observer.store is capture.store
            assert metadata[1] == "claude-haiku-4-5-20251001" and metadata[2] == "anthropic"
            assert outcome.model == metadata[1] and outcome.cost_usd == metadata[0]
            observed = native._observe_original_primary_producer(receipt, outcome)
            assert observed["observed"] is True and observed["authority"] is False
            assert observed["completion_enabled"] is False
            evidence = native.consume_original_primary_outcome(receipt, outcome)
            assert evidence is not None
            assert native.consume_original_primary_outcome(receipt, outcome) is None
            assert native.original_primary_outcome_identity_current(evidence, receipt, outcome)
            assert native.original_primary_outcome_physical_current(evidence, receipt, outcome)
            assert not native.original_primary_outcome_identity_current(replace(evidence), receipt, outcome)
            with pytest.raises(primary.SourceFoundationUnavailable):
                primary._require_completion_or_publication(outcome)
            joins.append(evidence)
            return outcome
        outcome = runtime.wrap_unit(actual_unit)({"file": "unit.py", "name": "caller", "line_start": 3})
        assert outcome.status == "clean" and len(joins) == len(receipts) == 1
        assert len(bundle.state["requests"]) == client._governed_calls == 1
        assert len(bundle.state["original_source_quote_tokens"]) == 1
        assert 0 < bundle.state["original_source_quote_tokens"][0] <= 30000
        assert client.reported_spend_usd > 0 and not client.pending_usage_reservations
        assert client._attempt_reservation_store.pending() == []
        assert client.config.max_cost_per_scan == 0.12
        assert client.config.max_tokens_per_scan == 30000
        assert client.config.max_calls_per_scan == 8
        assert client.config.primary_model.max_tokens == 16
