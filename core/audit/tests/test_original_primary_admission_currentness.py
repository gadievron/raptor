"""UNRUN: actual original factory/SDK/WAL source-currentness controls.

No fake owner, pending debit, store row, receipt, or accounting Scope is minted.
Source mutations are intentional OWN target changes. The real journal append
is delegated before the during-WAL mutation. A consumed floor is never refunded.
"""
import pytest
from core.audit import primary_review_input as primary
from core.audit import knowledge_resume_auxiliary as auxiliary
from core.audit import knowledge_resume_journal as journal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response, make_original_source_review,
)
from core.audit.tests.test_original_primary_source_foundation import original_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def invoke_actual_original(runtime, config, ctx, bundle):
    bundle.state["transform"] = _reading_response
    original = make_original_source_review(bundle.client)
    selected = runtime.wrap_primary_source_review(original)
    return runtime.wrap_unit(lambda gap: selected(ctx, config))(
        {"file": "unit.py", "name": "caller", "line_start": 3})


def observe_original_callbacks(monkeypatch):
    events = []
    original = auxiliary._OriginalAuxiliaryObservation.__call__
    def observed(self, event, client, identity, response):
        result = original(self, event, client, identity, response)
        events.append(event)
        return result
    monkeypatch.setattr(auxiliary._OriginalAuxiliaryObservation, "__call__", observed)
    return events


def test_healthy_original_source_reaches_real_store_and_mock_wire(sdk_clients, tmp_path, monkeypatch):
    events = observe_original_callbacks(monkeypatch)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        result = invoke_actual_original(runtime, config, ctx, bundle)
        assert result is not None
        assert len(bundle.state["requests"]) == 1
        assert events == ["accepted", "response"]
        assert bundle.client._attempt_reservation_store.pending() == []
        assert runtime._calls[("unit.py", "caller", 3)] == 1


@pytest.mark.parametrize("material", ["physical_source", "context_source"])
@pytest.mark.parametrize("phase", ["before_wal", "during_wal"])
def test_real_original_admission_refuses_drift_across_wal(
        sdk_clients, tmp_path, monkeypatch, material, phase):
    events = observe_original_callbacks(monkeypatch)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        key = ("unit.py", "caller", 3)
        controller = hooks.original_controller(runtime)
        assert controller is not None
        before = controller.state.floor(key)["calls"]
        phases = []
        def mutate():
            assert primary.native_primary_input(ctx) is not None
            if material == "physical_source":
                path = config.target_path / "unit.py"
                path.write_text("class foo_t:\n    pass\ndef caller():\n    return None\n")
            else:
                ctx["source"] = "def caller():\n    return None\n"
            phases.append(phase)
        if phase == "before_wal":
            original = runtime._admit_client_key
            def at_actual_admission(*args, **kwargs):
                if kwargs.get("current_input") is not None and not phases:
                    mutate()  # After real formatter; before original pre-WAL measurement.
                return original(*args, **kwargs)
            monkeypatch.setattr(runtime, "_admit_client_key", at_actual_admission)
        else:
            original = journal.OriginalJournal._append
            def after_original_wal(self, kind, body, deadline):
                result = original(self, kind, body, deadline)
                if self is controller and kind == "consumption_reserved" and not phases:
                    mutate()  # Actual successful durable append, never a fake receipt.
                return result
            monkeypatch.setattr(journal.OriginalJournal, "_append", after_original_wal)
        with pytest.raises(KnowledgeCallRefused) as caught:
            invoke_actual_original(runtime, config, ctx, bundle)
        assert type(caught.value) is KnowledgeCallRefused
        assert phases == [phase]
        assert bundle.state["requests"] == [] and events == []
        assert bundle.client._attempt_reservation_store.pending() == []
        assert runtime._calls.get(key, 0) == 0  # Native debit did not commit.
        after = controller.state.floor(key)["calls"]
        assert after == before if phase == "before_wal" else after >= before + 1
        assert primary.native_primary_input(ctx) is None


def test_reader_rechecks_invalidation_after_actual_source_measurement(tmp_path, monkeypatch):
    observed = []
    def action(path, ctx, runtime):
        receipt = primary.native_primary_input(ctx)
        assert receipt is not None
        original = primary.PrimaryReviewInput.current
        def invalidate_after_actual_read(self, context):
            result = original(self, context)
            if self is receipt:
                assert result is True
                self.deliveries.invalidated.set()
                observed.append(self)
            return result
        with monkeypatch.context() as scoped:
            scoped.setattr(primary.PrimaryReviewInput, "current", invalidate_after_actual_read)
            assert receipt.dispatch_current(ctx) is False
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary.native_primary_input(ctx)
        assert receipt.current(ctx) is True  # Source observation may remain current.
    _, config, runtime, ctx, calls, original = original_case(tmp_path, action)
    result = runtime.wrap_primary_source_review(original)(ctx, config)
    assert result is not None and len(calls) == 1 and len(observed) == 1
    assert primary._primary_delivery_observation(observed[0])["invalidated"] is True


def test_actual_sdk_boundary_source_reads_unlocked_and_validity_pure(
        sdk_clients, tmp_path, monkeypatch):
    from pathlib import Path
    from core.llm import prepared_admission
    from core.audit import knowledge_runtime
    physical, pure = [], []
    from contextvars import ContextVar
    measuring_original = ContextVar("owned_original_source_measurement", default=None)
    original_resolve = Path.resolve
    original_capture = primary.capture_source_identity
    original_current = primary.PrimaryReviewInput.current
    original_pure = primary.original_primary_admission_current
    def measured_current(receipt, context):
        token = measuring_original.set(receipt)
        try:
            return original_current(receipt, context)
        finally:
            measuring_original.reset(token)
    def measured_resolve(self, *args, **kwargs):
        receipt = measuring_original.get()
        if receipt is not None and self == receipt.config.target_path:
            # Exact selected source measurement only. Original SDK audit-log
            # output binding may legitimately resolve out_dir in its lock.
            assert prepared_admission._original_admission_callback_active_here() is False
            physical.append("resolve")
        return original_resolve(self, *args, **kwargs)
    def measured_capture(*args, **kwargs):
        receipt = measuring_original.get()
        if receipt is not None and args[:2] == (receipt.source.root, receipt.source.file):
            assert prepared_admission._original_admission_callback_active_here() is False
            physical.append("source")
        return original_capture(*args, **kwargs)
    def observed_pure(receipt, ctx):
        pure.append(prepared_admission._original_admission_callback_active_here())
        return original_pure(receipt, ctx)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        # Actual PreparedAttempt callback boundary is observed, never fabricated.
        monkeypatch.setattr(Path, "resolve", measured_resolve)
        monkeypatch.setattr(primary.PrimaryReviewInput, "current", measured_current)
        monkeypatch.setattr(primary, "capture_source_identity", measured_capture)
        monkeypatch.setattr(knowledge_runtime, "capture_source_identity", measured_capture)
        monkeypatch.setattr(primary, "original_primary_admission_current", observed_pure)
        result = invoke_actual_original(runtime, config, ctx, bundle)
        assert result is not None and len(bundle.state["requests"]) == 1
        assert "source" in physical and "resolve" in physical
        assert True in pure  # Real locked validity path was actually reached.
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.parametrize("where", ["during_actual_pre", "inside_locked_pure"])
def test_actual_pre_and_locked_pure_refuse_without_extra_native_debit(
        sdk_clients, tmp_path, monkeypatch, where):
    from core.llm import prepared_admission
    events = observe_original_callbacks(monkeypatch)
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        controller = hooks.original_controller(runtime)
        key = ("unit.py", "caller", 3)
        mutations = []
        if where == "during_actual_pre":
            original = auxiliary._OriginalAuxiliaryObservation.prepare_actual_attempt
            def after_real_pre(self, client, identity, first, admit):
                assert prepared_admission._original_admission_callback_active_here() is False
                result = original(self, client, identity, first, admit)
                assert first is True
                (config.target_path / "unit.py").write_text(
                    "class foo_t:\n    pass\ndef caller():\n    return None\n")
                mutations.append(where)
                return result
            monkeypatch.setattr(auxiliary._OriginalAuxiliaryObservation, "prepare_actual_attempt", after_real_pre)
        else:
            original = primary.original_primary_admission_current
            def at_actual_locked_validity(receipt, context):
                if prepared_admission._original_admission_callback_active_here() and not mutations:
                    context["source"] = "def caller():\n    return None\n"
                    mutations.append(where)  # Pure material drift, no locked filesystem action.
                return original(receipt, context)
            monkeypatch.setattr(primary, "original_primary_admission_current", at_actual_locked_validity)
        with pytest.raises(KnowledgeCallRefused):
            invoke_actual_original(runtime, config, ctx, bundle)
        assert mutations == [where]
        assert bundle.state["requests"] == [] and events == []
        assert runtime._calls[key] == 1  # Original initial admission consumed once.
        assert controller.state.floor(key)["calls"] == 1
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.parametrize("where", ["during_original_pre_callback", "on_actual_sdk_retry"])
def test_actual_scope_rejects_preparation_replacement_during_pre_and_retry(
        sdk_clients, tmp_path, monkeypatch, where):
    from contextvars import ContextVar
    import httpx
    from core.audit import knowledge_calls
    from core.llm import prepared_admission
    preparing = ContextVar("owned_actual_scope_preparation", default=False)
    replacements, dispatched, refused = [], [], []
    accepted_events = observe_original_callbacks(monkeypatch)
    original_pending = []
    def sdk_with_two_attempts(**kwargs):
        return sdk_clients(**{**kwargs, "retries": 2})
    with original_native_case(sdk_with_two_attempts, tmp_path) as (runtime, config, ctx, bundle):
        original_validate = knowledge_calls._Scope.validate
        original_prepare = knowledge_calls._Scope.validate_preparation
        original_dispatch = bundle.client._dispatch_prepared_attempt
        def observe_validate(scope):
            try:
                return original_validate(scope)
            except KnowledgeCallRefused as error:
                if replacements and scope is replacements[0] and scope.preparation_validity is None:
                    refused.append(error.reason)
                raise
        def mark_actual_pre(scope):
            token = preparing.set(True)
            try:
                return original_prepare(scope)
            finally:
                preparing.reset(token)
        def actual_dispatch(provider, method, args, kwargs, identity, hold, *rest, **named):
            dispatched.append(identity["attempt_id"])
            return original_dispatch(provider, method, args, kwargs, identity, hold, *rest, **named)
        monkeypatch.setattr(knowledge_calls._Scope, "validate", observe_validate)
        monkeypatch.setattr(knowledge_calls._Scope, "validate_preparation", mark_actual_pre)
        monkeypatch.setattr(bundle.client, "_dispatch_prepared_attempt", actual_dispatch)
        if where == "during_original_pre_callback":
            original = primary.PrimaryReviewInput.dispatch_current
            def replace_after_actual_measurement(receipt, context):
                result = original(receipt, context)
                if preparing.get() and not replacements:
                    assert result is True
                    assert prepared_admission._original_admission_callback_active_here() is False
                    scope = knowledge_calls._current.get()
                    assert scope is not None and scope.preparation_current()
                    replacements.append(scope)
                    scope.preparation_validity = None
                return result
            monkeypatch.setattr(primary.PrimaryReviewInput, "dispatch_current", replace_after_actual_measurement)
        else:
            def original_transport_failure(request):
                # Real HTTPX MockTransport, AFTER genuine PRE/admission/store
                # acceptance. Provider SDK internal retries are disabled by its
                # existing constructor; the actual LLMClient owns this retry.
                assert len(bundle.state["requests"]) == 1
                assert prepared_admission._original_admission_callback_active_here() is False
                scope = knowledge_calls._current.get()
                assert scope is not None and scope.preparation_current()
                row, = bundle.client._attempt_reservation_store.pending()
                assert row["attempt_id"] == dispatched[0]
                assert 0 < row["reservation_tokens"] <= bundle.client.config.max_tokens_per_scan
                assert 0 <= row["reservation_usd"] <= bundle.client.config.max_cost_per_scan
                import json
                body = json.loads(request.content)
                user = "\n".join(message["content"] for message in body["messages"]
                                 if message["role"] == "user" and type(message["content"]) is str)
                assert "def caller():" in user and "return foo_t()" in user
                original_pending.append(row)
                replacements.append(scope)
                scope.preparation_validity = None
                raise httpx.ConnectError("owned original transport connection failure", request=request)
            bundle.state["handler"] = original_transport_failure
        with pytest.raises(KnowledgeCallRefused) as caught:
            invoke_actual_original(runtime, config, ctx, bundle)
        assert type(caught.value) is KnowledgeCallRefused
        assert len(replacements) == 1 and not replacements[0].preparation_current()
        assert runtime._calls[("unit.py", "caller", 3)] == 1
        if where == "on_actual_sdk_retry":
            assert len(dispatched) == 2 and len(set(dispatched)) == 2
            assert "scope_preparation_identity_changed" in refused
            assert len(bundle.state["requests"]) == 1
            assert accepted_events == ["accepted"]  # Genuine first admission; no fake response.
            pending, = bundle.client._attempt_reservation_store.pending()
            before, = original_pending
            for field in ("attempt_id", "call_id", "work_id", "beneficiaries", "reservation_tokens"):
                assert pending[field] == before[field]
            assert pending["attempt_id"] == dispatched[0]
            assert pending["billing_state"] == "unknown" and pending["outcome_event"] == "attempt_failed"
            assert pending["reservation_tokens"] > 0
            assert any(row["attempt_id"] == dispatched[0] for row in bundle.client.pending_usage_reservations)
            controller = hooks.original_controller(runtime)
            assert controller.state.floor(("unit.py", "caller", 3))["calls"] == 1
        else:
            assert len(dispatched) == 1
            assert caught.value.reason == "scope_preparation_identity_changed"
            assert bundle.state["requests"] == [] and accepted_events == []
            assert bundle.client._attempt_reservation_store.pending() == []
