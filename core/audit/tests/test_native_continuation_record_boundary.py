"""UNRUN native contrast; existing two genuine legacy publication tests unchanged."""

import pytest
from time import monotonic
from core.audit import orchestrator, original_full_publication
from core.audit.tests.test_native_ordinary_continuation_producer import settle_original_question
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def test_native_accounting_without_semantic_job_cap_still_records_context(
        sdk_clients, tmp_path, monkeypatch):
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    with original_native_case(sdk_clients, tmp_path, study_job_call_limit=None,
                              token_cap=30000) as (runtime, config, ctx, bundle):
        key, result, _ = settle_original_question(runtime, config, ctx, bundle, monkeypatch)
        assert runtime._accounting_config is not None
        assert runtime._study_jobs is None
        actual = original_full_publication.record_original_full_continuation_context
        calls = []
        def observe(actual_runtime, actual_ctx, actual_reservation):
            calls.append((actual_runtime, actual_ctx, actual_reservation))
            return actual(actual_runtime, actual_ctx, actual_reservation)
        monkeypatch.setattr(original_full_publication, "record_original_full_continuation_context", observe)
        reservation, = runtime.ready_continuations(admission=lambda: not orchestrator._check_budget(
            config, monotonic(), result))
        enriched = dict(ctx)
        assert runtime.enrich_context(enriched, reservation)
        assert calls == [(runtime, enriched, reservation)]
        assert len(bundle.state["requests"]) == 2
        assert runtime._calls[key] == 2
        assert bundle.client._attempt_reservation_store.pending() == []


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
