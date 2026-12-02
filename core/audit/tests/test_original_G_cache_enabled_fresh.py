"""Cache configuration is not cached completion authority; actual SDK controls."""
import copy
import pytest
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, row_admitted
from core.audit.verdict_reuse import outcome_from_entry
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def test_cache_enabled_actual_miss_is_native_G(
        sdk_clients, tmp_path, monkeypatch):
    from core.llm.tests import test_prepared_attempt_reservation as fixture
    original_config = fixture.LLMConfig
    def caching_config(**kwargs):
        kwargs["enable_caching"] = True
        kwargs["cache_dir"] = tmp_path / "owned-native-cache"
        return original_config(**kwargs)
    monkeypatch.setattr(fixture, "LLMConfig", caching_config)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle)
        assert outcome.status == "clean" and result.outcomes == [outcome]
        assert len(bundle.state["requests"]) == len(receipts) == 1
        rows = journal.load_entries(config.out_dir, fresh=True)
        assert len(rows) == 1 and row_admitted(rows[0], out_dir=config.out_dir)
        assert KEY in rows[0].review_claims
        history = copy.deepcopy(rows[0].review_claims)
        integrity = rows[0].integrity
        with pytest.raises(ValueError):
            outcome_from_entry(rows[0])
        store = bundle.client._attempt_reservation_store
        spend = store.known_spend_usd
        assert spend > 0 and store.pending() == []
        assert bundle.client.pending_usage_reservations == []
        assert not bundle.client._prepared_resource_reservations
        assert rows[0].review_claims == history and rows[0].integrity == integrity


def test_same_source_producer_actual_cache_hit_has_no_native_completion(
        sdk_clients, tmp_path, monkeypatch):
    from core.audit import primary_review_input as primary
    from core.audit import ordinary_primary_native as native
    from core.audit.tests.test_original_ordinary_source_producer import (
        _issue_original_requests, make_original_source_review)
    from core.llm.tests import test_prepared_attempt_reservation as fixture
    original_config = fixture.LLMConfig
    def caching_config(**kwargs):
        kwargs["enable_caching"] = True
        kwargs["cache_dir"] = tmp_path / "owned-source-cache"
        return original_config(**kwargs)
    monkeypatch.setattr(fixture, "LLMConfig", caching_config)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        # The source-only producer never assembles journal annotations. Both
        # invocations render the same original ctx/schema/settings, while each
        # still obtains its own genuine issued unit and source receipt.
        _issue_original_requests(runtime, config, ctx, bundle)
        assert journal.load_entries(config.out_dir, fresh=True) == []
        store = bundle.client._attempt_reservation_store
        spend = store.known_spend_usd
        assert spend > 0 and store.pending() == []
        hits = bundle.client.cache_hits
        key = ("unit.py", "caller", 3)
        calls_before = runtime._calls[key]
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        issued = []
        def actual_unit(gap):
            lease = runtime._resume_original_issued_unit(runtime._gap_key(gap))
            assert lease is not None and lease.runtime is runtime
            issued.append(lease)
            return selected(ctx, config)
        cached_outcome = runtime.wrap_unit(actual_unit)(
            {"file":"unit.py", "name":"caller", "line_start":3})
        assert len(issued) == 1 and issued[0].retired.is_set() and issued[0].lease.closed.is_set()
        assert bundle.client.cache_hits == hits + 1
        assert len(bundle.state["requests"]) == 1
        assert store.known_spend_usd == spend
        assert store.pending() == [] and bundle.client.pending_usage_reservations == []
        assert not bundle.client._prepared_resource_reservations
        assert runtime._calls[key] == calls_before + 1
        owner, receipt, retained = runtime._primary_source_observations[key]
        assert retained is cached_outcome and receipt.owner is owner
        assert native._observe_original_primary_producer(receipt, cached_outcome)["observed"] is False
        assert native.consume_original_primary_outcome(receipt, cached_outcome) is None
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(cached_outcome)
        assert journal.load_entries(config.out_dir, fresh=True) == []
