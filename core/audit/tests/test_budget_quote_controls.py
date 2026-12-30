"""Original SDK controls for the audit fixture's per-request accounting."""

from asyncio import CancelledError

import pytest

from core.audit.tests.test_budget_terminal import (
    _assert_budget_transport,
    _budget_fixture_cap,
    _budget_probe_body,
    _install_budget_wire,
)
from core.llm.budget_errors import LLMCallAdmissionRefused, LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import (
    _generate,
    sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.parametrize("completed_reviews", [1, 4])
def test_actual_settlements_cross_native_poll_at_intended_review(
    completed_reviews, sdk_clients, monkeypatch, tmp_path,
):
    bundle = sdk_clients(run_dir=tmp_path / "run")
    cost = bundle.provider._calculate_cost_split(1000, 3)
    cap = _budget_fixture_cap(cost, completed_reviews)
    assert 0 < cap <= 0.12
    bundle.client.config.max_cost_per_scan = cap
    _install_budget_wire(bundle, monkeypatch)
    assert not bundle.client.is_budget_exhausted()
    for index in range(completed_reviews):
        response = _generate(bundle, prompt="owned source " * 160)
        assert response.usage_reported
        assert bundle.client.is_budget_exhausted() is (index + 1 == completed_reviews)
    _assert_budget_transport(bundle)
    assert bundle.client.reported_spend_usd == pytest.approx(completed_reviews * cost)
    assert bundle.client._attempt_reservation_store.pending() == []


def test_actual_small_quote_settles_known_usage(sdk_clients, monkeypatch, tmp_path):
    bundle = sdk_clients(run_dir=tmp_path / "run")
    _install_budget_wire(bundle, monkeypatch)
    response = _generate(bundle, prompt="owned source " * 160)
    _assert_budget_transport(bundle)
    row, = bundle.state["budget_quotes"]
    assert 1003 <= row["reserved_tokens"] < 12003
    assert 0 < row["cost"] <= row["reserved_usd"] < 0.03003
    assert response.usage_reported
    assert bundle.client.reported_spend_usd == pytest.approx(row["cost"])
    assert bundle.client._attempt_reservation_store.pending() == []


def test_original_callback_failure_stays_unknown_while_next_identity_settles(
    sdk_clients, monkeypatch, tmp_path,
):
    bundle = sdk_clients(run_dir=tmp_path / "run")
    _install_budget_wire(bundle, monkeypatch)
    valid_transform = bundle.state["transform_request"]
    failure = AssertionError("owned budget response callback failure")
    entries = []

    def fail(request, response):
        entries.append(request)
        raise failure

    bundle.state["transform_request"] = fail
    with pytest.raises(Exception):
        _generate(bundle, prompt="owned source " * 160)
    assert len(entries) == 1
    assert bundle.state["transport_entries"] == 1
    assert bundle.state["transport_returns"] == 0
    assert bundle.state["transport_failures"] == [failure]
    with pytest.raises(AssertionError) as caught:
        _assert_budget_transport(bundle)
    assert caught.value is failure
    old, = bundle.client._attempt_reservation_store.pending()
    assert old["billing_state"] == "unknown"
    assert old["outcome_event"] == "attempt_failed"

    bundle.state["transform_request"] = valid_transform
    response = _generate(bundle, prompt="owned source " * 160)
    row, = bundle.state["budget_quotes"]
    assert row["attempt_id"] != old["attempt_id"]
    assert response.usage_reported
    assert bundle.client.reported_spend_usd == pytest.approx(row["cost"])
    assert bundle.client._attempt_reservation_store.pending() == [old]
    assert bundle.state["transport_entries"] == 2
    assert bundle.state["transport_returns"] == 1
    # The earlier genuine fault remains the outside primary witness.
    with pytest.raises(AssertionError) as caught:
        _assert_budget_transport(bundle)
    assert caught.value is failure


def test_protected_body_stop_keeps_identity_after_original_callback_failure(
    sdk_clients, monkeypatch, tmp_path,
):
    bundle = sdk_clients(run_dir=tmp_path / "run")
    _install_budget_wire(bundle, monkeypatch)
    callback = AssertionError("owned callback fault before body stop")

    def fail(request, response):
        raise callback

    bundle.state["transform_request"] = fail
    with pytest.raises(Exception):
        _generate(bundle, prompt="owned source " * 160)
    assert bundle.state["transport_failures"] == [callback]
    assert bundle.state["transport_entries"] == 1
    assert bundle.state["transport_returns"] == 0
    old, = bundle.client._attempt_reservation_store.pending()
    assert old["billing_state"] == "unknown"
    for stop in (LLMBudgetExceededError("owned budget stop"),
                 LLMCallAdmissionRefused("owned admission stop"),
                 KeyboardInterrupt("owned interrupt"),
                 CancelledError("owned cancellation"), SystemExit(17)):
        with pytest.raises(type(stop)) as caught:
            with _budget_probe_body(bundle):
                raise stop
        assert caught.value is stop
    with pytest.raises(AssertionError) as caught:
        with _budget_probe_body(bundle):
            raise AssertionError("secondary body assertion")
    assert caught.value is callback
    assert bundle.client._attempt_reservation_store.pending() == [old]
