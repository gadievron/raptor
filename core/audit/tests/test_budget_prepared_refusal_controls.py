"""SOURCE ONLY / UNRUN: original prepared-budget observation controls."""

import pytest

from core.audit.tests.test_budget_terminal import (
    _assert_budget_transport,
    _budget_fixture_cap,
    _install_budget_wire,
)
from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import (
    _generate,
    sdk_clients as sdk_clients,
)

pytestmark = pytest.mark.fresh_process(whole_file=True)

def test_original_prepared_quote_refusal_keeps_identity_before_httpx(
    sdk_clients, monkeypatch, tmp_path,
):
    bundle = sdk_clients(run_dir=tmp_path / "run", model_name="gpt-4o",
                         token_cap=300000, cap=0.12)
    cost = bundle.provider._calculate_cost_split(1000, 3)
    cap = _budget_fixture_cap(cost, 1)
    bundle.client.config.max_cost_per_scan = cap
    _install_budget_wire(bundle, monkeypatch)
    assert not bundle.client.is_budget_exhausted()
    # Real byte-bounded prepared input is larger than this narrow cost cap;
    # no price, quote, admission or provider method is replaced.
    with pytest.raises(LLMBudgetExceededError) as caught:
        _generate(bundle, prompt="owned source " * 16000)
    row, = bundle.state["prepared_budget_observations"]
    assert row["quote"].reservation_usd > cap
    assert row["error"] is caught.value and row["returned"] is False
    assert row["identity"]["attempt_id"]
    assert bundle.state["transport_entries"] == 0
    assert bundle.state["transport_returns"] == 0
    assert bundle.state["budget_quotes"] == []
    assert bundle.client._attempt_reservation_store.pending() == []
    assert bundle.client.reported_spend_usd == 0
    with pytest.raises(LLMBudgetExceededError) as outside:
        _assert_budget_transport(bundle)
    assert outside.value is caught.value


def test_original_success_observation_binds_quote_to_durable_wire_identity(
    sdk_clients, monkeypatch, tmp_path,
):
    bundle = sdk_clients(run_dir=tmp_path / "run", model_name="gpt-4o")
    _install_budget_wire(bundle, monkeypatch)
    response = _generate(bundle, prompt="owned source " * 160)
    _assert_budget_transport(bundle)
    before, = bundle.state["prepared_budget_observations"]
    wire, = bundle.state["budget_quotes"]
    assert before["returned"] is True and before["error"] is None
    assert all(before["identity"][key] == wire[key]
               for key in ("call_id", "attempt_id", "work_id"))
    assert before["quote"].reservation_tokens == wire["reserved_tokens"]
    assert before["quote"].reservation_usd == wire["reserved_usd"]
    assert response.usage_reported
    assert bundle.client._attempt_reservation_store.pending() == []
