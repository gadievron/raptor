"""Failure-cleanup controls with actual runtime dispatch ledgers; no provider call."""
import pytest
from core.audit.knowledge_study import _retain_full_source_unknown
from core.audit.tests.test_study_job_runtime import owned_case as owned_case


@pytest.mark.parametrize("limit", [None, 2], ids=["uncapped", "capped"])
@pytest.mark.parametrize("debited", [False, True], ids=["before-debit", "after-debit"])
def test_full_failure_observes_the_dispatch_owning_ledger(owned_case, limit, debited):
    case = owned_case(limit=limit)
    runtime = case.runtime
    ledger = runtime._study_jobs if limit is not None else runtime._ordinary_dispatch_custody
    token, reason = runtime._begin_source_dispatch(
        requests=case.requests, packet=case.packet, jobs=case.jobs,
        owner_id="fixture-owner", ledger=ledger)
    assert token is not None and reason == ""
    assert runtime._dispatch_ledger(token) is ledger
    if debited:
        ledger.debit(token)
    primary = RuntimeError("original source failure")
    _retain_full_source_unknown(runtime, token, primary, only_if_consumed=True)
    assert bool(runtime._unknown_calls) is debited
    assert all(row["accounting_unknown"] is debited for row in ledger.snapshot()["jobs"])
    runtime.finish_source_dispatch(token)
    lease = ledger.snapshot()["leases"][0]
    assert lease["active"] is False
    assert lease["counted_admissions"] == int(debited)
    assert lease["accounting_known"] is (not debited)
    if debited:
        assert not ledger.permits_answer(token.request_ids[0], token.input_binding_ids)
        replacement, reason = ledger.begin(
            owner_id="later-owner", jobs=case.jobs, request_ids=token.request_ids,
            input_binding_ids=token.input_binding_ids, unit_caps=(5,))
        assert replacement is None and reason == "study_job_accounting_unknown"


@pytest.mark.parametrize("limit", [None, 2], ids=["uncapped", "capped"])
def test_full_failure_unconditional_retention_remains_conservative(owned_case, limit):
    case = owned_case(limit=limit)
    runtime = case.runtime
    ledger = runtime._study_jobs if limit is not None else runtime._ordinary_dispatch_custody
    token, reason = runtime._begin_source_dispatch(
        requests=case.requests, packet=case.packet, jobs=case.jobs,
        owner_id="fixture-owner", ledger=ledger)
    assert token is not None and reason == ""
    _retain_full_source_unknown(runtime, token, RuntimeError("returned work became unavailable"))
    assert set(case.keys) <= runtime._unknown_calls
    assert all(row["accounting_unknown"] for row in ledger.snapshot()["jobs"])
    runtime.finish_source_dispatch(token)
    assert ledger.snapshot()["leases"][0]["accounting_known"] is False
