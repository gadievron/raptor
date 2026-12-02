"""Actual source callback routing and enrolled binary binding refusal."""
from copy import copy
import sys
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver

import pytest

from core.audit import assessment_record, orchestrator as orch, original_binary_archive as archive
from core.audit import record, review_claims
from core.audit.tests.test_assessment_record import (
    BODY, archive_case as archive_case, intake_and_publish,
)
from core.audit.tests import test_original_native_binary_pipeline as original
from core.audit.tests.test_original_native_binary_pipeline import (
    caps, owned_executable_bytes as owned_executable_bytes,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize("fault", ["healthy", "intake_write", "copied_outcome"])
def test_actual_source_intake_does_not_probe_unrelated_binary_writer(
        archive_case, monkeypatch, fault):
    case = archive_case()
    binary_checks = []
    previous = sys.getprofile()
    check_code = archive._bindings_current.__code__
    intake_code = archive.record_original_binary_archive_intake.__code__
    def observe(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        if (event == "call" and frame.f_code is check_code
                and frame.f_back is not None and frame.f_back.f_code is intake_code):
            binary_checks.append(True)
    value = copy(case.outcome) if fault == "copied_outcome" else case.outcome
    attempted = []
    if fault == "intake_write":
        actual = record.append_audit_log
        def controlled_write(path, event):
            if event.get("action") == "returned_assessment_intake":
                attempted.append(True)
                raise OSError("controlled original source intake write failure")
            return actual(path, event)
        monkeypatch.setattr(record, "append_audit_log", controlled_write)
    sys.setprofile(observe)
    try:
        intake_and_publish(case, monkeypatch, outcome=value)
    finally:
        sys.setprofile(previous)
    data = assessment_record.load_assessment_records(case.out)
    assert binary_checks == []
    assert data["records"] and all(row["authoritative"] is False for row in data["records"])
    if fault == "healthy":
        row, = [row for row in data["records"] if row["state"] == "recorded"]
        assert row["body"] == BODY and row["claims"]
        assert row["native_sdk_attested"] is row["selected_assessment"] is False
    else:
        assert not any(row["state"] == "recorded" and row.get("claims") for row in data["records"])
    assert attempted == ([True] if fault == "intake_write" else [])


@pytest.mark.slow
def test_actual_enrolled_binary_intake_still_refuses_original_writer_drift(
        sdk_clients, tmp_path, owned_executable_bytes, monkeypatch):
    body = "Actual binary original model premise. " * 150
    hypothesis = "An unestablished entry convention remains a model claim."
    monkeypatch.setattr(original, "SOURCE_ONLY_REVIEW_SCHEMA", {
        **original.SOURCE_ONLY_REVIEW_SCHEMA,
        "properties": {**original.SOURCE_ONLY_REVIEW_SCHEMA["properties"],
                       "status": {"type": "string", "enum": ["suspicious"]},
                       "hypothesis": {"type": "string"}},
    })
    injected = []
    foreign = []
    def foreign_writer(*args, **kwargs):
        foreign.append(True)
        raise AssertionError("changed binary writer executed")
    def observe(frame, event, value):
        if (event == "return" and frame.f_code is review_claims.record_intake.__code__
                and frame.f_back is not None
                and frame.f_back.f_code is orch._verify_hypotheses_immediate.__code__
                and not injected):
            revisions = frame.f_back.f_locals["revisions"]
            assert len(revisions) == 1
            injected.append(revisions[0])
            monkeypatch.setattr(record, "append_audit_log", foreign_writer)
    with original.binary_case(sdk_clients, tmp_path, owned_executable_bytes, abi="lp64") as case:
        runtime, config, bundle, gap, checklist, module, read = case
        config.immediate_verify = False
        outcome, result, receipts = original.invoke(runtime, config, bundle, gap, checklist,
            returned_payload={"status": "suspicious", "body": body,
                              "hypothesis": hypothesis, "reading_list": []})
        assert len(bundle.state["requests"]) == len(receipts) == 1
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        config.immediate_verify = True
        actual_writer = record.append_audit_log
        observer = TargetedFrameObserver(observe,
            ((review_claims.record_intake.__code__, ('return',)),))
        observer.start()
        try:
            with pytest.raises(ValueError, match="^binary_archive_intake_binding_changed$"):
                orch._verify_hypotheses_immediate(outcome, config, orch.OrchestratorResult(),
                                                  source="", gap=gap)
        finally:
            observer.close()
            monkeypatch.setattr(record, "append_audit_log", actual_writer)
        assert len(injected) == 1 and foreign == []
        assert len(bundle.state["requests"]) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
        assert len(bundle.client._attempt_reservation_store.reported()) == 1
        assert bundle.client.reported_spend_usd > 0
        assert not any(row.get("action") == "returned_assessment_intake"
                       for row in record.load_verified_audit_log(config.out_dir))
        # The current native producer publishes through the ordinary signed G
        # lane; a refused later intake must preserve that original publication.
        from core.coverage import journal
        from core.coverage.ordinary_commit import KEY, row_admitted
        from core.audit import ordinary_primary_publication as publication
        loaded = journal.load_entries_checked(config.out_dir, fresh=True)
        assert loaded.complete and len(loaded.entries) == 1
        saved, = loaded.entries
        assert saved.body == body and saved.body == outcome.body
        assert saved.review_claims == outcome.review_result['review_claims']
        assert saved.review_claims[KEY]['version'] == 3
        assert saved.review_claims[KEY]['binary_anchor'] == saved.source_hash
        assert row_admitted(saved, out_dir=config.out_dir)
        completion = publication.require_original_completion_or_publication(outcome)
        assert completion.pending.entry.source_hash == saved.source_hash
        assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
        assert module.current() and read.current()
        caps(bundle)
    assert not archive._RETURNS and not archive._COPIES
