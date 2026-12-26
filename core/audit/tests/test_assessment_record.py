"""Historical callback archives through real legacy source/intake/journal APIs.

These are scripted caller-managed callbacks, not native SDK execution or billing
proof. No original private native registry, unit, reservation or completion is
fabricated. Conditional-continuation-specific integration remains a separate
explicit dependency until that feature is selected.
"""
from copy import copy, deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.audit import assessment_record as records, orchestrator as orch
from core.audit.collector import append_journal_for_outcome
from core.audit.llm_review import make_review_fn
from core.audit.record import load_verified_audit_log
from core.audit.tests.test_knowledge_runtime import _source_study_case, _consume_source_case
from core.coverage import journal_mac
from core.coverage.journal import load_entries
from core.llm.providers import StructuredResponse
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused

BODY = "Bounded historical callback assessment. " * 180 + "END-OF-RETURNED-ASSESSMENT"


@pytest.fixture
def archive_case(tmp_path, monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "LOG_DIR", tmp_path / "private-process-logs")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    from core.testing.key_metadata import _owned_test_key_metadata
    with _owned_test_key_metadata(tmp_path / "xdg", tmp_path):
        opened = []

        def make(*, mutate_response=None):
            root = tmp_path / ("source-" + str(len(opened)))
            root.mkdir()
            case = _source_study_case(root)
            _, config, _, runtime, _, _, initial_calls, _ = case
            opened.append(runtime)
            _consume_source_case(case)
            reservation, = runtime.ready_continuations(admission=lambda: True, required_calls=1)
            ctx = {"file": "owned.c", "function": "f", "line_start": 2, "line_end": 2,
                   "source": (root / "owned.c").read_text().splitlines()[1], "language": "c"}
            assert runtime.enrich_context(ctx, reservation)
            calls = []

            class Client:
                _attempt_admission_protocol = 1
                _call_cost_history = None

                def generate_structured(self, prompt, schema, **kwargs):
                    assert kwargs.pop("accounting_attempt_admission")() is True
                    assert "The target type carries length" in prompt
                    calls.append(prompt)
                    payload = {"status": "suspicious", "body": BODY,
                               "hypothesis": "An independently unresolved source concern",
                               "hypotheses": [], "cwe": "CWE-190"}
                    if mutate_response is not None:
                        mutate_response(payload)
                    return StructuredResponse(result=payload, raw="", cost=0, model="scripted-history")

            outcome = runtime.wrap_review(make_review_fn(Client(), escalate_clean=False))(ctx, config)
            outcome.line = ctx["line_start"]  # The actual orchestrator stamps the selected gap here.
            assert len(calls) == 1 and initial_calls == ["audit", "study"]
            assert not outcome.claim_refutations
            return SimpleNamespace(root=root, out=config.out_dir, config=config, runtime=runtime,
                                   reservation=reservation, ctx=ctx, outcome=outcome, calls=calls)
        try:
            yield make
        finally:
            for runtime in opened:
                runtime.close("historical-archive-control-finished")


def intake_and_publish(case, monkeypatch, *, outcome=None):
    value = case.outcome if outcome is None else outcome
    # Original IHV issues and records its own ClaimRevision objects. Only
    # unrelated engines are fenced; no source/claim/publication guard changes.
    monkeypatch.setattr(orch, "_get_llm_client", lambda config: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda cwe: [])
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *args, **kwargs: [])
    monkeypatch.setattr(orch, "_try_bound_ihv_synthesis", lambda *args, **kwargs: None)
    gap = {"file": "owned.c", "name": "f", "line_start": 2, "line_end": 2}
    returned = orch._verify_hypotheses_immediate(value, case.config, orch.OrchestratorResult(),
                                               source=case.ctx["source"], gap=gap)
    assert returned is value
    assert value.review_result["review_claims"]["intakes"]
    entry = append_journal_for_outcome(out_dir=case.out, target_path=case.root,
        run_id=case.out.name, outcome=value, gap=gap)
    assert entry is not None
    case.runtime.write_artifacts(case.out)
    assert all(journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
               for row in load_entries(case.out, fresh=True))
    return value


def test_actual_legacy_return_intake_and_mac_journal_preserve_complete_body(archive_case, monkeypatch):
    case = archive_case()
    value = intake_and_publish(case, monkeypatch)
    row, = [row for row in records.load_assessment_records(case.out)["records"]
            if row["state"] == "recorded"]
    assert len(row["body"]) > 4000 and row["body"] == BODY
    assert row["body"].endswith("END-OF-RETURNED-ASSESSMENT")
    assert row["claims"] and all(c["reference"]["revision_id"] for c in row["claims"])
    assert {s["file"] for s in row["source_inputs"]["sources"]} == {"owned.c", "types.h"}
    assert row["authoritative"] is row["native_sdk_attested"] is row["selected_assessment"] is False
    assert row["currentness"] == "historical-only-not-revalidated"
    assert value.body == BODY and not value.claim_refutations


@pytest.mark.parametrize("fault", ["missing", "tampered", "symlink", "journal_tampered"])
def test_historical_correspondence_rejects_missing_tampered_or_symlinked_bytes(
        archive_case, monkeypatch, fault):
    case = archive_case()
    intake_and_publish(case, monkeypatch)
    row, = [row for row in records.load_assessment_records(case.out)["records"]
            if row["state"] == "recorded"]
    path = case.out / row["artifact"]
    if fault == "missing":
        path.unlink()
    elif fault == "tampered":
        payload = json.loads(path.read_text()); payload["body"] = "forged"
        path.write_text(json.dumps(payload))
    elif fault == "symlink":
        sibling = case.out / "diagnostic-copy.json"
        sibling.write_bytes(path.read_bytes()); path.unlink(); path.symlink_to(sibling)
    else:
        journal = case.out / "review-journal.jsonl"
        rows = [json.loads(line) for line in journal.read_text().splitlines()]
        rows[-1]["body"] = "forged"
        journal.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
    after = records.load_assessment_records(case.out)
    assert not any(r.get("artifact") == row["artifact"] and r["state"] == "recorded" for r in after["records"])


@pytest.mark.parametrize("fault", ["copied_outcome", "intake_write"])
def test_link_requires_exact_original_callback_object_and_actual_retained_intake(
        archive_case, monkeypatch, fault):
    from core.audit import record
    case = archive_case()
    value = copy(case.outcome) if fault == "copied_outcome" else case.outcome
    if fault == "intake_write":
        actual = record.append_audit_log
        def fail(path, event):
            if event.get("action") == "returned_assessment_intake":
                raise OSError("controlled link failure")
            return actual(path, event)
        monkeypatch.setattr(record, "append_audit_log", fail)
    intake_and_publish(case, monkeypatch, outcome=value)
    data = records.load_assessment_records(case.out)
    assert data["records"]
    assert not any(row["state"] == "recorded" and row.get("claims") for row in data["records"])
    assert all(row["authoritative"] is False for row in data["records"])


@pytest.mark.parametrize("fault", ["write", "readback", "oversize", "source_drift"])
def test_optional_retention_failure_is_explicit_without_extra_callback(
        archive_case, monkeypatch, fault):
    if fault == "write":
        def refuse(*args, **kwargs): raise OSError("owned retention refusal")
        monkeypatch.setattr(records, "write_bytes_atomically", refuse)
    elif fault == "readback":
        monkeypatch.setattr(records, "open_regular_beneath", lambda *args, **kwargs: None)
    elif fault == "oversize":
        monkeypatch.setattr(records, "MAX_BODY_BYTES", 16)
    else:
        actual = records.write_bytes_atomically
        def drift(*args, **kwargs):
            answer = actual(*args, **kwargs)
            root = Path(kwargs["root"]).parent
            header = root / "types.h"
            header.write_text(header.read_text() + "\n/* actual drift */\n")
            return answer
        monkeypatch.setattr(records, "write_bytes_atomically", drift)
    case = archive_case()
    events = [e for e in case.runtime.events() if e.get("event") == "review_assessment"
              and e.get("pass_id") == case.reservation.packet.pass_id]
    assert len(events) == 1 and events[0]["assessment_record"]["state"] == "unavailable"
    assert len(case.calls) == 1 and not case.outcome.claim_refutations


@pytest.mark.parametrize("fault", ["attempt", "unicode", "missing_review", "wrong_line", "foreign_payload"])
def test_bad_retention_inputs_remain_unavailable(archive_case, fault):
    case = archive_case()
    value = copy(case.outcome)
    scope = value.review_input_scope
    history = deepcopy(value.review_result["review_claims"])
    attempt = uuid4().hex
    if fault == "attempt": attempt = "../outside"
    elif fault == "unicode": value.body = "\ud800"
    elif fault == "missing_review": history["review"] = None
    elif fault == "wrong_line": value.line += 1
    else: value.hypotheses = [object()]
    answer = records.retain_assessment(case.out, value, origin=scope.origin,
        attempt_id=attempt, history=history, inputs=scope.inputs, observed=True)
    assert answer["state"] == "unavailable"
    assert not (case.out.parent / "outside.json").exists()


def test_conflicting_authenticated_return_identity_is_not_last_wins(archive_case, monkeypatch):
    from core.audit import record
    case = archive_case(); intake_and_publish(case, monkeypatch)
    events = load_verified_audit_log(case.out)
    actual = next(row for row in events if row.get("action") == "audit_knowledge"
                  and row["knowledge_event"].get("event") == "review_assessment"
                  and row["knowledge_event"].get("pass_id") == case.reservation.packet.pass_id)
    conflicting = deepcopy(actual); conflicting["knowledge_event"]["assessment_record"] = {"state": "unavailable"}
    monkeypatch.setattr(record, "load_verified_audit_log", lambda path: [conflicting, *events])
    assert not any(row["state"] == "recorded" for row in records.load_assessment_records(case.out)["records"])


def test_malformed_history_does_not_abort_report_reader(tmp_path, monkeypatch):
    from core.audit import record
    monkeypatch.setattr(record, "load_verified_audit_log", lambda path: [
        {"action": "audit_knowledge", "knowledge_event": []},
        {"action": "audit_knowledge", "knowledge_event": {"event": "review_assessment", "pass_id": []}}])
    assert records.load_assessment_records(tmp_path)["records"] == []


def test_cancellation_during_retention_propagates_without_native_or_cost_grant(archive_case, monkeypatch):
    case = archive_case()
    scope = case.outcome.review_input_scope
    stopped = KeyboardInterrupt("controlled diagnostic cancellation")
    def interrupt(*args, **kwargs): raise stopped
    monkeypatch.setattr(records, "write_bytes_atomically", interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        records.retain_assessment(case.out, case.outcome, origin=scope.origin,
            attempt_id=uuid4().hex, history=case.outcome.review_result["review_claims"],
            inputs=scope.inputs, observed=True)
    assert caught.value is stopped and len(case.calls) == 1
    assert not case.outcome.claim_refutations


def test_authenticated_malformed_contributors_obey_display_cap(tmp_path, monkeypatch):
    from core.coverage.journal import ReviewJournalEntry, append_entry, now_iso
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    out = tmp_path / "out"; out.mkdir()
    history = {"version": 1, "role": "review-history-only", "review": {
        "attempt_id": "a" * 32, "origin": [], "assessment_record": {}},
        "intakes": [], "complete": False, "omissions": []}
    for index in range(records.MAX_RECORDS + 5):
        entry = ReviewJournalEntry(file="malformed.py", function="f" + str(index),
            verdict="suspicious", body="Controlled malformed diagnostic, not an SDK review.",
            run_id=out.name, run_path=str(out.resolve()), review_claims=history,
            ts=now_iso(), source_hash="", producer="audit")
        append_entry(out, entry)
    assert all(journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
               for row in load_entries(out, fresh=True))
    data = records.load_assessment_records(out)
    assert len(data["records"]) == records.MAX_RECORDS and data["omitted"] == 5
    assert all(row["state"] == "unavailable" and row["authoritative"] is False for row in data["records"])


@pytest.mark.parametrize("kind", [LLMBudgetExceededError, LLMCallAdmissionRefused])
def test_optional_archive_preserves_actual_typed_owner_stop_through_original_runtime(
        archive_case, monkeypatch, kind):
    stopped = kind("controlled original archive owner stop")
    writes = []
    def refuse(*args, **kwargs):
        writes.append(args[0])
        raise stopped
    monkeypatch.setattr(records, "write_bytes_atomically", refuse)
    # The unchanged fixture performs original source/study/owned continuation
    # and the real Runtime wrapper. Inject at the actual archive writer AFTER
    # that callback returned; the optional observer must not swallow this stop.
    with pytest.raises(kind) as caught:
        archive_case()
    assert caught.value is stopped
    assert len(writes) == 1
    assert writes[0].parent.name == "review-assessments"
    traceback = caught.value.__traceback__
    frames = []
    while traceback is not None:
        frames.append(traceback.tb_frame.f_code)
        traceback = traceback.tb_next
    assert refuse.__code__ in frames  # Original raising frame survives, not a new wrapper error.
