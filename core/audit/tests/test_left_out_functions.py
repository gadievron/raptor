"""Functions that the quick check leaves out are never shown as reviewed."""
from dataclasses import replace

import os
import pytest

from core.audit._util import _format_progress_line
from core.audit.orchestrator import (ReviewOutcome,
                                     _dead_code_reason)
from core.audit.report import _format_summary, generate_report, run_scope_coverage
from core.audit.report_document import build_audit_document
from core.audit.verdict_reuse import outcome_from_entry
from core.coverage.journal import (ReviewJournalEntry, append_entry, entry_earns_function_coverage,
                                   left_out_lines, left_out_reason, now_iso)
from core.coverage.record import build_from_journal
from core.json import save_json

SKIPS = [
    ("clean", "triage:classifier", "[triage: no sink path, no dangerous callees, small] text",
     "small, no risky call found"),
    ("clean", "triage:classifier", "[triage: generated code (header): made by a tool] text", "generated code"),
    ("clean", "prefilter:skip", "[prefilter: simple accessor (return field/constant)] text",
     "only returns a field or a constant"),
    ("clean", "mechanical:guard_sufficiency", "[guard-sufficiency: all sinks properly guarded] text",
     "all risky calls found are guarded"),
    ("dormant", "reachability:dead_code", f"[dead-code gate: {_dead_code_reason({'lexical_dead': True})}] text",
     "switched off in the source"),
    ("dormant", "reachability:dead_code",
     f"[dead-code gate: {_dead_code_reason({'module_aborts_on_load': True})}] text",
     "the file stops before it is defined"),
    ("dormant", "reachability:dead_code", f"[dead-code gate: {_dead_code_reason({'build_excluded': True})}] text",
     "not part of the build"),
    ("dormant", "reachability:binary_oracle_absent", "[triage: binary_oracle_absent (x)] text",
     "not in the compiled program"),
]


def _row(name, verdict="clean", tools=(), body="", model=None, line=1):
    return ReviewJournalEntry(
        ts=now_iso(), run_id="audit-1", file="a.c", function=name, verdict=verdict,
        source_hash="0" * 64, line_start=line, line_end=line + 3, body=body,
        evidence_tools=list(tools), model=model, producer="audit")


@pytest.mark.parametrize("verdict, tool, body, reason", SKIPS)
def test_each_way_of_leaving_out_has_its_reason_and_earns_no_coverage(verdict, tool, body, reason):
    entry = _row("f", verdict, [tool], body)
    outcome = ReviewOutcome(file="a.c", function="f", status=verdict, body=body, evidence_tool=tool)
    assert left_out_reason(entry) == left_out_reason(outcome) == reason
    assert not entry_earns_function_coverage(entry)
    line = _format_progress_line(0, 3, outcome)
    assert "left out, not reviewed" in line and "clean" not in line

    # Taken over by a later audit it is still not a review.
    again = outcome_from_entry(entry)
    assert left_out_reason(again) == reason
    stored = _row("f", verdict, [again.evidence_tool], again.body)
    assert left_out_reason(stored) == reason
    # The index of a project keeps the row without its text.
    short = _row("f", verdict, [again.evidence_tool])
    short.body_offload = {"sidecar": ""}
    assert left_out_reason(short) == left_out_reason(outcome_from_entry(short)) == "reason in the earlier audit"


def test_reviews_and_tool_results_are_not_called_left_out():
    reviewed = _row("f", model="m", body="[triage: no sink path] words of a model")
    assert left_out_reason(reviewed) == "" and entry_earns_function_coverage(reviewed)
    assert left_out_reason(outcome_from_entry(reviewed)) == ""
    for verdict in ("suspicious", "finding"):
        assert left_out_reason(_row("f", verdict, ["triage:classifier+semgrep:rule"])) == ""
    for claimed in ("llm-claimed:triage:classifier", "llm-claimed:read+triage:classifier",
                    "sage:recall:llm-claimed:x+prefilter:skip"):
        spoken = replace(reviewed, evidence_tools=[claimed])
        assert left_out_reason(spoken) == left_out_reason(outcome_from_entry(spoken)) == ""


def test_report_counts_and_coverage_keep_them_apart(tmp_path):
    append_entry(tmp_path, _row("asked", model="m", body="Looks fine."))
    append_entry(tmp_path, _row("small", tools=["triage:classifier"], body=SKIPS[0][2], line=10))
    append_entry(tmp_path, _row("getter", tools=["prefilter:skip"], body=SKIPS[2][2], line=20))
    report = generate_report(tmp_path)
    assert (report["stats"]["reviewed"], report["stats"]["clean"], report["stats"]["left_out"]) == (1, 1, 2)
    assert {row["function"] for row in report["left_out"]["functions"]} == {"small", "getter"}
    text = _format_summary(report)
    assert "Functions LLM-reviewed: 1" in text and "  Clean: 1" in text
    assert "2 functions left out by the quick check, not reviewed by a model" in text
    assert "--pin FILE:FUNCTION" in text
    save_json(tmp_path / "gaps.json", {"count": 4, "gaps": [
        {"file": "a.c", "name": name, "line_start": line}
        for name, line in (("asked", 1), ("small", 10), ("getter", 20), ("open", 30))]})
    assert run_scope_coverage(tmp_path) == (1, 4)
    assert run_scope_coverage(tmp_path, due_only=True) == (1, 2)
    document = str(build_audit_document(report, tmp_path))
    assert "1 of 3 (33.3%)" in document and "2 (not reviewed)" in document

    record = build_from_journal(tmp_path)
    assert [row["function"] for row in record["functions_analysed"]] == ["asked"]


def test_a_twice_reused_review_without_a_model_name():
    review = _row("f", body="Looks fine.")          # default model, no name recorded
    assert left_out_reason(review) == ""
    once = outcome_from_entry(review)
    stored = _row("f", tools=[once.evidence_tool], body="")
    stored.body_offload = {"sidecar": ""}
    assert left_out_reason(stored) == ""


def test_nothing_is_said_when_nothing_was_left_out():
    assert left_out_lines([]) == left_out_lines({}) == []
    assert left_out_lines(["generated code"])[0].startswith("1 function left out")


def test_after_a_resume_only_its_own_reviews_settle_the_queue(tmp_path):
    append_entry(tmp_path, _row("asked", model="m", body="Looks fine."))
    save_json(tmp_path / "gaps.json", {"count": 2, "gaps": [
        {"file": "a.c", "name": "asked", "line_start": 1}, {"file": "a.c", "name": "open", "line_start": 30}]})
    assert run_scope_coverage(tmp_path, due_only=True) == (1, 2)
    # The queue was planned anew, so the older row is about other source.
    save_json(tmp_path / ".raptor-run.json", {"extra": {"resumes": [
        {"ts": now_iso().replace("Z", "+00:00"), "segment": 2}]}})
    # Until the new queue is written, the old figures stay.
    os.utime(tmp_path / "gaps.json", (1, 1))
    assert run_scope_coverage(tmp_path, due_only=True) == (1, 2)
    os.utime(tmp_path / "gaps.json")
    assert run_scope_coverage(tmp_path, due_only=True) == (0, 2)
    append_entry(tmp_path, _row("open", model="m", body="Looks fine.", line=30))
    assert run_scope_coverage(tmp_path, due_only=True) == (1, 2)
