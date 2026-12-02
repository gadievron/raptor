"""Actual signed journal capacity controls; no SDK or native producer grant."""
from copy import deepcopy

from core.audit import assessment_record as records
from core.coverage import journal_mac
from core.coverage.journal import ReviewJournalEntry, append_entry, load_entries, now_iso


def _entry(out, index, *, malformed=False):
    history = {"version": 1, "role": "review-history-only", "review": {
        "attempt_id": f"{index:032x}",
        "origin": [] if malformed else {
            "pass_id": f"pass-{index}", "file": "owned.py", "function": "f",
            "line_start": 1, "line_end": 1, "source_identity": None},
        "assessment_record": {"state": "unavailable", "role": records.ROLE}},
        "intakes": [], "complete": False, "omissions": []}
    return ReviewJournalEntry(file="owned.py", function="f", verdict="suspicious",
        body="Owned historical-reader diagnostic, no model assessment.",
        run_id=out.name, run_path=str(out.resolve()), review_claims=history,
        ts=now_iso(), source_hash="", producer="audit")


def test_retained_duplicate_after_capacity_is_not_an_omitted_record(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    out = tmp_path / "run"
    out.mkdir()
    rows = [_entry(out, index) for index in range(records.MAX_RECORDS)]
    for row in [*rows, deepcopy(rows[0]), deepcopy(rows[-1]), _entry(out, records.MAX_RECORDS)]:
        append_entry(out, row)
    assert all(journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
               for row in load_entries(out, fresh=True))
    projected = records._load_assessment_records(out)
    assert len(projected["records"]) == records.MAX_RECORDS
    assert projected["omitted"] == 1
    assert all(row["state"] == "unavailable" and row["authoritative"] is False
               for row in projected["records"])


def test_malformed_contributors_still_obey_capacity(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    out = tmp_path / "run"
    out.mkdir()
    for index in range(records.MAX_RECORDS + 3):
        append_entry(out, _entry(out, index, malformed=True))
    projected = records._load_assessment_records(out)
    assert len(projected["records"]) == records.MAX_RECORDS
    assert projected["omitted"] == 3
    assert all(row["reason"] == "malformed-assessment-origin" for row in projected["records"])
