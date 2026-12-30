"""How an audit ends when its model reviews fail."""
from __future__ import annotations

from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from core.audit.report import _completeness_lines, generate_report
from core.audit.review_availability import REVIEW_NOT_RECORDED
from core.audit.review_failures import (
    FILENAME, conclude_reviews, describe_failures, load_review_failures, note_refused_review,
    note_review_result, used_up_advice,
)
from core.coverage.journal import ReviewJournalEntry, append_entry
from core.json import load_json, save_json
from core.testing.stand_in_model import StandInModel, audit_command

SOURCE = """int read_value(int *p) {
    if (!p) return *p;
    return p[0];
}
"""
STORE = """int store(char *d, const char *s, int n) {
    int i;
    for (i = 0; i <= n; i++) d[i] = s[i];
    return i;
}
"""


def _result(terminated_by="complete", outcomes=()):
    return SimpleNamespace(terminated_by=terminated_by, outcomes=list(outcomes),
                           failed_reviews={}, _lock=threading.Lock())


def _outcome(function="f", status="error", error_class="api_error", body=""):
    return SimpleNamespace(file="a.c", function=function, line=3, status=status,
                           error_class=error_class, body=body)


def _review(result, function, status, error_class=None):
    note_review_result(result, {"file": "a.c", "name": function, "line_start": 3},
                       _outcome(function, status, error_class))


def _journal(out, function, **fields):
    append_entry(out, ReviewJournalEntry(**{
        "ts": "2026-01-01T00:00:00Z", "source_hash": "0" * 64,
        "file": "a.c", "function": function, "line_start": 3, "line_end": 6,
        "verdict": "clean", "model": "m", "run_id": "this-run", "body": "checked", **fields}))


def test_all_failed_ends_as_error_and_names_the_causes(tmp_path):
    result = _result()
    _review(result, "f", "error", "api_error")
    _review(result, "g", "error", "json_parse")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "no_review_succeeded"
    failures = load_review_failures(tmp_path)
    assert failures["succeeded"] == 0
    assert describe_failures(failures) == "2 failed: api_error 1, json_parse 1"
    completeness = generate_report(tmp_path, final_status="interrupted")["completeness"]
    assert "not reviewed: no model review succeeded" in completeness["missing"]
    assert completeness["partial"] and completeness["resumable"]


def test_some_failed_stays_open_and_reports_the_number(tmp_path):
    result = _result()
    _review(result, "f", "error", "api_error")
    _review(result, "g", "clean")
    _journal(tmp_path, "g")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "reviews_missing"
    report = generate_report(tmp_path, final_status="interrupted")
    assert report["stats"]["error"] == 1 and report["stats"]["clean"] == 1
    assert "model reviews 1 failed: api_error 1" in report["completeness"]["missing"]
    assert not any("not reviewed" in label for label in report["completeness"]["missing"])


@pytest.mark.parametrize("reason", ["model_call_limit", "api_error"])
def test_the_report_advises_a_higher_limit_for_a_function_without_calls_left(tmp_path, reason):
    result = _result()
    note_refused_review(result, {"file": "a.c", "name": "f", "line_start": 3}, reason)
    _journal(tmp_path, "g")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "reviews_missing"
    text = "\n".join(_completeness_lines(generate_report(tmp_path, final_status="interrupted")))
    assert ("--unit-model-call-limit 12" in text) is (reason == "model_call_limit")
    assert bool(used_up_advice(load_review_failures(tmp_path), tmp_path)) is (reason == "model_call_limit")


def test_a_later_success_clears_the_failure(tmp_path):
    result = _result()
    _review(result, "f", "error", "timeout")
    _review(result, "f", "clean")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "complete" and not (tmp_path / FILENAME).exists()


def test_a_review_that_could_not_be_recorded_counts_as_failed(tmp_path):
    result = _result(outcomes=[_outcome(status="deferred", error_class=None,
                                        body=REVIEW_NOT_RECORDED)])
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "no_review_succeeded"


@pytest.mark.parametrize("stop", ["sigterm", "environment"])
def test_a_stopped_run_keeps_its_own_outcome(tmp_path, stop):
    result = _result(stop)
    _review(result, "f", "error", "api_error")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == stop
    assert len(load_review_failures(tmp_path)["failed"]) == 1


@pytest.mark.parametrize("stop", ["max_cost_usd", "max_seconds", "llm_budget_exceeded"])
def test_failures_and_a_spent_limit_without_success_are_an_error(tmp_path, stop):
    result = _result(stop)
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == stop  # Nothing failed: not done.
    _review(result, "f", "error", "api_error")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "no_review_succeeded"


def test_no_reviews_due_completes(tmp_path):
    result = _result(outcomes=[_outcome(status="deferred", body="another reason")])
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "complete" and not (tmp_path / FILENAME).exists()


def test_an_earlier_segment_counts(tmp_path):
    first = _result("environment")
    _review(first, "f", "error", "api_error")
    _review(first, "g", "clean")
    _journal(tmp_path, "g")
    conclude_reviews(tmp_path, first, resumed=False)
    second = _result()
    conclude_reviews(tmp_path, second, resumed=True)
    assert second.terminated_by == "reviews_missing"
    assert [row["function"] for row in load_review_failures(tmp_path)["failed"]] == ["f"]
    third = _result()
    _review(third, "f", "clean")
    _journal(tmp_path, "f")
    conclude_reviews(tmp_path, third, resumed=True)
    assert load_review_failures(tmp_path) is None


def test_a_resume_without_success_is_still_an_error(tmp_path):
    first = _result()
    _review(first, "f", "error", "api_error")
    conclude_reviews(tmp_path, first, resumed=False)
    second = _result()
    conclude_reviews(tmp_path, second, resumed=True)
    assert second.terminated_by == "no_review_succeeded"


@pytest.mark.parametrize("fields", [
    {"reused": True, "reused_from_run": "another-run"},
    {"model": None},
    {"verdict": "error"},
])
def test_only_a_model_review_of_this_run_is_a_success(tmp_path, fields):
    _journal(tmp_path, "g", **fields)
    result = _result()
    _review(result, "f", "error", "api_error")
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "no_review_succeeded"


def test_reason_text_from_the_file_is_bounded(tmp_path):
    save_json(tmp_path / FILENAME, {"succeeded": -1, "failed": [
        {"file": "a.c", "function": "f", "line": 3, "reason": "\x1b[31m not a class"}, "junk"]})
    failures = load_review_failures(tmp_path)
    assert failures["succeeded"] == 0
    assert describe_failures(failures) == "1 failed: review_error 1"


def _run(root: Path, model, *extra, files=(("a.c", SOURCE), ("b.c", STORE))):
    target = root / "target"
    target.mkdir()
    for name, source in files:
        (target / name).write_text(source)
    done = audit_command(root, model, "run", str(target), "--out", str(root / "out"), "--model",
                         "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5", *extra)
    return done, load_json(root / "out" / "audit-report.json")


def _status(root):
    return load_json(root / "out" / ".raptor-run.json")["status"]


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["http", "key", "junk"])
def test_real_audit_without_any_review_exits_1(tmp_path, mode):
    tmp_path.chmod(0o700)
    with StandInModel(mode) as model:
        done, report = _run(tmp_path, model)
    assert model.requests and done.returncode == 1, done.stderr[-3000:]
    assert _status(tmp_path) == "interrupted"
    assert "Audit complete" not in done.stdout
    assert "raptor-audit resume" in done.stderr
    assert report["completeness"]["resumable"]
    assert any(label.startswith("not reviewed") for label in report["completeness"]["missing"])
    assert report["stats"]["clean"] == 0
    if mode == "junk":
        assert "error: no model review succeeded" in done.stderr
        assert report["stats"]["error"] == report["completeness"]["model_reviews"]["failed"] > 0


@pytest.mark.slow
def test_real_audit_with_some_failed_reviews_exits_0_and_counts_them(tmp_path):
    tmp_path.chmod(0o700)
    with StandInModel("junk:store") as model:
        done, report = _run(tmp_path, model)
    assert done.returncode == 0, done.stderr[-3000:]
    assert _status(tmp_path) == "interrupted"
    reviews = report["completeness"]["model_reviews"]
    assert reviews["succeeded"] >= 1
    assert [row["function"] for row in reviews["failed_functions"]] == ["store"]
    assert "1 errors" in done.stdout and "Model reviews 1 failed" in done.stdout


@pytest.mark.slow
@pytest.mark.parametrize("extra,source", [
    (("--scope", "other"), SOURCE),
    ((), "int one(void) {\n    return 1;\n}\n"),
], ids=["nothing-in-scope", "all-skipped"])
def test_real_audit_without_due_reviews_exits_0(tmp_path, extra, source):
    tmp_path.chmod(0o700)
    with StandInModel("junk") as model:
        done, _report = _run(tmp_path, model, *extra, files=[("a.c", source)])
    assert done.returncode == 0, done.stderr[-3000:]
    assert "Model reviews" not in done.stdout
    assert not (tmp_path / "out" / FILENAME).exists()


@pytest.mark.slow
def test_real_audit_stopped_by_its_cost_limit_can_be_resumed(tmp_path):
    tmp_path.chmod(0o700)
    with StandInModel("ok") as model:
        done, report = _run(tmp_path, model, "--max-cost", "0.10")
        assert done.returncode == 1, done.stderr[-3000:]
        assert _status(tmp_path) == "interrupted"
        assert "Audit NOT complete" in done.stdout
        assert "Spending limit reached with 0 of 2 functions reviewed" in done.stderr
        assert report["completeness"]["resumable"]
        again = audit_command(tmp_path, model, "resume", str(tmp_path / "out"), "--max-cost", "5")
    assert again.returncode == 0, again.stderr[-3000:]
    assert _status(tmp_path) == "completed"
    assert load_json(tmp_path / "out" / "audit-report.json")["gaps_remaining"] == 0


@pytest.mark.slow
def test_real_audit_resumes_after_its_cost_record_could_not_be_saved(tmp_path):
    tmp_path.chmod(0o700)
    out = tmp_path / "out"
    with StandInModel() as model:
        # The first paid answer cannot be booked: its record became read-only.
        model.on_request = lambda: (out / ".audit-log.jsonl").chmod(0o400)
        stopped, report = _run(tmp_path, model)
        assert stopped.returncode == 1 and model.requests == 1, stopped.stderr[-3000:]
        assert "could not be saved or signed" in stopped.stderr
        assert "budget exhausted" not in stopped.stdout + stopped.stderr
        assert _status(tmp_path) == "interrupted" and report["completeness"]["resumable"]
        model.on_request = lambda: None
        (out / ".audit-log.jsonl").chmod(0o600)
        resumed = audit_command(tmp_path, model, "resume", str(out))
    assert resumed.returncode == 0, resumed.stderr[-3000:]
    assert _status(tmp_path) == "completed"
    assert load_json(out / "audit-report.json")["stats"]["reviewed"] >= 2
