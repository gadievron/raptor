"""Model reviews that were due and failed, counted over the whole run.

A failed review leaves its function unreviewed: it has no journal row and no
verdict. This module keeps the count, so a run in which reviews were due and
none succeeded ends as an error, and any other run names the functions and stays
resumable. A review that was refused before its first model call counts too.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
import stat
from typing import Any

from core.inventory.binary_builder import BINARY_PATH_PREFIX
from core.inventory.perlasm import is_generated
from core.json import load_json, save_json
from core.schema_constants import AuditStatus, READY_STATUSES

from .review_availability import REVIEW_NOT_RECORDED

FILENAME = "review-failures.json"
#: ``terminated_by`` when reviews were due and none succeeded.
NO_REVIEW_SUCCEEDED = "no_review_succeeded"
#: ``terminated_by`` when the audit went through its list and some reviews failed.
REVIEWS_MISSING = "reviews_missing"
#: What the failure classes mean, for the reader of the report.
_REASON_TEXT = {
    "source_changed_since_listing": "its source code changed after the function list was made",
    "stored_answer_altered": "the stored model answer to it was altered or damaged",
    "stored_answer_unfinished": "the review with its stored model answer did not finish",
    "stored_answer_not_compared": "the machine was too slow to check its stored model answer in time",
    "model_call_limit": "its limit of model calls is used up",
    "source_lines_unreadable": "its lines could not be read from the source file",
    "source_written_during_review": "its source file was written while the model had it",
}
#: A resume finds the same stored answer again, so it must not look for one.
_BLOCKED_BY_ANSWER = frozenset({"stored_answer_altered"})
#: A budget or time stop hides no failure: what was tried failed, the rest is not done.
_RENAMED_STOPS = frozenset({
    "complete", "source_changed", "max_cost_usd", "llm_budget_exceeded", "max_seconds"})
#: The report and the console name this many functions; the file has all of them.
MAX_NAMED = 20
_MAX_BYTES = 64 * 1024 * 1024
_REASON = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,39}\Z")
_SUCCESS = READY_STATUSES | {AuditStatus.DORMANT.value, AuditStatus.DARK.value}


def _key(file: Any, function: Any, line: Any) -> tuple[str, str, int]:
    return str(file), str(function), line if type(line) is int else 0


def note_review_result(result: Any, gap: dict[str, Any], outcome: Any) -> None:
    """Remember whether the model review of *gap* returned an assessment."""
    key = _key(gap.get("file"), gap.get("name"), gap.get("line_start", 0))
    with result._lock:
        if outcome.status == "error":
            result.failed_reviews[key] = outcome.error_class or "review_error"
        else:
            result.failed_reviews.pop(key, None)


#: Refusals that name no failure of the review: the run stopped, or the function
#: cannot be reviewed at all (it has no implementation view), also not later.
_NOT_A_FAILURE = frozenset({
    "deadline", "runtime_closed", "synthesis_match_context_unavailable",
    "binary_implementation_unavailable", "binary_module_changed_or_unavailable",
    "binary_occurrence_unavailable", "binary_view_identity_unavailable"})


def note_refused_review(result: Any, gap: dict[str, Any], reason: str) -> None:
    """Remember that the review of *gap* was due and was not admitted."""
    if reason not in _NOT_A_FAILURE:
        key = _key(gap.get("file"), gap.get("name"), gap.get("line_start", 0))
        with result._lock:
            result.failed_reviews.setdefault(key, reason)


def function_reviews(out_dir: Path) -> list[Any]:
    """The journal rows that hold a verdict about a function."""
    from core.coverage.journal import is_mechanical_echo, load_entries

    return [entry for entry in load_entries(out_dir, fresh=True)
            if entry.verdict in _SUCCESS and not is_mechanical_echo(entry)]


def _by_model(entry: Any) -> bool:
    return bool(entry.model or entry.review_claims)


def _reviewed_here(reviews: list[Any]) -> set[tuple[str, str, int]]:
    """A verdict imported from another run is not a review by this one."""
    return {_key(entry.file, entry.function, entry.line_start) for entry in reviews
            if _by_model(entry) and not (entry.reused and entry.reused_from_run != entry.run_id)}


def has_finished_review(out_dir: Path) -> bool:
    """Whether the model reviewed any function in this run, earlier segments included."""
    return bool(_reviewed_here(function_reviews(Path(out_dir))))


def load_review_failures(out_dir: Path) -> dict[str, Any] | None:
    """The recorded counts, or ``None`` when no review failed."""
    data = load_json(Path(out_dir) / FILENAME, max_bytes=_MAX_BYTES)
    rows = data.get("failed") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    failed = [row for row in rows if isinstance(row, dict)
              and type(row.get("file")) is str and type(row.get("function")) is str]
    if not failed:
        return None
    for row in failed:
        reason = row.get("reason")
        if type(reason) is not str or not _REASON.match(reason):
            row["reason"] = "review_error"
    succeeded = data.get("succeeded")
    return {"succeeded": succeeded if type(succeeded) is int and succeeded >= 0 else 0,
            "failed": failed}


def reason_text(reason: str) -> str:
    return _REASON_TEXT.get(reason, reason.replace("_", " "))


def describe_failures(failures: dict[str, Any]) -> str:
    """``3 failed: api_error 2, json_parse 1``"""
    reasons = Counter(row["reason"] for row in failures["failed"])
    return f"{len(failures['failed'])} failed: " + ", ".join(
        f"{name} {count}" for name, count in sorted(reasons.items()))


def blocked_by_stored_answers(failures: dict[str, Any] | None) -> bool:
    """Whether a resume can only succeed when it does not use stored answers."""
    return failures is not None and any(row["reason"] in _BLOCKED_BY_ANSWER for row in failures["failed"])


def slow_answer_advice(failures: dict[str, Any] | None) -> str:
    """What helps when stored answers could not be checked in time, or ``""``."""
    if failures is None or all(row["reason"] != "stored_answer_not_compared" for row in failures["failed"]):
        return ""
    return ("The machine was too slow to check a stored model answer in time, so it was not used. "
            "Nothing was charged for it. Resume when the machine is less busy, or set "
            "RAPTOR_LLM_CACHE=off for the resume to ask the model again at normal cost.")


def used_up_functions(failures: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The functions that only a resume with a higher limit of model calls can review."""
    return [row for row in (failures or {}).get("failed", ()) if row["reason"] == "model_call_limit"]


def used_up_advice(failures: dict[str, Any] | None, out_dir: Path) -> str:
    """What helps when functions have no model calls left, or ``""``."""
    from .resume import next_call_limit
    count = len(used_up_functions(failures))
    if not count:
        return ""
    return (f"{count} function(s) without a review have used up their limit of model calls. A resume "
            f"goes on counting them. Add --unit-model-call-limit {next_call_limit(out_dir)} to the "
            "resume, which then allows more calls for each function. Finished reviews are kept.")


def name_failures(failures: dict[str, Any]) -> list[str]:
    """One line for each function without a review, and one for those not named."""
    rows = failures["failed"]
    lines = [f"model review of {row['file']}:{row['function']} ({reason_text(row['reason'])})"
             for row in rows[:MAX_NAMED]]
    if len(rows) > MAX_NAMED:
        lines.append(f"model reviews of {len(rows) - MAX_NAMED} more functions (named in {FILENAME})")
    return lines


class _Listing:
    """The function list of the run folder, to tell functions of one name apart."""

    def __init__(self, out_dir: Path) -> None:
        from core.inventory import read_checklist

        checklist = read_checklist(out_dir) or {}
        self.target = checklist.get("target_path")
        self.files = {row.get("path"): row for row in checklist.get("files") or ()}

    def items(self, file: str, function: str) -> list[dict[str, Any]]:
        return [item for item in self.files.get(file, {}).get("items") or ()
                if item.get("name") == function]

    def at(self, key: tuple[str, str, int]) -> dict[str, Any] | None:
        return next((item for item in self.items(*key[:2])
                     if (item.get("line_start") or 0) == key[2]), None)

    def describe(self, key: tuple[str, str, int]) -> dict[str, str]:
        """What finds the function again after its file was edited and listed again."""
        item = self.at(key)
        if item is None:
            return {}
        return {name: value for name, value in (
            ("sha256", self.files[key[0]].get("sha256")), ("span_hash", item.get("span_hash")),
            ("signature", _signature(item))) if isinstance(value, str) and value}

    def now(self, row: dict[str, Any]) -> tuple[list[tuple[str, str, int]], bool]:
        """The functions that the earlier failure *row* can be about, and whether it is known.

        None if the function was deleted. If functions share the name and nothing
        else tells them apart, all of them: one with a review does not settle the
        others.
        """
        key = _key(row["file"], row["function"], row.get("line"))
        record = self.files.get(key[0])
        if record is None:
            return ([], True) if self.is_gone(key[0]) else ([key], True)
        items = self.items(*key[:2])
        if self.at(key) is not None and (
                len(items) == 1 or row.get("sha256") and row["sha256"] == record.get("sha256")):
            return [key], True
        same = [item for item in items if row.get("signature") and _signature(item) == row["signature"]]
        if len(same) > 1 and row.get("span_hash"):
            same = [item for item in same if item.get("span_hash") == row["span_hash"]] or same
        return ([(*key[:2], item.get("line_start") or 0) for item in same or items],
                len(same) == 1 or len(items) == 1)

    def is_gone(self, file: str) -> bool:
        """Whether *file* is no source file now: not in the list, and deleted, empty or a folder."""
        if (not self.files or not isinstance(self.target, str) or not Path(self.target).is_dir()
                or is_generated(file) or file.startswith(BINARY_PATH_PREFIX)):
            return False
        try:
            found = (Path(self.target) / file).lstat()
        except (FileNotFoundError, NotADirectoryError):
            return True
        except (OSError, ValueError):
            return False  # It cannot be looked at, which does not settle a review.
        return stat.S_ISDIR(found.st_mode) or stat.S_ISREG(found.st_mode) and not found.st_size

    def is_about_present_lines(self, entry: Any) -> bool:
        """Whether *entry* was made from the lines that are listed at its place now."""
        from .context import fallback_span_end
        from .source_anchor import hash_source_spans, parse_source_anchor

        key = _key(entry.file, entry.function, entry.line_start)
        item, recorded = self.at(key), entry.source_hash or ""
        if not recorded and is_generated(entry.file):
            return False
        if item is None or not recorded or recorded.startswith("bin:"):
            return True  # Nothing to compare, or a compiled program.
        bound = parse_source_anchor(recorded)
        if bound is not None and bound[0] == self.files[key[0]].get("sha256"):
            return True
        span = bound[1] if bound is not None else recorded
        listed = item.get("span_hash")
        if not listed and isinstance(self.target, str) and key[2]:
            listed = hash_source_spans(
                self.target, key[0], [(key[2], fallback_span_end(key[2], item.get("line_end")))])[0][0]
        return span == listed


def _signature(item: dict[str, Any]) -> str:
    """The class and the parameters, which tell most functions of one name apart."""
    details = item.get("metadata")
    if not isinstance(details, dict):
        return ""
    return f"{details.get('class_name') or ''}({details.get('parameters') or ''})"[:500]


def conclude_reviews(out_dir: Path, result: Any, *, resumed: bool) -> None:
    """Record this run's failed reviews and name a run without any success.

    Earlier segments of a resumed run count too. A function that was reviewed
    after all is dropped. A budget or time stop with failures and no success is
    renamed too. Without a failure it means "not done" and keeps its outcome.
    """
    out_dir = Path(out_dir)
    earlier = (load_review_failures(out_dir) or {}).get("failed", ()) if resumed else ()
    # The pipeline has returned, so no worker changes the result any more.
    failed = dict(getattr(result, "failed_reviews", {}))
    for item in getattr(result, "outcomes", ()):
        if item.status == "error" or (item.status == "deferred" and item.body == REVIEW_NOT_RECORDED):
            failed.setdefault(_key(item.file, item.function, item.line),
                              item.error_class or "review_error")
    if not failed and not earlier:
        if not resumed:
            (out_dir / FILENAME).unlink(missing_ok=True)  # An older run's.
        return
    listing = _Listing(out_dir)
    possible: dict[tuple[str, str, int], str] = {}
    for row in earlier:
        keys, known = listing.now(row)
        for key in keys:
            if known:
                failed.setdefault(key, row["reason"])
            else:
                possible.setdefault(key, row["reason"])
    reviews = function_reviews(out_dir)
    reviewed = _reviewed_here(reviews)
    current = [entry for entry in reviews if listing.is_about_present_lines(entry)]
    settled = {_key(entry.file, entry.function, entry.line_start) for entry in current}
    by_model = {_key(entry.file, entry.function, entry.line_start) for entry in current if _by_model(entry)}
    # A review that was refused now because the lines changed is not done by an
    # earlier review of the lines that the old list names.
    refused = {key for key, reason in getattr(result, "failed_reviews", {}).items()
               if reason == "source_changed_since_listing"}
    failed = {key: reason for key, reason in failed.items() if key not in by_model or key in refused}
    for key, reason in possible.items():
        if key not in settled:
            failed.setdefault(key, reason)
    remaining = [{"file": key[0], "function": key[1], "line": key[2], "reason": reason, **listing.describe(key)}
                 for key, reason in sorted(failed.items())]
    save_json(out_dir / FILENAME, {"succeeded": len(reviewed), "failed": remaining})
    if remaining and not reviewed and result.terminated_by in _RENAMED_STOPS:
        result.terminated_by = NO_REVIEW_SUCCEEDED
    elif remaining and result.terminated_by == "complete":
        result.terminated_by = REVIEWS_MISSING
