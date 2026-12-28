"""Model reviews that were due and failed, counted over the whole run.

A failed review leaves its function unreviewed: it has no journal row and no
verdict. This module keeps the count, so a run in which reviews were due and
none succeeded ends as an error, and any other run states how many failed.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
from typing import Any

from core.json import load_json, save_json
from core.schema_constants import READY_STATUSES

from .review_availability import REVIEW_NOT_RECORDED

FILENAME = "review-failures.json"
#: ``terminated_by`` when reviews were due and none succeeded.
NO_REVIEW_SUCCEEDED = "no_review_succeeded"
#: A budget or time stop hides no failure: what was tried failed, the rest is not done.
_RENAMED_STOPS = frozenset({"complete", "max_cost_usd", "llm_budget_exceeded", "max_seconds"})
_MAX_BYTES = 64 * 1024 * 1024
_REASON = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,39}\Z")
_SUCCESS = READY_STATUSES | {"dormant", "dark"}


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


def _reviewed_in_this_run(out_dir: Path) -> set[tuple[str, str, int]]:
    """Functions with a model assessment that this run itself journalled."""
    from core.coverage.journal import load_entries

    return {
        _key(entry.file, entry.function, entry.line_start)
        for entry in load_entries(out_dir, fresh=True)
        if entry.verdict in _SUCCESS and (entry.model or entry.review_claims)
        # A verdict imported from another run is not a review by this one.
        and not (entry.reused and entry.reused_from_run != entry.run_id)
    }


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


def describe_failures(failures: dict[str, Any]) -> str:
    """``3 failed: api_error 2, json_parse 1``"""
    reasons = Counter(row["reason"] for row in failures["failed"])
    return f"{len(failures['failed'])} failed: " + ", ".join(
        f"{name} {count}" for name, count in sorted(reasons.items()))


def conclude_reviews(out_dir: Path, result: Any, *, resumed: bool) -> None:
    """Record this run's failed reviews and name a run without any success.

    Earlier segments of a resumed run count too. A function that was reviewed
    after all is dropped. A budget or time stop with failures and no success is
    renamed too. Without a failure it means "not done" and keeps its outcome.
    """
    failed = {}
    if resumed:
        earlier = load_review_failures(out_dir)
        for row in earlier["failed"] if earlier else ():
            failed[_key(row["file"], row["function"], row.get("line"))] = row["reason"]
    # The pipeline has returned, so no worker changes the result any more.
    failed.update(getattr(result, "failed_reviews", {}))
    for item in getattr(result, "outcomes", ()):
        if item.status == "error" or (item.status == "deferred" and item.body == REVIEW_NOT_RECORDED):
            failed.setdefault(_key(item.file, item.function, item.line),
                              item.error_class or "review_error")
    if not failed:
        if not resumed:
            (Path(out_dir) / FILENAME).unlink(missing_ok=True)  # An older run's.
        return
    reviewed = _reviewed_in_this_run(Path(out_dir))
    remaining = [{"file": file, "function": function, "line": line, "reason": reason}
                 for (file, function, line), reason in sorted(failed.items())
                 if (file, function, line) not in reviewed]
    save_json(Path(out_dir) / FILENAME, {"succeeded": len(reviewed), "failed": remaining})
    if remaining and not reviewed and result.terminated_by in _RENAMED_STOPS:
        result.terminated_by = NO_REVIEW_SUCCEEDED
