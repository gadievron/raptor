"""What a run did, and what it did not do, in the same words for every reader.

The console, the report files, the run record and the closing summary all take
their counts and their reasons from here. A finding that nobody analysed is
shown as "Not analysed"; it is never left out and never counted as a verdict.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
import fnmatch
import re
from typing import Any

from core.run.finding_status import (
    SKIPPED, SKIPPED_DEAD_CODE, SKIPPED_DUPLICATE, SKIPPED_FILTERED, SKIPPED_OVER_BUDGET,
    get_status, is_skipped, read_verdict,
)
from core.security.log_sanitisation import sanitise_for_terminal

ANALYSED, SETTLED, FAILED, NOT_ANALYSED = "analysed", "settled", "failed", "not_analysed"
#: The user left it out with --exclude-dir.
LEFT_OUT = "left_out"

#: Exit code of a run that finished but left something out (see RunOutcome).
#: The run record, the report and the closing text say so in any case.
EXIT_CODE_INCOMPLETE = 0

#: How severe the scanner itself calls a finding. The words are the scanner's.
SCANNER_LEVELS = ("error", "warning", "note")

NO_MODEL_NEXT = (
    "Set an API key (for example ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY), "
    "or install Claude Code so that the claude command is found. Then run the command again.")


_LIMIT_WORDS = re.compile(r"\bquota\b|\binsufficient (?:credit|funds|balance)|\bcredit balance\b|\bbilling\b", re.IGNORECASE)
_CONNECTION_WORDS = re.compile(
    r"\bconnection (?:error|refused|reset|aborted)|\bname resolution\b|\bunreachable\b|\bcannot connect\b|\b(?:Connection|Timeout)\w{0,40}Error\b", re.IGNORECASE)


@dataclass(frozen=True)
class Gap:
    """One thing the run did not do: what and why, and what to do about it."""

    what: str
    next_step: str = ""
    #: Part of the normal course of events, not a fault: the findings are
    #: prepared for the agent session that started the run.
    expected: bool = False


@dataclass
class RunOutcome:
    counts: dict[str, int] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)
    #: What the scan leaves out as a rule, such as folders for dependencies, or the user's choice.
    left_out: list[str] = field(default_factory=list)
    nothing_scanned: bool = False

    @property
    def state(self) -> str:
        """``ok``, ``prepared`` (for this session) or ``partial``."""
        if any(not gap.expected for gap in self.gaps):
            return "partial"
        return "prepared" if self.gaps else "ok"

    def reasons(self) -> str:
        return " ".join(gap.what for gap in self.gaps)

    def run_record(self) -> dict[str, Any]:
        """The entries for .raptor-run.json; the names /codeql uses, too."""
        record: dict[str, Any] = {"left_out": list(self.left_out)} if self.left_out else {}
        if self.nothing_scanned:
            record["nothing_scanned"] = True
        if self.gaps:
            record.update(execution_status=self.state, missing_coverage=self.reasons(), next_steps=self.next_steps())
        return record

    def next_steps(self) -> list[str]:
        return list(dict.fromkeys(gap.next_step for gap in self.gaps if gap.next_step))

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state, "counts": dict(self.counts),
                "gaps": [{"what": gap.what, "next_step": gap.next_step} for gap in self.gaps],
                "left_out": list(self.left_out), "nothing_scanned": self.nothing_scanned}


def finding_state(finding: dict[str, Any]) -> str:
    """Whether a finding of /agentic was analysed, settled, failed or left."""
    if finding.get("error") is not None:
        return FAILED
    analysis = finding.get("analysis")
    # "Not exploitable" alone, without "real" or "not real", is no usable answer.
    decided = any(read_verdict(record, "is_true_positive") is not None
                  or read_verdict(record, "is_exploitable") is True
                  for record in (finding, analysis))
    if is_skipped(finding) and finding.get("status"):
        if get_status(finding) == SKIPPED_FILTERED and not decided:
            return LEFT_OUT
        # A check that needs no model may have decided before the analysis.
        by_check = get_status(finding) in (SKIPPED_DEAD_CODE, SKIPPED_DUPLICATE)
        return SETTLED if decided or by_check else NOT_ANALYSED
    return ANALYSED if decided else NOT_ANALYSED


def count_states(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"total": len(findings), ANALYSED: 0, SETTLED: 0, FAILED: 0, NOT_ANALYSED: 0, LEFT_OUT: 0}
    for finding in findings:
        counts[finding_state(finding)] += 1
    return counts


def _first(row: dict[str, Any], *keys: str) -> Any:
    return next((row[key] for key in keys if row.get(key) not in (None, "")), None)


def _site(row: dict[str, Any]) -> tuple:
    return (str(_first(row, "file_path", "file") or ""),
            _first(row, "start_line", "startLine", "line"), row.get("rule_id"))


def _flatten(row: dict[str, Any]) -> dict[str, Any]:
    """The sequential analysis keeps its answer in ``analysis``; the parallel
    one writes the same fields next to the finding. Show both the same way."""
    analysis = row.get("analysis")
    if not isinstance(analysis, dict):
        return dict(row)
    flat = {**{key: value for key, value in analysis.items() if key not in row}, **row}
    if read_verdict(analysis, "is_exploitable") is not None and isinstance(row.get("exploitable"), bool):
        flat["is_exploitable"] = row["exploitable"]  # after a later validation
    return flat


def merge_findings(scanned: list[dict[str, Any]], *results: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """One row for every finding: what the scanners found, with the answer of
    the analysis where there is one. Later *results* win over earlier ones.
    """
    rows: list[dict[str, Any]] = []
    by_id: dict[Any, int] = {}
    by_site: dict[tuple, int] = {}
    answered: list[int] = []  # place in the order of the analysis, per row
    for raw in scanned:
        if not isinstance(raw, dict):
            continue
        level = str(_first(raw, "level", "severity") or "").lower()
        row = {
            "finding_id": _first(raw, "finding_id", "id"),
            "file_path": _first(raw, "file_path", "file"),
            "start_line": _first(raw, "start_line", "startLine", "line"),
            **{key: value for key, value in (("start_column", _first(raw, "start_column", "startColumn")),
                                             ("end_column", _first(raw, "end_column", "endColumn")))
               if value is not None},
            **{key: raw[key] for key in ("rule_id", "message", "tool", "cwe_id", "vuln_type",
                                         "end_line", "source_type") if raw.get(key) is not None},
        }
        if level in SCANNER_LEVELS:
            row["level"] = level
        elif level:
            row["severity"] = level  # dependency findings carry a security severity
        by_id.setdefault(row["finding_id"], len(rows))
        by_site.setdefault(_site(row), len(rows))
        rows.append(row)
        answered.append(0)
    for batch in results:
        for position, raw in enumerate(batch or []):
            if not isinstance(raw, dict):
                continue
            answer = _flatten(raw)
            fid = _first(answer, "finding_id", "id")
            index = by_id.get(fid) if fid is not None else None
            if index is None:
                index = by_site.get(_site(answer))
            if index is None:
                by_id.setdefault(fid, len(rows))
                by_site.setdefault(_site(answer), len(rows))
                rows.append(answer)
                answered.append(position)
                continue
            known = rows[index]
            merged = {**known, **{key: value for key, value in answer.items() if value is not None}}
            for key in ("level", "finding_id"):  # what the scanner said stands
                if known.get(key) is not None:
                    merged[key] = known[key]
            answered[index] = position
            rows[index] = merged
    # Verdicts first, in the order of the analysis (best evidence first), then
    # the open ones, the worst scanner level first.
    for row in rows:
        if finding_state(row) == NOT_ANALYSED:
            # The preparation writes these with a default, not with an answer.
            for key in ("exploitable", "exploitability_score"):
                row.pop(key, None)
            row.setdefault("status", SKIPPED)
    order = {ANALYSED: 0, SETTLED: 2}
    rank = {level: position for position, level in enumerate(SCANNER_LEVELS)}

    def place(index: int) -> tuple[int, int]:
        state = finding_state(rows[index])
        return order.get(state, 1), (answered[index] if state == ANALYSED
                                     else rank.get(str(rows[index].get("level")), len(rank)))

    return [rows[index] for index in sorted(range(len(rows)), key=place)]


def findings_overview(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings for a machine reader: where they are and what became of them."""
    from .formatting import get_display_status

    return [{
        "finding_id": _first(row, "finding_id", "id"), "rule_id": row.get("rule_id"),
        "file": _first(row, "file_path", "file"), "line": _first(row, "start_line", "line"),
        "tool": row.get("tool"), "cwe_id": row.get("cwe_id"), "scanner_level": row.get("level"),
        "state": finding_state(row), "status": get_display_status(row),
    } for row in findings]


def _of(count: int, total: int) -> str:
    if count == total == 1:
        return "The only finding was"
    return f"{count} of {total} findings {'was' if count == 1 else 'were'}"


def _model_error(error: str) -> str:
    """What the model service said, without what RAPTOR put around it."""
    error = error.removeprefix("LLM analysis failed:").strip()
    for marker in ("Last error:", "Provider message:"):
        error = error.rpartition(marker)[2].strip() or error
    return sanitise_for_terminal(" ".join(error.partition("\n→")[0].split()), max_len=160).rstrip(".")


def _call_advice(error: str) -> str:
    """The next step after a failed call to a model. It only chooses the words."""
    from core.llm.structured_call import RATE_LIMIT_KEYWORDS_RE, TIMEOUT_KEYWORDS_RE, is_auth_status_text
    if RATE_LIMIT_KEYWORDS_RE.search(error) or _LIMIT_WORDS.search(error):
        return ("Wait until your limit at the model service allows more calls, or raise the limit there, "
                "or choose another model with --model. Then run the command again.")
    if is_auth_status_text(error):
        return ("Check that the API key for this model is set, valid and allowed to use the model, "
                "and run the command again.")
    if TIMEOUT_KEYWORDS_RE.search(error) or _CONNECTION_WORDS.search(error):
        return ("Check the network connection, a proxy if you use one, and the address of the model service, "
                "and run the command again.")
    return "Check that the model can be reached and run the command again."


def no_model_gap() -> Gap:
    """No model can be asked, and whether a setting of the user is the reason."""
    from core.llm.cc_adapter import no_claude
    if no_claude():
        return Gap("no usable model is set up, and RAPTOR_NO_CLAUDE excludes Claude Code.",
                   "Set an API key (for example ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY), "
                   "or unset RAPTOR_NO_CLAUDE. Then run the command again.")
    return Gap("no usable model is set up.", NO_MODEL_NEXT)


def named_model_gap() -> Gap:
    """A model named with --model or --exploit-model cannot be used."""
    return Gap("a model named with --model or --exploit-model cannot be used.",
               "Correct the name or set up the key, as the message above says. Then run the command again.")


def failed_call(error: str) -> Gap:
    """A call to a model that gave no answer: what the service said, and the next step."""
    return Gap(f"the call to the model failed ({_model_error(error)}).", _call_advice(error))


def mark_left_out(findings: list[dict[str, Any]], patterns: list[str] | None) -> None:
    """Mark the findings without an answer that --exclude-dir left out, with the first pattern that did it."""
    for row in findings if patterns else []:
        path = str(_first(row, "file_path", "file") or "")
        by = next((pattern for pattern in patterns or [] if fnmatch.fnmatch(path, pattern)), None)
        if by is not None and finding_state(row) == NOT_ANALYSED:
            row.update(status=SKIPPED_FILTERED, skip_reason=f"--exclude-dir {by}", left_out_by=by)


def left_out(findings: list[dict[str, Any]]) -> tuple[list[Gap], list[str]]:
    """The gap if --exclude-dir left nothing to analyse, or else notes on what was left out."""
    notes = _without_second_opinion(findings)
    by = Counter(str(row.get("left_out_by") or "unknown") for row in findings if finding_state(row) == LEFT_OUT)
    if not by:
        return [], notes
    number = by.total()
    values = ", ".join(f"{sanitise_for_terminal(pattern, max_len=100)} ({count})" for pattern, count in by.most_common(10))
    if len(by) > 10:
        values += f" and {len(by) - 10} more"
    if number == len(findings):
        return [Gap(f"There {'was 1 finding' if number == 1 else f'were {number} findings'}, and --exclude-dir left out "
                    f"{'it' if number == 1 else 'all of them'}, so nothing was analysed: {values}.",
                    "Check the value of --exclude-dir; a narrower one leaves findings to analyse.")], []
    return [], [f"{number} finding{' was' if number == 1 else 's were'} not analysed, because --exclude-dir leaves "
                f"{'it' if number == 1 else 'them'} out: {values}.", *notes]


def _without_second_opinion(findings: list[dict[str, Any]]) -> list[str]:
    """A note on doubtful answers that no model of another maker has checked."""
    number = sum(row.get("second_opinion_missing") is True for row in findings)
    if not number:
        return []
    return [f"{number} doubtful answer{' of the model was' if number == 1 else 's of the model were'} not checked by "
            "a model of another maker, because none is configured. Check "
            f"{'this finding' if number == 1 else 'these findings'} yourself, or add such a model."]


def analysis_gaps(findings: list[dict[str, Any]], *, refusal: Gap | None = None, limit: int | None = None,
                  limited: bool = False, dependency_report: str | None = None) -> list[Gap]:
    """Why findings were not analysed. *refusal* says that no analysis started.

    *dependency_report* is the file that lists every dependency finding.
    """
    gaps = _analysis_gaps(findings, refusal=refusal, limit=limit, limited=limited)
    count = sum(str(row.get("rule_id") or row.get("vuln_type") or "").startswith("sca:")
                and finding_state(row) in (FAILED, NOT_ANALYSED) for row in findings)
    if gaps and count and dependency_report:
        # They share one place in the table of findings: line 1 of the manifest.
        listed = (f"The findings not analysed include {count} about dependencies; "
                  f"{dependency_report} lists them all.")
        gaps[-1] = replace(gaps[-1], next_step=f"{gaps[-1].next_step} {listed}".strip())
    return gaps


def _analysis_gaps(findings: list[dict[str, Any]], *, refusal: Gap | None,
                   limit: int | None, limited: bool) -> list[Gap]:
    counts = count_states(findings)
    total = counts["total"]
    missing = counts[NOT_ANALYSED] + counts[FAILED]
    if not missing:
        return []
    if refusal is not None:
        if refusal.expected:
            return [Gap(f"{missing} finding{'s are' if missing != 1 else ' is'} {refusal.what}",
                        refusal.next_step, expected=True)]
        return [Gap(f"{_of(missing, total)} not analysed: {refusal.what}", refusal.next_step)]
    gaps = []
    failed = [row for row in findings if finding_state(row) == FAILED]
    open_rows = [row for row in findings if finding_state(row) == NOT_ANALYSED]
    capped = [row for row in open_rows if row.get("status") == SKIPPED_OVER_BUDGET]
    unanswered = [row for row in open_rows if row.get("status") and not is_skipped(row)]
    never_sent = len(open_rows) - len(capped) - len(unanswered)
    if failed:
        budget = [row for row in failed if "exceeded" in str(row["error"]) and "udget" in str(row["error"])]
        stopped = [row for row in failed if "resource governor:" in str(row["error"])]
        blocked = [row for row in failed if row.get("error_type") == "blocked"]
        source = [row for row in failed if row.get("error_type") == "source"]
        calls = [row for row in failed if not any(row is known for known in (*budget, *stopped, *blocked, *source))]
        if budget:
            gaps.append(Gap(f"{_of(len(budget), total)} not analysed: the spending limit of this run was reached.",
                            "Raise --max-cost-usd (or the limit you set) and run the command again."))
        if stopped:
            gaps.append(Gap(f"{_of(len(stopped), total)} not analysed: a limit for the model calls of this run was reached.",
                            "Raise --max-seconds, --max-calls or --max-tokens and run the command again."))
        if blocked:
            gaps.append(Gap(f"{_of(len(blocked), total)} not analysed: the content filter of the model refused.",
                            "Try another model with --model."))
        if source:
            gaps.append(Gap(f"{_of(len(source), total)} not analysed: the source file cannot be read.",
                            "Check that --repo names the folder that was scanned and that you may read its files."))
        by_advice: dict[str, list[Gap]] = {}
        for row in calls:
            gap = failed_call(str(row["error"]))
            by_advice.setdefault(gap.next_step, []).append(gap)
        for advice, same in by_advice.items():
            gaps.append(Gap(f"{_of(len(same), total)} not analysed: {same[0].what}", advice))
    if capped:
        named = f"--max-findings {limit}" if limit is not None else "10 for models in the cloud, unless --max-findings is given"
        gaps.append(Gap(f"{_of(len(capped), total)} not analysed: the limit of findings per run was reached ({named}).",
                        "Add --max-findings 0 to analyse all of them."))
    if unanswered:
        gaps.append(Gap(f"{_of(len(unanswered), total)} not analysed: the model gave no usable answer.",
                        "Run the command again or try another model with --model."))
    if never_sent:
        gaps.append(Gap(
            f"{_of(never_sent, total)} not analysed: " + (
                "left out by --max-findings." if limited
                else "not handed to a model in this run."),
            "Run the command again with --max-findings 0." if limited
            else "Run the command again; add --max-findings 0 to analyse all of them."))
    return gaps


# Why a SARIF result other than a duplicate is not analysed; the conversion in
# packages/exploitability_validation counts them under these names.
LEFT_OUT_REASONS = {
    "note": 'of the informational level "note"',
    "no_line": "without a line number",
    "no_file": "without a file",
    "unreadable": "that could not be read",
}


def left_out_text(left_out: dict[str, int]) -> str:
    """How many findings were left out, and why; empty when there are none."""
    reasons = [f"{left_out[key]} {text}" for key, text in LEFT_OUT_REASONS.items() if left_out.get(key)]
    return f"{sum(left_out.values())} left out: {', '.join(reasons)}" if reasons else ""


__all__ = ["ANALYSED", "EXIT_CODE_INCOMPLETE", "FAILED", "Gap", "LEFT_OUT_REASONS", "NOT_ANALYSED", "NO_MODEL_NEXT", "RunOutcome", "SCANNER_LEVELS", "LEFT_OUT",
           "SETTLED", "analysis_gaps", "count_states", "failed_call", "left_out", "left_out_text", "mark_left_out", "named_model_gap", "no_model_gap",
           "findings_overview", "finding_state", "merge_findings"]
