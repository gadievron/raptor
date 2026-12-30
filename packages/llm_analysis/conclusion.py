"""What ``/analyze`` tells the user at the end: what has no answer, why, and what to do."""
from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path
from typing import Any

from core.llm.cc_adapter import no_claude
from core.reporting.outcome import (
    ANALYSED, EXIT_CODE_INCOMPLETE, Gap, RunOutcome, analysis_gaps, count_states, left_out, no_model_gap)
from core.run.finding_status import SKIPPED_FILTERED, SKIPPED_OVER_BUDGET
from core.sandbox.errors import SandboxSetupError
from core.security.log_sanitisation import sanitise_excerpt, sanitise_for_terminal


def no_model(report_path: Path) -> Gap:
    """Why nothing was analysed if no model is set up."""
    if os.getenv("CLAUDECODE") and not no_claude():  # the session that started the command is the model
        return Gap("prepared for analysis in this Claude Code session.",
                   f"Ask Claude to analyse the findings in {report_path}.", expected=True)
    return no_model_gap()


def unreadable_inputs(paths: Iterable[str]) -> list[Path]:
    """The SARIF files that cannot be read, as opposed to those without findings."""
    from core.sarif.parser import load_sarif
    return [Path(path) for path in paths if load_sarif(Path(path)) is None]


def conclude(results: list[Any], selection: dict[str, Any], *, refusal: Gap | None = None,
             steps: Iterable[Gap] = (), unreadable: Iterable[Path] = ()) -> RunOutcome:
    """What the analysis answered and what it did not.

    *results* are the rows of the report. *selection* counts the findings that
    are not among them: ``excluded_by`` each value of ``--exclude-dir``, and
    ``over_limit`` left out by the limit in ``limit``.
    """
    rows = []
    for result in results:
        if not isinstance(result, dict):
            continue
        if isinstance(result.get("analysis"), dict) and not result.get("status"):
            result = {**result, "status": ANALYSED}  # an answer, though perhaps without a verdict
        rows.append(result)
    rows += [{"status": SKIPPED_OVER_BUDGET} for _ in range(selection.get("over_limit", 0))]
    rows += [{"status": SKIPPED_FILTERED, "left_out_by": value}
             for value, count in (selection.get("excluded_by") or {}).items() for _ in range(count)]
    nothing_left, notes = left_out(rows)
    gaps = [*nothing_left, *analysis_gaps(rows, refusal=refusal, limit=selection.get("limit"))]
    unreadable = list(unreadable)
    if unreadable:
        names = ", ".join(sanitise_excerpt(str(path), max_len=300) for path in unreadable[:3])
        more = f" and {len(unreadable) - 3} more" if len(unreadable) > 3 else ""
        gaps.append(Gap(f"The findings in {names}{more} were not analysed: the file cannot be read as SARIF.",
                        "Check the path given with --sarif, or run the scan again."))
    return RunOutcome(count_states(rows), [*gaps, *steps], left_out=notes)


def nothing_analysed(outcome: RunOutcome) -> bool:
    """Whether there was something to analyse and no answer came of it."""
    return outcome.state == "partial" and not outcome.counts.get(ANALYSED)


def record(outcome: RunOutcome) -> dict[str, Any]:
    """The entries for the report file; the names are those of the run record."""
    entries = outcome.run_record()
    if nothing_analysed(outcome):
        entries["execution_status"] = "failed"
    return {"execution_status": "ok", **entries}


def show(outcome: RunOutcome) -> None:
    """The closing text on the screen."""
    for note in outcome.left_out:
        print("\n" + sanitise_for_terminal(f"Left out: {note}", max_len=1000), flush=True)
    if not outcome.gaps:
        return
    if outcome.state == "prepared":
        print("\nThe findings are prepared, but not analysed yet:")
    elif nothing_analysed(outcome):
        print("\n✗ No finding was analysed. Why, and what to do about it:")
    else:
        print("\n⚠️  This analysis is not complete. What was left out, and what to do about it:")
    for gap in outcome.gaps:
        print(sanitise_for_terminal(f"  {'•' if gap.expected else '⚠'} {gap.what}", max_len=1000))
        if gap.next_step:
            print(sanitise_for_terminal(f"    What to do: {gap.next_step}", max_len=1000))
    print(flush=True)


def finish(outcome: RunOutcome, first_error: BaseException | None = None,
           final_error: BaseException | None = None) -> int:
    """Show the closing text and return the exit code.

    A sandbox that could not start is raised again once everything is told, so
    that the command ends with the exit code for it.
    """
    show(outcome)
    if final_error is not None:
        raise final_error
    if not nothing_analysed(outcome):
        return EXIT_CODE_INCOMPLETE if outcome.state == "partial" else 0
    if isinstance(first_error, SandboxSetupError):
        raise first_error
    return 1


__all__ = ["conclude", "finish", "no_model", "nothing_analysed", "record", "show", "unreadable_inputs"]
