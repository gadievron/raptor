#!/usr/bin/env python3
"""
RAPTOR Truly Agentic Workflow

Complete end-to-end autonomous security testing:
0. Pre-exploit mitigation analysis (optional)
1. Scan code with Semgrep and CodeQL (parallel)
2. Validate exploitability (filter false positives and unreachable code)
3. Analyse each finding (read code, understand context, assess impact)
4. Generate exploit PoCs for confirmed vulnerabilities
5. Create secure patches
6. Cross-finding analysis (structural grouping, shared root causes)
7. Multi-model consensus (when configured)
8. Report everything
"""

import argparse
import contextlib
import os
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict
from pathlib import Path
from collections.abc import Callable, Sequence
from typing import Generic, NoReturn, TypedDict, TypeVar, cast

# Add the repo root to sys.path. resolve() first: invoked through a
# symlink (or relatively on interpreters that don't absolutise
# __file__), the unresolved parent points at the wrong tree and
# core/packages imports resolve against it.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.config import RaptorConfig
from core.json import load_json, save_json
from core.logging import CONSOLE_LOG_LEVELS, configure_run_logging, get_logger
from core.reporting.outcome import (
    EXIT_CODE_INCOMPLETE,
    NO_MODEL_NEXT,
    Gap,
    RunOutcome,
    analysis_gaps,
    count_states,
    findings_overview,
    left_out,
    mark_left_out,
    merge_findings,
)
from core.reporting.scan_coverage import scan_gaps
from core.reporting.unscanned import nothing_scanned, sentences, with_other_scanner, without_build
from core.reporting.scanner_failures import (
    INSTALL_SEMGREP,
    NO_CODEQL_LANGUAGE,
    NOT_APPLICABLE,
    SEE_ABOVE,
    codeql_failure,
    set_aside_earlier_results,
    how_it_ended,
    semgrep_failure_reason,
    telling_line,
)
from core.reporting.steps import RunSteps, ends_run
from core.run.safe_io import safe_run_mkdir
from core.run.waiting_notice import relay_waiting_notice
from core.sandbox import PROFILES as SANDBOX_PROFILES
from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError, set_pdeathsig
from core.sandbox.disable_consent import (
    export_disable_consent as _export_disable_consent,
)
from core.schema_constants import VULN_TYPE_TO_CWE as _CWE_FROM_VULN_TYPE
from core.security.cc_trust import check_repo_claude_trust, set_trust_override
# Module-level on purpose: main()'s error/degrade handlers relay
# exception text through this helper. A branch-local import makes the
# name function-local for ALL of main() (the binding only arms on the
# branch that executed it), so every other handler's relay raises
# UnboundLocalError exactly when its error path fires.
from core.security.log_sanitisation import sanitise_exception_message, sanitise_for_terminal

logger = get_logger()


class _ThreatModelSummary(TypedDict, total=False):
    enabled: bool
    completed: bool
    refresh: bool
    allow_stale: bool
    entry_points: int
    trust_boundaries: int
    sinks: int
    unchecked_flows: int
    hardcoded_literal_count: int
    generated_candidates: int
    threat_model_json: str | None
    threat_model_markdown: str | None
    candidate_sarif: str | None
    context_map: str | None
    skipped_reason: str | None
    reused_context_map: bool
    stale_files: list[str]
    reused_graph: str
    model_preserved: bool
    model_refreshed: bool
    model_migrated: bool
    threat_model_report: str
    threat_model_lint: str
    threat_model_drift: str
    threats: str
    threats_count: int
    controls_count: int
    evidence_count: int
    lint_issues: int
    drifted: bool
    verified_outcomes_linked: int


class _AgenticReport(TypedDict, total=False):
    timestamp: str
    repository: str
    duration_seconds: float
    tools_used: dict[str, bool]
    phases: dict
    outcome: dict
    findings: list
    outputs: dict


def _parent_death_preexec() -> Callable[[], None] | None:
    """Guarded PR_SET_PDEATHSIG preexec for the detached child spawns.

    PDEATHSIG binds to the SPAWNING THREAD, not the process: armed
    from a worker thread, the kernel SIGKILLs the child when THAT
    THREAD exits — a healthy child shot mid-run while this process
    lives on (empirically reproduced). Every current spawn site runs
    on main()'s thread, where thread death IS process death; this
    guard is the tripwire for a future non-main-thread caller. On
    violation it refuses the preexec (child spawns without PDEATHSIG)
    with a loud warning instead of arming a mis-scoped kill: the
    RAPTOR_PARENT_WATCHDOG opt-in the scanner/codeql envs carry is
    thread-independent and keeps covering parent death for those
    children, so the fallback degrades to watchdog-only — never to a
    spurious SIGKILL, and never silently (the warning names the
    thread and the fix).
    """
    if threading.current_thread() is not threading.main_thread():
        logger.warning(
            "parent-death preexec requested from non-main thread %r: "
            "PR_SET_PDEATHSIG would bind to that thread's lifetime and "
            "SIGKILL a healthy child when it exits — refusing the "
            "preexec (child falls back to the RAPTOR_PARENT_WATCHDOG "
            "layer where opted in). Move the spawn to the main thread "
            "to restore the instant parent-death layer.",
            threading.current_thread().name,
        )
        return None
    return set_pdeathsig()


def _kill_process_tree(process: "subprocess.Popen") -> None:
    """SIGKILL the child's whole process group, then the child itself.

    The long-running children here are spawned with
    ``start_new_session=True``, so each leads its own session/process
    group. Killing only the direct child on a phase timeout orphans
    its already-spawned grandchildren (LLM workers, scanner
    subprocesses), which keep running — and spending — after the
    operator's timeout fired. ``killpg`` reaps the tree the
    sessionization isolated; the direct ``kill()`` fallback covers a
    group that is already gone or a child that never made it to
    ``setsid``.
    """
    import signal
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        pass
    with contextlib.suppress(OSError):
        process.kill()


#: Filename of the cross-file taint engine's SARIF artifact
#: (== core.taint.run.SARIF_FILENAME, pinned by test; the constant is
#: local so argument parsing never imports the engine). Excluded from
#: the --reanalyze fallback glob by EXACT name: widening this to a
#: pattern would silently drop operator-imported artifacts, while a
#: rename on the emission side without this constant re-opens the
#: import-lane pull.
_TAINT_SARIF_FILENAME = "crossfile-taint.sarif"


def _reanalyze_sarif_selection(
    reanalyze_dir: Path, prev_meta: dict,
) -> list[str]:
    """SARIF files a --reanalyze run re-imports from a previous run
    directory: the run-recorded ``extra.sarif_files`` when present,
    else a ``*.sarif`` directory glob.

    The fallback glob excludes the taint engine's own artifact —
    ``crossfile-taint.sarif`` is a producer channel consumed by the
    post-scan merge (a rerun with --taint-crossfile regenerates it),
    not an external scanner result; pulling it into the import lane
    would re-ingest engine findings as imported scanner findings.
    Exclusions are logged, never silent. A metadata-recorded list is
    the original run's explicit statement of its scanner outputs and
    is honoured verbatim.
    """
    prev_sarif: list[str] = []
    for s in prev_meta.get("extra", {}).get("sarif_files", []):
        candidate = reanalyze_dir / Path(s).name
        if candidate.exists():
            prev_sarif.append(str(candidate))
        else:
            logger.warning("--reanalyze: SARIF file missing: %s", candidate)
    if not prev_sarif:
        excluded = 0
        for f in sorted(reanalyze_dir.glob("*.sarif")):
            if f.name == _TAINT_SARIF_FILENAME:
                excluded += 1
                continue
            prev_sarif.append(str(f))
        if excluded:
            logger.info(
                "--reanalyze: excluded %s (cross-file taint artifact — "
                "rerun with --taint-crossfile to regenerate it; the "
                "import lane is for scanner SARIF)",
                _TAINT_SARIF_FILENAME,
            )
    return prev_sarif


def _count_dropped_suppressions(path: Path) -> int:
    """Count the records in ``suppressions.jsonl`` that describe an
    actual drop.

    The file is a shared audit surface: writers also append
    record-only rows with ``dropped: false`` (evidence that a finding
    SURVIVED to the LLM), so a raw line count over-reports and can
    falsely trip the >=50% build-mismatch warning. A record with no
    ``dropped`` key predates the field and always described a drop.
    Blank and malformed lines are skipped; extra keys are tolerated.
    """
    import json
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return 0
    count = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("dropped", True) is True:
            count += 1
    return count


#: Run dir of THIS process's lifecycle-stamped run, set right after
#: ``start_run`` succeeds. The ``_cli_entry`` backstop uses it to close
#: the lifecycle on uncaught exceptions / Ctrl-C — direct
#: ``python3 raptor_agentic.py`` invocations have no wrapper to do it.
_LIFECYCLE_OUT_DIR: Path | None = None


def _fail_run_and_exit(out_dir: Path, reason: str) -> NoReturn:
    """Stamp the run failed, then hard-exit.

    Direct ``python3 raptor_agentic.py`` invocations (a documented
    usage) have no wrapper to backstop the lifecycle: a bare
    ``sys.exit(1)`` after ``start_run`` leaves ``.raptor-run.json``
    at status "running" forever, which /project status, the live-run
    contention gate, and stale-run tooling then treat as a live run.
    Best-effort — a missing or corrupt run marker must never mask the
    original failure (the wrapper's own ``fail_run`` on rc!=0 is
    idempotent against an already-failed run).
    """
    with contextlib.suppress(Exception):
        from core.run import fail_run
        fail_run(out_dir, reason)
    sys.exit(1)


def _run_validation_phase_checked(steps: RunSteps, total_findings: int, **phase_kwargs) -> tuple[dict | None, int]:
    """The check of the findings before the analysis, as a step that may fail.

    Without it the run goes on with the findings as the scanners gave them.
    """
    from packages.exploitability_validation import run_validation_phase
    result = steps.run(
        "The check of the findings before the analysis",
        lambda: run_validation_phase(total_findings=total_findings, **phase_kwargs),
        effect="The run went on with the findings as the scanners reported them.")
    return result if result is not None else (None, total_findings)


def _scanner_findings(steps: RunSteps, sarif_files: list) -> list[dict]:
    """The findings straight from the scanners' files; an unreadable one is named."""
    from core.sarif.parser import parse_sarif_findings
    rows: list[dict] = []
    for path in sarif_files:
        try:
            rows += parse_sarif_findings(Path(path))
        except Exception as error:  # noqa: BLE001 — the other files still count
            steps.record(f"Reading the scan result {Path(path).name}", error, effect="Its findings are missing.")
    return rows


def _fail_or_warn_missing_analysis(steps: RunSteps, rc: int, stderr: str) -> None:
    """Phase 3 finished without an analysis report.

    A nonzero analysis subprocess is a failed phase: nothing more is started
    and the run fails once its report, with the findings of the scan, is
    written. rc == 0 with no report warns and goes on (nothing to analyse is
    not an error).
    """
    if rc != 0:
        print(f"✗ Analysis subprocess failed (exit code {rc})",
              file=sys.stderr)
        if stderr:
            print(f"    Error: {sanitise_for_terminal(stderr, max_len=500)}",
                  file=sys.stderr)
        logger.error("Phase 3 failed - rc=%d, stderr=%s", rc, stderr[:200])
        if steps.final is None:
            steps.record("The preparation of the findings", RuntimeError(
                f"analysis subprocess exited {rc} with no analysis report"), stop=True)
        return
    print("⚠️  Analysis produced no output", file=sys.stderr)
    if stderr:
        print(f"    Error: {sanitise_for_terminal(stderr, max_len=500)}",
              file=sys.stderr)
    logger.warning("Phase 3 produced no report - rc=%d, stderr=%s",
                   rc, stderr[:200])


def _warn_analysis_rc_with_report(rc: int, analysis: dict | None = None) -> None:
    """Phase 3 wrote its report but the subprocess exited nonzero.

    The report existing means the failure hit AFTER the results were
    persisted (post-report teardown), so the run deliberately proceeds
    on the written report and still exits 0 — but the child's rc must
    be visible, not silently absorbed into "Analysis complete". A child that
    reports that no finding was analysed says so with its exit code as well;
    the closing text gives the reasons for that.
    """
    if rc == 0 or (rc == 1 and (analysis or {}).get("execution_status") == "failed"):
        return
    print(f"⚠️  Analysis subprocess exited {rc} after writing its "
          "report — continuing on the written report",
          file=sys.stderr)
    logger.warning(
        "Phase 3 subprocess exited %d after writing the analysis "
        "report — proceeding on the written report", rc,
    )


#: Findings shown in the closing table if fewer were analysed.
_CONSOLE_FINDINGS = 25

_SEMGREP_LOST = "Its findings are missing from this report."


#: What an earlier run into the same folder may have left; this run's phases are
#: judged by these files, so an old one must not answer for them.
_EARLIER_RESULTS = (
    ".semgrep_failed", ".semgrep_timeout",
    "scan/scan_metrics.json", "scan/combined.sarif", "codeql/codeql_report.json",
    "validation/findings.json", "autonomous/autonomous_analysis_report.json",
    "orchestrated_report.json",
)


def _set_aside_earlier_run(out_dir: Path, imported_files: list[str]) -> None:
    """Rename the results of an earlier run in this folder, but no file that this run imports."""
    imported = {Path(name).resolve() for name in imported_files}
    # The files of single rule packs are read when they could not be merged.
    single = (f"scan/{path.name}" for path in (out_dir / "scan").glob("semgrep_*.sarif"))
    set_aside_earlier_results(out_dir, tuple(
        name for name in (*_EARLIER_RESULTS, *single) if (out_dir / name).resolve() not in imported))


def _prepare_file_list(target: Path, out_dir: Path) -> None:
    """Bring the file list of this run up to date, also in a folder that has one.

    An earlier run may have left a list. Its unchanged files are taken over, the
    others read again; a list that fails its signature check is replaced. The
    list of another project is set aside. The key for the signature is prepared
    first, because it is refused once sandboxed tools have started.
    """
    from core.inventory import build_inventory, read_checklist_meta
    from core.inventory.checklist_frame_mac import prepare_frame_key
    prepare_frame_key()
    recorded = read_checklist_meta(out_dir).get("target_path")
    if isinstance(recorded, str) and recorded and os.path.realpath(recorded) != os.path.realpath(target):
        print(f"The output folder has the file list of another project ({sanitise_for_terminal(recorded, max_len=300)}). "
              "It is not used; a new one is made.")
        set_aside_earlier_results(out_dir, ("checklist.json", "checklist/index.json"))
    build_inventory(str(target), str(out_dir))
    logger.debug("Inventory checklist built: %s", out_dir / "checklist.json")


def _semgrep_failure(rc: int, stderr: str | None, metrics_file: Path) -> tuple[str, str]:
    """(one sentence, next step) about a Semgrep scan that gave no result.

    The scanner uses exit code 4 when no rule pack gave a usable result, or
    when one failed in an offline scan. Any other code means that the scanner
    itself broke off.
    """
    if rc == 4:
        try:
            metrics = load_json(metrics_file)
        except (OSError, ValueError):
            metrics = None
        metrics = metrics if isinstance(metrics, dict) else {}
        absent = metrics.get("semgrep_not_installed")
        if isinstance(absent, str) and absent:
            return f"{sanitise_for_terminal(absent, max_len=300)} {_SEMGREP_LOST}", INSTALL_SEMGREP
        what = ("no rule pack gave a usable result" if metrics.get("semgrep_all_failed") is not False
                else "a rule pack failed, and an offline scan needs all of them")
        return " ".join(filter(None, [
            f"Semgrep did not finish: {what}.", semgrep_failure_reason(metrics), _SEMGREP_LOST])), SEE_ABOVE
    detail = telling_line(stderr)
    detail = f": {sanitise_for_terminal(detail, max_len=200)}" if detail else ""
    return f"Semgrep did not finish ({how_it_ended(rc)}{detail}). {_SEMGREP_LOST}", SEE_ABOVE


def _broken_sarif(path: Path, expected_findings: object) -> str:
    """Why a result file cannot be used, or ``""``. *expected_findings* is the
    number its scanner has recorded."""
    from core.sarif.parser import count_results, load_sarif
    data = load_sarif(path)
    if data is None or not isinstance(data.get("runs"), list):
        return f"the result file {path.name} is missing or cannot be read"
    if type(expected_findings) is int and expected_findings > 0 and not count_results(data):
        return f"the result file {path.name} is empty, but {expected_findings} finding(s) were recorded"
    return ""


def _semgrep_results(folder: Path) -> tuple[dict, list[Path], str]:
    """(metrics, SARIF files, problem) of a scanner that ended with exit code 0.

    An exit code alone is no proof: the scanner writes its metrics last, so a
    scan without readable, complete metrics did not finish.
    """
    metrics = load_json(folder / "scan_metrics.json")
    if (not isinstance(metrics, dict) or type(metrics.get("total_findings")) is not int
            or not isinstance(metrics.get("execution_status"), str)):
        return {}, [], ("Semgrep did not finish: its record scan_metrics.json is missing or not complete. "
                        + _SEMGREP_LOST)
    if metrics.get("sarif_merge_failed"):
        return metrics, list(folder.glob("semgrep_*.sarif")), ""
    combined = folder / "combined.sarif"
    broken = _broken_sarif(combined, metrics["total_findings"])
    if broken:
        return {}, [], f"Semgrep has no usable results: {broken}. {_SEMGREP_LOST}"
    return metrics, [combined], ""


def _scanner_count(metrics: dict | None, *, complete: bool) -> int | str:
    """The number of findings to show for a scanner; never a bare number if it left something out."""
    if metrics and nothing_scanned(metrics):
        return "nothing was scanned"
    if metrics and metrics.get("execution_status") == NOT_APPLICABLE:
        return NO_CODEQL_LANGUAGE
    if not metrics or metrics.get("execution_status") == "error":
        return "did not finish"
    found = metrics.get("total_findings", 0)
    if complete:
        return found
    return f"at least {found} (not complete)" if found else "not complete"


def _note_unscanned(semgrep: dict, codeql: dict, results: list[Path], out_dir: Path, target: Path) -> None:
    """Bring the record of files that were not scanned up to date with what CodeQL has read."""
    alone = codeql.get("not_scanned")
    if isinstance(alone, dict) and alone.get("list"):
        codeql["not_scanned"] = {**alone, "list": f"codeql/{alone['list']}"}
    entry = semgrep.get("not_scanned")
    if not isinstance(entry, dict) or entry.get("unknown"):
        return
    if results:
        from core.coverage.record import build_from_codeql
        from packages.semgrep.runner import SCOPE_EXCLUDE_BASELINE
        record = build_from_codeql(results[0], extra_sarif_paths=results[1:], repo_root=target)
        if record:
            entry = with_other_scanner(entry, out_dir / "scan", record["files_examined"], SCOPE_EXCLUDE_BASELINE)
    semgrep["not_scanned"] = {**entry, "list": f"scan/{entry['list']}"} if entry.get("list") else entry


def _codeql_missing(metrics: dict) -> str:
    return sanitise_for_terminal(str(metrics.get("missing_coverage") or "unknown"), max_len=300)


def _codeql_problem(metrics: dict | None, reason: str = "") -> str:
    """Why a CodeQL run does not count as a full scan; empty only for ``ok``.

    A run that exited non-zero, or left no readable report, has no metrics;
    *reason* then says what is known.
    """
    if not metrics:
        return "CodeQL failed. It has no results in this scan" + (f": {reason}" if reason else "")
    status = metrics.get("execution_status")
    if status in ("ok", NOT_APPLICABLE):
        return ""
    if status == "partial":
        return f"CodeQL is incomplete. {_codeql_missing(metrics)}"
    return f"CodeQL did not report success. {_codeql_missing(metrics)}"


def _print_codeql_tick(ran: bool, metrics: dict | None, reason: str = "") -> None:
    """The CodeQL line of the closing "RAPTOR has autonomously" list."""
    if ran and metrics and metrics.get("execution_status") == NOT_APPLICABLE:
        print(f"   – CodeQL: {NO_CODEQL_LANGUAGE}")
    elif ran:
        problem = _codeql_problem(metrics, reason)
        print(f"   {'⚠' if metrics else '✗'} {problem}" if problem else "   ✓ Scanned with CodeQL")


def _joern_phase(metrics: dict) -> dict:
    """The Joern part of the final report. *metrics* is empty if it never ran."""
    return {
        "enabled": bool(metrics),
        "completed": bool(metrics) and not metrics.get("degraded"),
        "findings": metrics.get("total_findings", 0),
        "errors": list(metrics.get("errors") or []),
    }


def _print_joern_tick(metrics: dict) -> None:
    """The Joern line of the closing list: no findings is not the same as not scanned."""
    if metrics:
        print("   ⚠ Joern scan incomplete; its missing findings do not mean clean code"
              if metrics.get("degraded") else "   ✓ Scanned with Joern")


def _sca_phase(ran: bool, metrics: dict, result, error: str = "") -> dict:
    """The SCA part of the final report: the deep phase, or the default agent.

    *metrics* is the summary the agent printed; *result* is the deep phase's own.
    *error* says why there is neither, so that the report counts it as failed.
    """
    counts = {name: getattr(result, name) if result else metrics.get(name, 0)
              for name in ("deps_analysed", "vuln_findings", "hygiene_findings",
                           "supply_chain_findings")}
    return {
        "enabled": ran,
        "completed": bool(result or metrics),
        **counts,
        "llm_reviews": result.llm_reviews_run if result else 0,
        "triage_run": result.triage_run if result else False,
        **({"error": error} if error else {}),
    }


def _sca_problem(rc: int, metrics: dict, stderr: str) -> str:
    """Why the dependency scan gave no result; empty if it gave one."""
    if rc == 0:
        return "" if metrics else "it ended without a summary"
    lines = stderr.strip().splitlines()
    return sanitise_for_terminal(lines[-1], max_len=300) if lines else f"exit code {rc}"


def _sca_refusal(error: BaseException) -> str:
    """Why the dependency scan did not run, unless *error* has to end the run."""
    if ends_run(error):
        raise error
    if isinstance(error, SandboxSetupError):
        reason = sanitise_for_terminal(" ".join(str(error.reason).split()), max_len=300)
        return f"the sandbox could not start: {reason}"
    return sanitise_exception_message(error, max_len=300) or type(error).__name__


def _print_sca_failure(problem: str) -> None:
    print(f"\n⚠️  Dependency scan failed: {problem}\n"
          "   This run has no dependency findings. That does not mean that the "
          "dependencies are safe.", file=sys.stderr)


def _analysis_tick(analysis: dict, orchestration: dict | None, state: str = "") -> str:
    """The closing line about the analysis; a tick only if something was analysed."""
    settled = sum(block.get("skipped_llm_calls") or 0
                  for block in analysis.values() if isinstance(block, dict))
    # The agent also counts the findings that a mechanical check settled.
    done = max((analysis.get("analyzed") or 0) - settled,
               (orchestration or {}).get("orchestration", {}).get("findings_analysed") or 0)
    if done:
        return "   ✓ Analysed vulnerabilities"
    if analysis.get("processed") == 0:
        return "   ✓ No findings to analyse"
    if settled and settled >= (analysis.get("processed") or 0):
        return "   ✓ Settled all findings by mechanical checks, without a model"
    if state == "prepared":
        return "   ✓ Prepared the findings for analysis in this session"
    return "   ⚠ Vulnerabilities were not analysed; see the messages above"


def _analysis_phase(analysis: dict, counts: dict, gaps: list[Gap], *, llm_available: bool,
                    show_dataflow: bool) -> dict:
    """The analysis part of the final report. Prepared findings are not analysed ones."""
    done = counts["analysed"] + counts["settled"]
    faults = [gap.what for gap in gaps if not gap.expected]
    prepared = [gap.what for gap in gaps if gap.expected]
    phase = {
        "completed": bool(done or not counts["total"]) and not prepared,
        "skipped": not llm_available,
        "analysed": counts["analysed"],
        "not_analysed": counts["not_analysed"],
        "failed": counts["failed"],
        **{key: analysis.get(key, 0) for key in
           ("exploitable", "exploits_generated", "patches_generated")},
        "dataflow_validated": analysis.get("dataflow_validated", 0) if show_dataflow else 0,
    }
    if faults:
        phase["error"] = " ".join(faults)
    elif prepared:
        phase["skipped_reason"] = " ".join(prepared)
    return phase


def _orchestration_phase(orchestration: dict | None, gaps: list[Gap]) -> dict:
    if orchestration:
        return {**orchestration.get("orchestration", {}), "completed": True}
    return {"completed": False, "mode": "none", "skipped": True,
            "skipped_reason": " ".join(gap.what for gap in gaps)
            or "The parallel analysis was not needed."}


def _run_gaps(*, analysis: list[Gap], semgrep_problem: str, semgrep_next: str, semgrep: dict | None,
              codeql_problem: str, codeql_next: str, joern: dict,
              sca_problem: str, openant_error: str, taint_error: str, audit: dict,
              steps: Sequence[Gap] = ()) -> list[Gap]:
    """Everything this run left out, the analysis first."""
    gaps = [*analysis, *(Gap(what, step) for what, step in scan_gaps(semgrep or {}))]
    again = SEE_ABOVE
    if semgrep_problem:
        gaps.append(Gap(semgrep_problem, semgrep_next or again))
    if codeql_problem:
        gaps.append(Gap(codeql_problem.rstrip(".") + ".", codeql_next or again))
    if joern.get("degraded"):
        gaps.append(Gap("The Joern scan is incomplete.", again))
    for name, problem in (("The dependency check (SCA)", sca_problem), ("The OpenAnt scan", openant_error),
                          ("The cross-file taint analysis", taint_error)):
        if problem:
            gaps.append(Gap(f"{name} failed: {problem.rstrip('.')}.", again))
    if audit.get("enabled") and not audit.get("completed"):
        reason = sanitise_for_terminal(str(audit.get("skipped_reason") or "unknown reason"), max_len=300)
        gaps.append(Gap(f"The gap audit (--gap-audit) did not complete: {reason.rstrip('.')}.",
                        audit.get("resume_command", "")))
    return [*gaps, *steps]


def _outcome_lines(outcome: RunOutcome, indent: str = "  ") -> list[str]:
    lines = []
    for gap in outcome.gaps:
        lines.append(f"{indent}{'•' if gap.expected else '⚠'} {gap.what}")
        if gap.next_step:
            lines.append(f"{indent}  What to do: {gap.next_step}")
    lines.extend(f"{indent}• {text}" for text in outcome.left_out)
    return lines


def _sca_report(out_dir: Path, metrics: dict, result) -> str | None:
    """The report of the SCA phase that completed in THIS run, or None."""
    folder = "sca_deep" if result else "sca" if metrics else None
    path = out_dir / folder / "report.md" if folder else None
    return str(path) if path and path.is_file() else None


def _codeql_phase(enabled: bool, metrics: dict | None, *, ran: bool, reason: str = "") -> dict:
    """The CodeQL part of the scanning phase in the final report.

    The scanning phase counts as completed when Semgrep has results. The error
    recorded here is what makes it partial when CodeQL ran and was not ``ok``.
    """
    problem = _codeql_problem(metrics, reason) if ran else ""
    metrics = metrics or {}
    usable = ran and metrics.get("execution_status") in ("ok", "partial")
    phase: dict = {"codeql": {
        "enabled": enabled,
        "completed": usable,
        "findings": metrics.get("total_findings") if usable else None,
        "languages": list(metrics.get("languages_detected", {}).keys()),
        "execution_status": metrics.get("execution_status", "unknown"),
        "lost_languages": metrics.get("lost_languages", []),
    }}
    if problem:
        phase["error"] = problem
    return phase


def _print_codeql_outcome(metrics: dict, codeql_stderr: str) -> None:
    problem = _codeql_problem(metrics)
    if problem:
        print(f"\n⚠️  {problem}", file=sys.stderr)
        _print_codeql_stderr_tail(codeql_stderr)
    else:
        print("\n✓ CodeQL scan complete:")


def _load_codeql_results(codeql_dir: Path, codeql_stderr: str) -> tuple[dict, list[Path]]:
    """Metrics and SARIF files of a CodeQL child that exited 0, also if partial."""
    metrics = load_json(codeql_dir / "codeql_report.json")
    if not isinstance(metrics, dict) or not metrics:
        print("⚠️  CodeQL ended without a readable codeql_report.json", file=sys.stderr)
        return {}, []
    # What CodeQL says in its reports, the agent has judged; here only whether they can still be read.
    recorded = [Path(name) for name in metrics.get("sarif_files") or []]
    expected = metrics.get("total_findings") if len(recorded) == 1 else None
    broken = {path: why for path in recorded if (why := _broken_sarif(path, expected))}
    sarif_files = [path for path in recorded if path not in broken]
    if broken:
        metrics["execution_status"] = "partial" if sarif_files else "error"
        metrics["missing_coverage"] = " ".join(filter(None, [
            str(metrics.get("missing_coverage") or ""),
            *(f"Findings are missing: {why}." for why in broken.values())]))
    _print_codeql_outcome(metrics, codeql_stderr)
    print(f"  - Languages: {', '.join(metrics.get('languages_detected', {}).keys())}")
    print(f"  - Findings: {metrics.get('total_findings', 0)}")
    print(f"  - SARIF files: {len(sarif_files)}")
    return metrics, sarif_files


def _print_codeql_stderr_tail(codeql_stderr: str) -> None:
    """Relay the tail of a failed CodeQL run's stderr to the operator.

    CodeQL error lines quote target file paths, and file names may
    legally carry ESC/C1 bytes — escape each relayed line like every
    other child-output relay here. The language-detection hint keys
    off the raw lines (the escape never rewrites plain ASCII, but
    matching pre-escape keeps the two concerns independent).
    """
    stderr_tail = (codeql_stderr or "").rstrip().splitlines()[-15:]
    if stderr_tail:
        print("   CodeQL stderr (last 15 lines):")
        for line in stderr_tail:
            print(f"     {sanitise_for_terminal(line, max_len=300)}")
    if any("No CodeQL-supported languages detected" in line
           for line in stderr_tail):
        print(
            "   Hint: language auto-detection rejected every candidate "
            "(typically because the target has no build files — go.mod, "
            "package.json, pyproject.toml, CMakeLists.txt, etc.). "
            "Pass --languages cpp,python,javascript,go (or a subset) "
            "to bypass auto-detection."
        )


def _collect_child_pass_costs(prepass_result, postpass_result,
                              audit_postpass) -> list[tuple[str, float]]:
    """(label, spend_usd) per opt-in pass subprocess that recorded spend.

    The headline run cost otherwise counts only the orchestration
    phase; --understand / --validate passes settle their
    credential-proxy ledger into ``cc-proxy-spend.json`` in their own
    run dirs, and --gap-audit writes ``cost-breakdown.json`` with the
    authoritative ``totals.total_spend_usd``. Best-effort join: passes
    that recorded nothing (skipped, or non-proxy dispatch, which has
    no spend ledger) contribute nothing.
    """
    def _proxy_spend(run_dir) -> float:
        data = load_json(Path(run_dir) / "cc-proxy-spend.json")
        if not isinstance(data, dict):
            return 0.0
        try:
            return max(float(data.get("reconciled_usd") or 0.0), 0.0)
        except (TypeError, ValueError):
            return 0.0

    costs: list[tuple[str, float]] = []
    understand_dir = getattr(prepass_result, "understand_dir", None)
    if getattr(prepass_result, "ran", False) and understand_dir:
        spend = _proxy_spend(understand_dir)
        if spend > 0:
            costs.append(("understand pre-pass", spend))
    audit_dir = (audit_postpass or {}).get("audit_dir")
    if audit_dir:
        data = load_json(Path(audit_dir) / "cost-breakdown.json")
        totals = data.get("totals") if isinstance(data, dict) else None
        if not isinstance(totals, dict):
            totals = {}
        try:
            spend = float(totals.get("total_spend_usd") or 0.0)
        except (TypeError, ValueError):
            spend = 0.0
        if spend > 0:
            costs.append(("gap-audit", spend))
    validate_dir = getattr(postpass_result, "validate_dir", None)
    if getattr(postpass_result, "ran", False) and validate_dir:
        spend = _proxy_spend(validate_dir)
        if spend > 0:
            costs.append(("validate post-pass", spend))
    return costs


def _materialise_threat_model_phase(
    *,
    target: Path,
    out_dir: Path,
    prepass_result,
    refresh: bool = False,
    allow_stale: bool = False,
) -> _ThreatModelSummary:
    """Create project/run threat-model artefacts from an understand pre-pass."""
    summary: _ThreatModelSummary = {
        "enabled": True,
        "completed": False,
        "refresh": bool(refresh),
        "entry_points": 0,
        "trust_boundaries": 0,
        "sinks": 0,
        "unchecked_flows": 0,
        # ``hardcoded_literal_count`` — count of detected hardcoded-
        # literal-credential findings. The name avoids "secret" /
        # "credential" / "key" / "token" so CodeQL's
        # ``py/clear-text-logging-sensitive-data`` doesn't flag the
        # dict-access flow itself. Operator-visible labels keep
        # "hardcoded secrets" wording (clearest for the operator);
        # CodeQL FP at the print sites is suppressed via per-line
        # ``# lgtm[query-id]`` comments rather than degrade the
        # labels.
        "hardcoded_literal_count": 0,
        "generated_candidates": 0,
        "threat_model_json": None,
        "threat_model_markdown": None,
        "candidate_sarif": None,
        "context_map": None,
        "skipped_reason": None,
        "allow_stale": bool(allow_stale),
    }
    if not prepass_result or not prepass_result.ran or not prepass_result.context_map_path:
        reason = getattr(prepass_result, "skipped_reason", None) if prepass_result else "understand pre-pass did not run"
        try:
            from core.orchestration.understand_bridge import find_understand_output
            understand_dir, stale = find_understand_output(out_dir, target_path=str(target))
            if understand_dir and (understand_dir / "context-map.json").exists():
                context_map_path = understand_dir / "context-map.json"
                summary["reused_context_map"] = True
                if stale:
                    summary["stale_files"] = sorted(stale)
                    if not allow_stale:
                        summary["skipped_reason"] = (
                            "reused /understand context-map is stale; rerun "
                            "with --threat-model-use-stale to accept it"
                        )
                        return summary
                    logger.warning(
                        "Threat model reused stale /understand context-map from %s (%d stale files)",
                        understand_dir, len(stale),
                    )
            else:
                try:
                    from core.understand_graph import build_context_map, graph_path_for_run
                    graph_path = graph_path_for_run(out_dir, str(target))
                    graph_context, graph_stale = build_context_map(graph_path, str(target))
                    if graph_context:
                        context_map_path = out_dir / "context-map.graph.json"
                        save_json(context_map_path, graph_context, mode=0o600)
                        summary["reused_context_map"] = True
                        summary["reused_graph"] = str(graph_path)
                        if graph_stale:
                            summary["stale_files"] = sorted(graph_stale)
                            if not allow_stale:
                                summary["skipped_reason"] = (
                                    "reused /understand graph is stale; rerun "
                                    "with --threat-model-use-stale to accept it"
                                )
                                return summary
                    else:
                        summary["skipped_reason"] = reason or "understand pre-pass did not produce context-map.json"
                        return summary
                except Exception as e:  # noqa: BLE001
                    logger.debug("Threat model graph fallback failed: %s", e)
                    summary["skipped_reason"] = reason or "understand pre-pass did not produce context-map.json"
                    return summary
        except Exception as e:  # noqa: BLE001
            logger.debug("Threat model fallback lookup failed: %s", e)
            summary["skipped_reason"] = reason or "understand pre-pass did not produce context-map.json"
            return summary
    else:
        context_map_path = Path(prepass_result.context_map_path)
    context_map = load_json(context_map_path)
    if not isinstance(context_map, dict):
        summary["skipped_reason"] = f"invalid context map: {context_map_path}"
        return summary

    from core.threat_model import (
        diff_context_map,
        enrich_from_context_map,
        from_context_map,
        link_verified_outcomes,
        lint_model,
        load_model,
        project_threat_model_paths,
        project_threat_model_report_path,
        save_model,
        save_report,
    )

    # OWNER RULE: the threat-model phase READS AND WRITES project
    # state (model, report, project.json mutation, verified-outcome
    # linking), so the project comes from the RUN PIN — and only when
    # the pinned project's target actually matches this run's target.
    # The pre-fix ``find_project_for_target`` was a FIRST-MATCH scan
    # over all projects: with twin/machine projects sharing a target,
    # a run pinned to A wrote its threat model into an arbitrary
    # sibling B. A standalone (pin-null) run keeps only run-local
    # artifacts — a projectless run must not refresh any project's
    # model.
    project = None
    try:
        from core.project.project import ProjectManager
        from core.run.pin import resolve_run_pin
        mgr = ProjectManager()
        pin = resolve_run_pin(out_dir)
        if pin.project is not None and pin.writes_allowed:
            candidate = mgr.load(pin.project)
            if candidate is not None:
                try:
                    same = (Path(candidate.target).resolve()
                            in [Path(target).resolve(),
                                *Path(target).resolve().parents])
                except OSError:
                    same = False
                if same:
                    project = candidate
                else:
                    logger.warning(
                        "threat model: pinned project '%s' does not own "
                        "target %s — keeping run-local artifacts only",
                        pin.project, target,
                    )
    except Exception:  # noqa: BLE001
        mgr = None

    project_backed = project is not None
    if project is not None:
        json_path, markdown_path = project_threat_model_paths(project)
    else:
        json_path = out_dir / "threat-model.json"
        markdown_path = out_dir / "THREAT_MODEL.md"
        project = type("_RunThreatProject", (), {
            "name": Path(target).name,
            "target": str(target),
            "output_dir": str(out_dir),
        })()

    # Capture mtime at load time so save_model can refuse if a
    # concurrent writer (a second /agentic run, an operator
    # editor session, ``threat-model lint`` in parallel) raced
    # us. Lost-update race protection.
    load_mtime: float | None = None
    if project_backed and json_path.exists():
        try:
            load_mtime = json_path.stat().st_mtime
        except OSError:
            load_mtime = None

    existing_model = load_model(json_path) if project_backed else None
    try:
        if existing_model is not None and not refresh:
            model = enrich_from_context_map(existing_model, context_map)
            save_model(model, json_path, markdown_path, expected_mtime=load_mtime)
            summary["model_preserved"] = True
            summary["model_refreshed"] = False
            summary["model_migrated"] = True
        else:
            model = from_context_map(project, context_map)
            save_model(model, json_path, markdown_path)
            summary["model_preserved"] = False
            summary["model_refreshed"] = True
            summary["model_migrated"] = False
    except RuntimeError as e:
        logger.warning("Threat model save refused (concurrent writer?): %s", e)
        model = existing_model or from_context_map(project, context_map)
        summary["model_preserved"] = existing_model is not None
        summary["model_refreshed"] = existing_model is None
    except Exception as e:  # noqa: BLE001
        logger.warning("Threat model construction failed: %s", e)
        model = existing_model or from_context_map(project, context_map)
        summary["model_preserved"] = existing_model is not None
        summary["model_refreshed"] = existing_model is None

    linked_outcomes = 0
    try:
        from core.labeled_attempts.view import collect_outcomes
        project_root = Path(project.output_dir) if project_backed else None
        outcomes = collect_outcomes(out_dir, project_root=project_root)
        linked_outcomes = len(outcomes)
        if outcomes:
            link_verified_outcomes(model, outcomes)
            # Capture mtime again (we just wrote above) before the
            # outcomes-merge save, so a concurrent writer that
            # sneaked in between the two saves is still caught.
            try:
                outcomes_mtime = json_path.stat().st_mtime
            except OSError:
                outcomes_mtime = None
            save_model(
                model, json_path, markdown_path,
                expected_mtime=outcomes_mtime,
            )
    except RuntimeError as e:
        logger.warning("Threat model save refused (concurrent writer?): %s", e)
    except Exception as e:  # noqa: BLE001
        logger.debug("Threat model verified-outcome linking skipped: %s", e)

    if mgr is not None and hasattr(project, "name") and hasattr(project, "to_dict"):
        try:
            # RMW mutator, never a full-dict save of a stale snapshot:
            # this pass runs AFTER long context-map work, and a bare
            # save_json here resurrected trust markers removed (and
            # dropped settings written) in the meantime.
            mgr.update_threat_model_stamp(
                project.name,
                updated_at=model.updated_at,
                path=str(json_path),
            )
        except Exception as e:  # noqa: BLE001
            logger.debug("Threat model project metadata update skipped: %s", e)

    candidate_sarif = out_dir / "threat-model-candidates.sarif"
    candidate_count = _write_threat_model_candidate_sarif(context_map, candidate_sarif)
    lint = lint_model(model)
    drift = diff_context_map(model, context_map)
    report_path = (
        project_threat_model_report_path(project)
        if project_backed else out_dir / "threat-model-report.md"
    )
    save_report(model, report_path, lint=lint, drift=drift)
    lint_path = out_dir / "threat-model-lint.json"
    drift_path = out_dir / "threat-model-drift.json"
    threats_path = out_dir / "threats.json"
    save_json(lint_path, {"issues": lint})
    save_json(drift_path, drift)
    save_json(threats_path, {"threats": model.threats})

    summary.update({
        "completed": True,
        "entry_points": len(context_map.get("entry_points") or context_map.get("sources") or []),
        "trust_boundaries": len(context_map.get("trust_boundaries") or []),
        "sinks": len(context_map.get("sink_details") or context_map.get("sinks") or []),
        "unchecked_flows": len(context_map.get("unchecked_flows") or []),
        "hardcoded_literal_count": len(context_map.get("hardcoded_secrets") or []),
        "generated_candidates": candidate_count,
        "threat_model_json": str(json_path),
        "threat_model_markdown": str(markdown_path),
        "threat_model_report": str(report_path),
        "threat_model_lint": str(lint_path),
        "threat_model_drift": str(drift_path),
        "threats": str(threats_path),
        "threats_count": len(model.threats),
        "controls_count": len(model.controls),
        "evidence_count": len(model.evidence),
        "lint_issues": len(lint),
        "drifted": bool(drift.get("is_drifted")),
        "verified_outcomes_linked": linked_outcomes,
        "candidate_sarif": str(candidate_sarif) if candidate_count else None,
        "context_map": str(context_map_path),
    })
    save_json(out_dir / "threat-model-summary.json", summary)
    return summary


def _sarif_line(value, default: int = 1) -> int:
    try:
        line = int(value)
    except (TypeError, ValueError):
        return default
    return line if line > 0 else default


def _write_threat_model_candidate_sarif(context_map: dict, sarif_path: Path) -> int:
    flows = context_map.get("unchecked_flows") or []
    if not isinstance(flows, list) or not flows:
        return 0
    entries = {
        str(e.get("id")): e for e in (context_map.get("entry_points") or [])
        if isinstance(e, dict) and e.get("id")
    }
    sinks = {
        str(s.get("id")): s for s in (context_map.get("sink_details") or [])
        if isinstance(s, dict) and s.get("id")
    }
    results = []
    for idx, flow in enumerate(flows, start=1):
        if not isinstance(flow, dict):
            continue
        entry = entries.get(str(flow.get("entry_point") or ""), {})
        sink = sinks.get(str(flow.get("sink") or ""), {})
        sink_file = str(sink.get("file") or flow.get("file") or "unknown")
        sink_line = _sarif_line(sink.get("line") or flow.get("line"))
        entry_file = str(entry.get("file") or sink_file)
        entry_line = _sarif_line(entry.get("line"), default=sink_line)
        severity = str(flow.get("severity") or "warning").lower()
        level = "error" if severity in {"critical", "high"} else "warning"
        message = str(flow.get("missing_boundary") or "Unchecked flow from entry point to sink")
        flow_id = str(flow.get("id") or f"UF-{idx:03d}")
        rule_id = "raptor.threat_model.unchecked_flow"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{flow_id}: {message}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": sink_file},
                    "region": {"startLine": sink_line, "endLine": sink_line},
                },
                "message": {"text": str(sink.get("notes") or message)},
            }],
            "codeFlows": [{
                "threadFlows": [{
                    "locations": [
                        {
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": entry_file},
                                    "region": {"startLine": entry_line},
                                },
                                "message": {"text": str(entry.get("notes") or flow.get("entry_point") or "entry point")},
                            }
                        },
                        {
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": sink_file},
                                    "region": {"startLine": sink_line},
                                },
                                "message": {"text": str(sink.get("notes") or flow.get("sink") or "sink")},
                            }
                        },
                    ]
                }]
            }],
            "properties": {
                "source": "threat_model",
                "entry_point": flow.get("entry_point"),
                "sink": flow.get("sink"),
                "severity": severity,
            },
            "fingerprints": {
                "matchBasedId/v1": f"threat-model:{flow_id}:{flow.get('entry_point')}:{flow.get('sink')}",
            },
        })

    if not results:
        return 0
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "RAPTOR Threat Model",
                    "rules": [{
                        "id": "raptor.threat_model.unchecked_flow",
                        "name": "Unchecked flow from mapped entry point to sink",
                        "shortDescription": {
                            "text": "Threat-model candidate from /understand unchecked flow"
                        },
                    }],
                }
            },
            "results": results,
        }],
    }
    save_json(sarif_path, sarif)
    return len(results)


def _print_threat_model_phase(summary: _ThreatModelSummary) -> None:
    print("\n" + "=" * 70)
    print("THREAT MODEL PHASE")
    print("=" * 70)
    if not summary.get("completed"):
        print(f"Skipped: {summary.get('skipped_reason') or 'not available'}")
        return
    print(f"  entry_points:         {summary.get('entry_points', 0)}")
    print(f"  trust_boundaries:     {summary.get('trust_boundaries', 0)}")
    print(f"  sinks:                {summary.get('sinks', 0)}")
    print(f"  unchecked_flows:      {summary.get('unchecked_flows', 0)}")
    # CodeQL ``py/clear-text-logging-sensitive-data`` flags this
    # print because the f-string literal contains "hardcoded_secrets".
    # The value is the integer COUNT of detected findings; the label
    # is the clearest wording for the operator surface. Suppress at
    # the print site rather than degrade the label.
    print(  # lgtm[py/clear-text-logging-sensitive-data]
        f"  hardcoded_secrets:    "
        f"{summary.get('hardcoded_literal_count', 0)}"
    )
    print(f"  generated_candidates: {summary.get('generated_candidates', 0)}")
    print(f"  threats:              {summary.get('threats_count', 0)}")
    print(f"  controls:             {summary.get('controls_count', 0)}")
    print(f"  evidence:             {summary.get('evidence_count', 0)}")
    print(f"  lint_issues:          {summary.get('lint_issues', 0)}")
    print(f"  drifted:              {'yes' if summary.get('drifted') else 'no'}")
    if summary.get("model_migrated"):
        print("  model_migrated:       yes")
    print(f"  model:                {summary.get('threat_model_json')}")
    if summary.get("threat_model_report"):
        print(f"  report:               {summary.get('threat_model_report')}")
    if summary.get("reused_context_map"):
        print(f"  reused_context_map:   {summary.get('context_map')}")
    if summary.get("stale_files"):
        print(f"  stale_files:          {len(summary.get('stale_files') or [])}")
    if summary.get("candidate_sarif"):
        print(f"  handoff:              {summary.get('candidate_sarif')}")


def run_command_streaming(
    cmd: list,
    description: str,
    timeout: int = 1800,
) -> tuple[int, str, str]:
    """
    Run a command and stream output in real-time while also capturing it.

    This is useful for long-running commands where you want to show progress
    to the user but still capture the full output for processing.

    Args:
        cmd: Command and arguments as a list
        description: Human-readable description of the command
        timeout: Wall-clock timeout in seconds (default 1800 = 30 min).
            ``0`` disables the timeout entirely — caller's responsibility
            to Ctrl-C if the subprocess hangs. Operator-overridable via
            the ``--phase-timeout`` CLI flag for kernel-scale targets
            where the analysis subprocess can take hours.

    Returns:
        Tuple of (return_code, stdout, stderr)
    """
    import threading

    logger.info("Running: %s", description)
    print(f"\n[*] {description}...")

    def stream_output(pipe, storage, prefix: str="") -> None:
        """Read from pipe line by line and print while storing."""
        try:
            for line in iter(pipe.readline, ''):
                if line:
                    storage.append(line)
                    # Strip [INFO] prefix for cleaner output.
                    # Keep [WARNING], [ERROR], [DEBUG] visible.
                    display = line.rstrip()
                    display = display.removeprefix("[INFO] ")
                    print(f"{prefix}{display}", flush=True)
        except Exception as exc:  # noqa: BLE001
            # Pre-fix the exception silently exited the reader thread.
            # Parent never learned the child's output stopped
            # streaming, and the consumed-but-not-stored output was
            # dropped from run logs. Push a sentinel so the caller
            # can detect truncation post-hoc, and surface the cause
            # to stderr (loggers may not be configured at this depth
            # of the call stack).
            sentinel = (
                f"[RAPTOR stream_output reader aborted: "
                f"{type(exc).__name__}: {exc!s}]\n"
            )
            storage.append(sentinel)
            # Last-ditch surface at thread abort: stderr may be a
            # closed/broken pipe (OSError) or a closed text stream
            # (ValueError) — nothing else is worth dying over here.
            with contextlib.suppress(OSError, ValueError):
                print(sentinel, end="", file=sys.stderr, flush=True)
        finally:
            pipe.close()

    # Phase B credential-isolation: when raptor_agentic.py was
    # itself spawned with a dispatcher session (RAPTOR_LLM_SOCKET +
    # RAPTOR_LLM_TOKEN_FD), relay the session to the grandchild so
    # ``--sequential`` mode of ``packages/llm_analysis/agent.py`` can
    # reach the LLM after Phase C drops API keys from the env. Same
    # token value, fresh inheritable FD — see
    # ``core.llm.dispatcher.client.relay_for_grandchild``.
    # preserve_proxy: these children are RAPTOR's own analysis
    # scripts; they host egress proxies and spawn `claude` CLI
    # grandchildren, all of which resolve the upstream route from
    # their own process env. Without this, the operator's mandatory
    # proxy is gone one level down and every outbound call dials
    # direct (and gets blocked).
    child_env = RaptorConfig.get_safe_env(preserve_proxy=True)
    # Transport-routing family (CLAUDE_CODE_USE_*, ANTHROPIC_MODEL,
    # AWS profile/region NAMES, RAPTOR_BEDROCK_*/RAPTOR_CC_*): the
    # child's claudecode transport builds cc_subprocess_env() from
    # ITS OWN environ, and Bedrock entry backfill reads these — a
    # starved child flips the operator's backend selection. Names
    # and flags only; API keys stay OUT of this env by design
    # (Phase B relays the dispatcher session instead).
    child_env.update(RaptorConfig.llm_routing_env())
    child_pass_fds: list[int] = []
    if os.environ.get("RAPTOR_LLM_SOCKET"):
        try:
            from core.llm.dispatcher.client import relay_for_grandchild
            socket_path, token_fd = relay_for_grandchild()
            child_env["RAPTOR_LLM_SOCKET"] = socket_path
            child_env["RAPTOR_LLM_TOKEN_FD"] = str(token_fd)
            child_pass_fds.append(token_fd)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "credential-isolation relay to grandchild failed, "
                "falling back to env-direct: %s",
                exc,
            )
            # Make the env-direct fallback real: the safe env built
            # above carries neither the dispatcher socket nor any API
            # keys (they stay out by design when the relay works), so
            # without re-adding the keys the child would silently run
            # with no external-LLM access at all. get_llm_env is the
            # same env-direct posture raptor.py itself falls back to
            # when the dispatcher fails to start.
            child_env = RaptorConfig.get_llm_env()
            token_fd = None
    else:
        token_fd = None

    process = None
    try:
        process = subprocess.Popen(
            cmd,
            # Never interactive. An inherited terminal or socket would reach
            # the sandboxed launches below, which refuse one beside a key.
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=child_env,
            pass_fds=tuple(child_pass_fds),
            # Detach from parent's process group so operator
            # Ctrl-C in the parent doesn't propagate SIGINT
            # to the child via the controlling terminal. The
            # parent handles its own KeyboardInterrupt and
            # decides what to do with the child (terminate
            # gracefully, kill, or let finish). Pre-fix
            # SIGINT reached the child too — race-condition
            # cleanup where the child died mid-write before
            # the parent's handler could log a meaningful
            # message.
            start_new_session=True,
            # Parent-death signaling: the detachment above also means
            # a SIGKILLed/OOM-killed orchestrator strands the child
            # tree forever. PR_SET_PDEATHSIG (plus the sacrificial
            # oom_score_adj the shared preexec sets) closes that; the
            # child's own sandboxed grandchildren carry their own
            # death-pipe/pdeathsig against the child, so the kill
            # cascades. PDEATHSIG binds to the spawning THREAD — the
            # guarded helper refuses (watchdog-only fallback, loud)
            # if a future caller ever spawns off the main thread.
            preexec_fn=_parent_death_preexec(),
        )
        # The child has inherited the FD; close our copy so the
        # pipe's EOF tracks the child's lifetime, not ours. Clear the
        # local afterwards so the error paths below never double-close
        # a number the OS may have already reused.
        if token_fd is not None:
            try:
                os.close(token_fd)
            except OSError:
                pass
            token_fd = None

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        # Create threads to read stdout and stderr concurrently.
        #
        # `daemon=True` so an unexpected interpreter exit doesn't
        # block on a stuck reader. Pre-fix the threads were
        # foreground (default `daemon=False`); on a failure path
        # where the parent's main thread raised before reaching
        # the bounded join (e.g. a downstream lifecycle helper
        # crashing during `_complete_lifecycle`), Python's atexit
        # path waited indefinitely for the readers to finish —
        # which they wouldn't, because the child process was
        # gone but its grandchildren held the pipe FDs open.
        # Operators saw RAPTOR "complete" then HANG at exit
        # instead of returning to the prompt; the only escape
        # was Ctrl-C, which often killed the run summary too.
        # With daemon=True the interpreter exits regardless,
        # losing any in-flight stream lines (acceptable — by
        # then the run is already over and post-processing is
        # done).
        stdout_thread = threading.Thread(
            target=stream_output,
            args=(process.stdout, stdout_lines),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=stream_output,
            args=(process.stderr, stderr_lines),
            daemon=True,
        )

        # Start reading threads
        stdout_thread.start()
        stderr_thread.start()

        # Wait for process to complete. ``timeout=0`` means unbounded
        # — pass ``None`` to subprocess.wait so the operator can run
        # kernel-scale analyses that legitimately take hours.
        # ``RaptorConfig.DEFAULT_TIMEOUT`` may itself be ``None``
        # (set by --phase-timeout 0 mutation at startup) — fall
        # through gracefully in that case too.
        process.wait(timeout=(timeout or None))

        # Wait for all output to be read.
        # Bounded join: pre-fix `.join()` (no timeout) hung forever
        # if the reader thread blocked on a stuck pipe (process is
        # gone but the OS pipe-buffer drain isn't progressing — rare
        # with subprocess.PIPE + .wait() done first, but seen on
        # macOS with zombie children that keep the pipe FD alive).
        # 5s is plenty after process.wait() returned — by then the
        # OS has flushed everything that's coming.
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)

        stdout = ''.join(stdout_lines)
        stderr = ''.join(stderr_lines)

        return process.returncode, stdout, stderr

    except subprocess.TimeoutExpired:
        if process is None:
            raise
        logger.error("Command timed out: %s", description)
        # Reap properly: kill THEN wait. Pre-fix `process.kill()`
        # alone left the child as a zombie until the OS reaped it
        # via SIGCHLD (or until our parent process exited),
        # potentially holding open pipe FDs and sandbox resources.
        # The follow-up `wait(timeout=5)` collects the exit status
        # and frees the kernel slot. Group kill, not just the child —
        # see _kill_process_tree: grandchildren (LLM workers) must not
        # keep spending after the timeout.
        _kill_process_tree(process)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            logger.warning(
                "Process %d did not exit within 5s of SIGKILL — "
                "leaving as zombie (OS will reap on parent exit)",
                process.pid,
            )
        # Bounded thread join after kill so we don't hang on the
        # pipe-reader threads — same rationale as the success path.
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        return -1, "", "Timeout"
    except Exception as e:  # noqa: BLE001
        logger.error("Command failed: %s", e)
        # ``process`` stays None when Popen itself raised (bad
        # executable, exec failure) — kill() on the unbound name
        # raised UnboundLocalError here pre-fix, masking the real
        # error instead of returning the graceful (-1, "", str(e)).
        # In that same case the relayed token FD was never handed to a
        # child and never closed above — close it here or every failed
        # spawn leaks one fd.
        if token_fd is not None:
            with contextlib.suppress(OSError):
                os.close(token_fd)
        if process is not None:
            # kill() on an already-dead child raises OSError; wait() can
            # time out (SubprocessError). A miswired handle propagates.
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                _kill_process_tree(process)
                process.wait(timeout=5)
        return -1, "", str(e)


def _prepare_fuzz_crashes_for_validate(
    *,
    binary_path: Path,
    fuzzing_result: dict,
    fuzz_out: Path,
    limit: int,
) -> dict:
    """Analyse fuzz crashes and emit /validate FindingsContainer input."""
    from packages.binary_analysis import CrashAnalyser

    fuzz_out = Path(fuzz_out)
    crash_analysis_dir = fuzz_out / "crash_analysis"
    crash_analysis_dir.mkdir(parents=True, exist_ok=True)

    from packages.fuzzing.crash_inputs import private_crash_inputs
    # "" and "." mean "no crashes" to the collector.
    crashes_dir = Path(fuzzing_result.get("crashes_dir") or ".")
    crash_files = []
    left_out = list(fuzzing_result.get("crash_inputs_left_out") or [])
    if crashes_dir != Path(".") and crashes_dir.is_dir():
        crash_files = _collect_crash_files(
            private_crash_inputs(crashes_dir, fuzz_out, left_out))
    if limit > 0:
        crash_files = crash_files[:limit]

    replay_outputs = _replay_fuzz_crashes(
        binary_path=Path(binary_path),
        crash_files=crash_files,
        out_dir=crash_analysis_dir / "replay",
    )

    analyser = CrashAnalyser(binary_path)
    contexts = []
    findings = []
    seen_roots = set()

    for index, crash_file in enumerate(crash_files, start=1):
        signal = _infer_fuzz_signal(crash_file)
        crash_id = f"CRASH-{index:04d}"
        context = analyser.analyse_crash(crash_id, crash_file, signal)
        context.crash_type = analyser.classify_crash_type(context)
        context_dict = asdict(context)
        context_dict["replay"] = replay_outputs.get(crash_file.name, [])
        contexts.append(context_dict)

        root_key = (
            context.stack_hash
            or f"{context.signal}:{context.crash_type}:{context.function_name}:{context.crash_address}"
        )
        if root_key in seen_roots:
            continue
        seen_roots.add(root_key)
        findings.append(_crash_context_to_validate_finding(context, context_dict["replay"]))

    contexts_path = crash_analysis_dir / "crash-contexts.json"
    triage_path = crash_analysis_dir / "triage-summary.json"
    findings_path = fuzz_out / "crashes_for_validation.json"
    save_json(
        contexts_path,
        {
            "binary": str(Path(binary_path).resolve()),
            "crashes_dir": fuzzing_result.get("crashes_dir", ""),
            "stats": fuzzing_result.get("stats", {}),
            "contexts": contexts,
        },
    )
    save_json(
        triage_path,
        {
            "total_crashes": len(crash_files),
            "crash_inputs_left_out": left_out,
            "unique_root_causes": len(findings),
            "replay_binaries": _candidate_replay_binaries(Path(binary_path)),
            "dedupe_key": "stack_hash or signal:type:function:address",
        },
    )
    save_json(
        findings_path,
        {
            "stage": "fuzzing-crash-analysis",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target_path": str(Path(binary_path).resolve()),
            "source": "raptor-fuzzing",
            "findings": findings,
        },
    )
    return {"contexts": contexts_path, "findings": findings_path, "triage": triage_path}


def _candidate_replay_binaries(binary_path: Path) -> list[str]:
    """Find ASAN/debug sibling binaries for crash replay."""
    binary_path = Path(binary_path).resolve()
    stem = binary_path.stem
    suffix = binary_path.suffix
    names = []
    if stem.endswith("_afl"):
        base = stem[:-4]
        names.extend([f"{base}_asan{suffix}", f"{base}_debug{suffix}", f"{base}{suffix}"])
    names.extend([f"{stem}_asan{suffix}", f"{stem}_debug{suffix}"])

    candidates = []
    for name in names:
        path = binary_path.with_name(name)
        if path == binary_path or not path.exists() or not path.is_file():
            continue
        if path.stat().st_mode & 0o111:
            candidates.append(str(path))
    return list(dict.fromkeys(candidates))


# Sanitizer report markers that count as crash evidence on replay.
# LeakSanitizer is deliberately absent: a benign leak reported at
# process exit is not a reproduction of the fuzzed crash.
_REPLAY_CRASH_MARKERS = (
    b"ERROR: AddressSanitizer",
    b"ERROR: MemorySanitizer",
    b"ERROR: ThreadSanitizer",
    b"UndefinedBehaviorSanitizer",
    b"AddressSanitizer:DEADLYSIGNAL",
    b"Segmentation fault",
    b"stack smashing detected",
)


def _replay_reproduced(returncode: int, stderr_data: bytes) -> bool:
    """Whether a replay run counts as reproducing the crash.

    Any-nonzero-exit is too loose: a replay binary that exits 1 on a
    usage error (it wanted argv while the input arrived on stdin), or
    that merely reports a benign leak at exit, is not a reproduction —
    and those entries ride into the /validate handoff as dynamic
    confirmation. Count only real crash evidence: death by signal
    (negative returncode, or the shell-style 128+signal some sandbox
    wrappers surface) or a sanitizer crash report on stderr.
    """
    if returncode < 0 or returncode >= 128:
        return True
    if returncode == 0:
        return False
    return any(marker in stderr_data for marker in _REPLAY_CRASH_MARKERS)


def _replay_fuzz_crashes(*, binary_path: Path, crash_files: list[Path], out_dir: Path) -> dict:
    """Replay crash inputs against ASAN/debug sibling binaries and save logs.

    Crash inputs are attacker-controlled by definition (the fuzzer searched
    the input space for crashes); each candidate binary is run under
    ``core.sandbox`` with ``block_network=True`` and ``restrict_reads=True``
    so a malicious crash input that triggers code in the binary can't reach
    the operator's credentials, network, or filesystem outside the replay
    workspace. Mirrors the pattern used by ``packages/fuzzing/libfuzzer_runner.py``.
    """
    from core.atomic_fs import open_exclusive_artifact
    from core.sandbox import run as _sandbox_run
    from core.sandbox.tool_folders import input_grant

    def write_log(path: Path, data: bytes | None) -> None:
        with os.fdopen(open_exclusive_artifact(path, replace=True), "wb") as log:
            log.write(data or b"")

    out_dir.mkdir(parents=True, exist_ok=True)
    candidates = [Path(p) for p in _candidate_replay_binaries(binary_path)]
    results: dict[str, list[dict]] = {}
    if not candidates:
        return results

    env = RaptorConfig.get_safe_env()
    # detect_leaks=0: LeakSanitizer fires at process exit on benign
    # leaks and (with abort_on_error) turns a clean replay into a
    # nonzero exit — replay is asking "does this input crash the
    # binary", not "does the binary leak".
    env.setdefault("ASAN_OPTIONS", "abort_on_error=1:symbolize=1:detect_leaks=0")
    env.setdefault("UBSAN_OPTIONS", "abort_on_error=1:symbolize=1:print_stacktrace=1")

    for crash_file in crash_files:
        entries: list[dict[str, str | int | bool]] = []
        # The read grant below must never cover the target of a planted link.
        if crash_file.is_symlink() or not crash_file.is_file():
            # Same basename key as the replayed path below — a mixed
            # absolute-path/basename summary would silently detach
            # this entry from every basename-joining consumer.
            results[crash_file.name] = entries
            continue
        for candidate in candidates:
            label = f"{crash_file.name}__{candidate.name}".replace("/", "_")
            stdout_path = out_dir / f"{label}.stdout.log"
            stderr_path = out_dir / f"{label}.stderr.log"
            try:
                # block_network=True: a malicious replay binary cannot
                # exfiltrate ASAN output or fingerprint metadata over
                # the network. target+output give mount-ns something
                # to bind-mount so the tracer can attach. We open the
                # crash file as a file descriptor and pass stdin= —
                # sandbox.run's mount-ns spawn doesn't plumb the
                # input=<bytes> kwarg cleanly (see core/sandbox/
                # context.py audit), but a real FD survives the
                # fork+exec.
                # The sandbox audits that FD against its read allowlist,
                # so grant exactly this file, as CrashAnalyser does.
                input_path = Path(crash_file).resolve()
                # The target may write only its scratch folder, never the logs
                # that are written here by name after it ran.
                with input_path.open("rb") as crash_fh, tempfile.TemporaryDirectory(
                        prefix="raptor-replay-", ignore_cleanup_errors=True) as scratch:
                    proc = _sandbox_run(
                        [str(candidate)],
                        stdin=crash_fh,
                        **input_grant(candidate, [str(input_path)], started=True),
                        block_network=True,
                        output=scratch,
                        restrict_reads=True,
                        fake_home=True,
                        capture_output=True,
                        timeout=15,
                        env=env,
                    )
                write_log(stdout_path, proc.stdout)
                write_log(stderr_path, proc.stderr)
                entries.append({
                    "binary": str(candidate),
                    "returncode": proc.returncode,
                    "stdout": str(stdout_path),
                    "stderr": str(stderr_path),
                    "reproduced": _replay_reproduced(
                        proc.returncode, proc.stderr or b"",
                    ),
                })
            except subprocess.TimeoutExpired as e:
                write_log(stdout_path, e.stdout)
                write_log(stderr_path, e.stderr)
                entries.append({
                    "binary": str(candidate),
                    "returncode": "timeout",
                    "stdout": str(stdout_path),
                    "stderr": str(stderr_path),
                    # A hang only reproduces a hang: for a timeout-
                    # class input the replay confirmed the finding;
                    # for a crash-class input it did not crash.
                    "reproduced": crash_file.name.startswith("timeout-"),
                })
            except (OSError, subprocess.SubprocessError, ValueError) as e:
                # Narrowed from `except Exception` per PR #488 review.
                # OSError covers file IO (write_bytes on stdout/stderr
                # paths, missing binary). subprocess.SubprocessError
                # covers CalledProcessError + TimeoutExpired.
                # ValueError covers bad-arg shapes. Anything else
                # (RuntimeError, MemoryError, KeyboardInterrupt etc.)
                # propagates — operators see real bugs instead of
                # silently turning them into "reproduced=False"
                # replay entries.
                entries.append({
                    "binary": str(candidate),
                    "error": str(e),
                    "reproduced": False,
                })
        # Keyed by BASENAME (unique within one crashes dir), not the
        # absolute path: replay-summary.json outlives this process and
        # its consumer (fuzz_evidence) re-enumerates crash files at
        # load time — an absolute-path key broke the join on any
        # spelling drift (run dir moved/adopted, crashes-dir fallback
        # resolution, a symlinked tmp component) and every
        # REPLAYED_CRASH tier silently detached.
        results[crash_file.name] = entries
    save_json(out_dir / "replay-summary.json", results)
    return results


def _collect_crash_files(crashes_dir: Path) -> list[Path]:
    # Path("") stringifies to "." — `not str(crashes_dir)` can never be
    # true, and falling through would scan the CWD (the RAPTOR repo
    # dir) for crash files. Treat both spellings as "no crashes dir".
    if str(crashes_dir) in ("", ".") or not crashes_dir.exists():
        return []
    # The fuzzed target can write here. A link it planted would hand a host
    # file to the replay and the debugger, so links are never followed.
    if crashes_dir.is_symlink():
        return []
    prefixes = ("crash-", "timeout-", "oom-", "id:")
    return sorted(
        path for path in crashes_dir.iterdir()
        if path.name.startswith(prefixes) and not path.is_symlink() and path.is_file()
    )


def _infer_fuzz_signal(crash_file: Path) -> str:
    name = crash_file.name.lower()
    if name.startswith("timeout-"):
        return "timeout"
    if name.startswith("oom-"):
        return "oom"
    if "sig:" in name:
        return name.split("sig:", 1)[1].split(",", 1)[0]
    return "libfuzzer"


def _crash_context_to_validate_finding(context, replay: list[dict] | None = None) -> dict:
    vuln_type = context.crash_type or "crash"
    description = (
        f"Fuzzing crash in {context.function_name or 'unknown function'} "
        f"with signal {context.signal}."
    )
    return {
        "id": context.crash_id,
        "file": str(context.binary_path),
        "function": context.function_name or "unknown",
        "line": 0,
        "vuln_type": vuln_type,
        "status": "confirmed",
        "confidence": "high",
        "description": description,
        "candidate_reasoning": description,
        "dataflow_summary": (
            f"{context.input_file} -> {context.function_name or 'unknown'} -> "
            f"{context.crash_instruction or context.crash_address or 'crash'}"
        ),
        "proof_lines": [context.crash_instruction] if context.crash_instruction else [],
        "proof_source": str(context.input_file),
        "proof_sink": context.crash_instruction or context.crash_address or "",
        "origin": "fuzzing",
        "ruling": {
            "status": "confirmed",
            "reason": "Crash reproduced during RAPTOR fuzzing and analysed by CrashAnalyser.",
        },
        "crash": {
            "input_file": str(context.input_file),
            "signal": context.signal,
            "stack_hash": context.stack_hash,
            "crash_address": context.crash_address,
            "function": context.function_name,
            "replay": replay or [],
        },
    }


def _run_fuzz_validation_smoke(findings_path: Path, target: Path, out_dir: Path) -> dict:
    """Materialise a validate-style run from fuzz findings and run stage-1 outputs."""
    validation_dir = out_dir / "fuzz_validation"
    validation_dir.mkdir(parents=True, exist_ok=True)
    findings = load_json(findings_path)
    if not findings:
        return {"ran": False, "reason": "no fuzz findings"}
    # Provenance chokepoint for the validate-style handoff: crash
    # analysis mixes mechanical reproduction data with LLM-derived
    # narrative, so the container is stamped untrusted (docs/security.md
    # I2-(b)) and marked free-text fields are defanged.
    from core.artifacts.provenance import sanitise_free_text, stamp_provenance
    from packages.exploitability_validation.schemas import FINDINGS_SCHEMA
    if isinstance(findings, dict):
        sanitise_free_text(findings, FINDINGS_SCHEMA)
    stamp_provenance(findings, "agentic-fuzz", untrusted=True,
                     overwrite_generator=False)
    save_json(validation_dir / "findings.json", findings)
    helper = Path(__file__).resolve().parent / "libexec" / "raptor-validation-helper"
    stdout_path = validation_dir / "validation-helper.stdout.log"
    stderr_path = validation_dir / "validation-helper.stderr.log"
    try:
        proc = subprocess.run(
            [str(helper), "1", str(validation_dir), "--target", str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            # get_llm_env: the helper's witness stage builds an
            # LLMClient — a bare safe env silently degrades it to
            # "no LLM available" and strips the backend routing.
            env=RaptorConfig.get_llm_env(),
            check=False,
        )
        stdout_path.write_text(proc.stdout or "", encoding="utf-8")
        stderr_path.write_text(proc.stderr or "", encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        save_json(validation_dir / "validation-error.json", {"error": str(e)})
        return {"ran": False, "reason": str(e), "dir": str(validation_dir)}
    report_path = validation_dir / "validation-report.md"
    if proc.returncode != 0 or not report_path.exists():
        save_json(validation_dir / "validation-error.json", {
            "returncode": proc.returncode,
            "stdout": str(stdout_path),
            "stderr": str(stderr_path),
        })
        return {
            "ran": False,
            "reason": f"raptor-validation-helper exited {proc.returncode}",
            "dir": str(validation_dir),
            "stdout": str(stdout_path),
            "stderr": str(stderr_path),
        }
    return {
        "ran": True,
        "dir": str(validation_dir),
        "findings": str(validation_dir / "findings.json"),
        "report": str(report_path),
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
    }


class _PipeDrainer:
    """Concurrently drain a child's stdout/stderr PIPEs into memory.

    The Semgrep and CodeQL scanner children are spawned in parallel with
    PIPE streams. Draining them sequentially (communicate() on one, then
    the other) let the not-yet-drained child block in write() once its
    output exceeded the OS pipe buffer (~64KB), silently serializing the
    "parallel" phase and skewing its timeout budget. One reader thread
    per stream keeps both children draining while the parent waits.
    """

    def __init__(self, proc: subprocess.Popen) -> None:
        self._proc = proc
        self._chunks: dict[str, list[str]] = {"stdout": [], "stderr": []}
        self._threads: list[threading.Thread] = []
        for name in ("stdout", "stderr"):
            stream = getattr(proc, name)
            if stream is None:
                continue
            t = threading.Thread(
                target=self._read,
                args=(stream, self._chunks[name], name == "stderr"),
                name=f"pipe-drain-{name}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    @staticmethod
    def _read(stream, chunks: list[str], relay: bool = False) -> None:
        try:
            # Incremental line reads (not readlines()/list()) so a
            # killed child's partial output is kept up to the error.
            for line in stream:
                chunks.append(line)
                if relay:
                    relay_waiting_notice(line)
        except (OSError, ValueError):
            # Pipe closed under us (child killed) — keep what we have.
            pass

    # Per-reader join bound at collection. Too low: a healthy reader
    # mid-drain of a large final burst after child exit is misreported
    # as truncated. Too high: every post-kill collect() stalls the
    # pipeline behind a grandchild that inherited the pipe write end
    # and never EOFs. 10s comfortably drains any realistic post-exit
    # burst (OS pipe buffers are ~64KB) while keeping aborts bounded.
    _READER_JOIN_S: float = 10.0

    def collect(self, timeout: float | None = None) -> tuple[str, str]:
        """Wait for child exit and return (stdout, stderr).

        Raises subprocess.TimeoutExpired like communicate(); safe to
        call again after killing the child.

        Bounded: each reader is joined for at most ``_READER_JOIN_S``.
        A reader still alive after that (a grandchild inherited the
        pipe write end, so it never sees EOF) is left behind as a
        daemon thread; its stream is snapshotted at this moment —
        later appends are dropped — and the truncation is surfaced
        both on the logger and as a note appended to the returned
        stderr so it lands in captured artifacts.
        """
        self._proc.wait(timeout=timeout)
        stuck: list[str] = []
        for t in self._threads:
            t.join(timeout=self._READER_JOIN_S)
            if t.is_alive():
                stuck.append(t.name)
        # Snapshot AFTER the joins: a still-alive reader keeps
        # appending concurrently, and "".join over a list mutated
        # mid-call can silently drop entries appended after its
        # internal size snapshot.
        stdout = "".join(tuple(self._chunks["stdout"]))
        stderr = "".join(tuple(self._chunks["stderr"]))
        if stuck:
            note = (
                "[pipe-drain] reader(s) still running at collection: "
                + ", ".join(stuck)
                + " — captured output is truncated at this point (a "
                "grandchild likely still holds the pipe write end)"
            )
            logger.warning("%s", note)
            stderr += f"\n{note}\n"
        return (stdout, stderr)


_PhaseResultT = TypeVar("_PhaseResultT")


class _BackgroundPhase(Generic[_PhaseResultT]):
    """Run one blocking, print-free phase callable on a worker thread.

    Companion to :class:`_PipeDrainer` for scan-phase overlap: phases
    with no data dependency on the pattern scanners (explicit Joern
    scan, mechanical SCA, the OpenAnt scan subprocess) start beside
    the scanner children and are consumed at each phase's ORIGINAL
    collection point on the main thread. The callable must not print —
    every progress line, metric write and failure classification
    happens at collection, so operator output ordering and failure
    semantics match the serial pipeline exactly (an exception raised
    by the callable is re-raised verbatim from :meth:`result` inside
    the phase's existing try/except).

    Threads are intentionally non-daemon: a deliberate abort joins via
    :func:`_join_scan_lanes`, and any other exit path falls back to
    the interpreter's non-daemon join — either way a lane's
    subprocesses finish and are reaped, never orphaned (each lane's
    own timeouts bound the wait).

    ``overlap=False`` defers the lane instead: the callable runs
    synchronously on the calling thread at :meth:`result` — the
    shipped serial ordering, with the collection point's output and
    failure surfaces unchanged. Used when a traced CodeQL build will
    MUTATE the target tree while the scanners run: the lanes read that
    same tree, and overlapping them with the build makes their
    verdicts depend on mid-build tree state.
    """

    def __init__(self, name: str, fn: Callable[[], _PhaseResultT], *,
                 overlap: bool = True) -> None:
        self.name = name
        self._fn = fn
        self._result: _PhaseResultT | None = None
        self._exc: BaseException | None = None
        self._thread: threading.Thread | None = None
        if overlap:
            # Pre-install the egress proxy's SIGTERM cleanup hook from
            # the (main) spawning thread before this lane's worker can
            # become the process's first get_proxy() caller:
            # signal.signal is main-thread-only, so a worker-thread-
            # first acquisition skips the hook and a TERM'd run would
            # strand unix-lane sockets. Idempotent; constructs no
            # proxy instance.
            from core.sandbox.proxy import install_sigterm_cleanup
            install_sigterm_cleanup()
            self._thread = threading.Thread(
                target=self._run, name=f"phase-{name}", daemon=False)
            self._thread.start()
            # Only a threaded lane registers for abort reaping, and
            # only AFTER a successful start(): a deferred lane holds
            # no thread or subprocess until result() runs the callable
            # inline on the main thread, where an interrupt propagates
            # through it directly — and registering before start()
            # left an unstartable lane listed when start() raised, so
            # the reaper's join() on the never-started thread raised
            # RuntimeError inside the cleanup path.
            _ACTIVE_SCAN_LANES.append(self)

    def _run(self) -> None:
        try:
            self._result = self._fn()
        except BaseException as exc:  # noqa: BLE001 — re-raised verbatim at the collection point
            self._exc = exc

    def done(self) -> bool:
        # A deferred lane holds no thread and nothing to reap: it is
        # "done" for abort purposes (its work simply never happens).
        return self._thread is None or not self._thread.is_alive()

    def join(self) -> None:
        if self._thread is None:
            return
        self._thread.join()
        # Completed join: the lane no longer needs interrupt reaping.
        with contextlib.suppress(ValueError):
            _ACTIVE_SCAN_LANES.remove(self)

    def wait_completed(self) -> None:
        """Block until this lane's worker finished (no-op if deferred).

        For LANE-ON-LANE ordering only (a lane whose input is another
        lane's side effect): unlike :meth:`join` it never touches the
        main-thread-owned ``_ACTIVE_SCAN_LANES`` registry, so it is
        safe to call from another lane's worker thread. The result and
        any exception still surface only via :meth:`result` on the
        main thread.
        """
        if self._thread is not None:
            self._thread.join()

    def result(self) -> _PhaseResultT:
        if self._thread is None:
            # Deferred lane: the phase runs HERE, at its original
            # collection point, exactly as the serial pipeline did.
            self._run()
        else:
            self.join()
        if self._exc is not None:
            raise self._exc
        # The exception-free join above proves _fn returned; None here
        # can only mean _fn itself returned None, which the cast keeps.
        return cast("_PhaseResultT", self._result)


#: Every live _BackgroundPhase, registered at construction immediately
#: after a successful Thread.start() (a failed start never registers —
#: the reaper must never join a never-started thread) and pruned after
#: a COMPLETED join (an interrupted join keeps the lane listed — it
#: still needs reaping). Construction, joins and the abort reap all
#: happen on the main thread, so no lock is needed. Consumed by
#: :func:`_reap_scan_lanes_on_abort` in the ``_cli_entry`` abort arms:
#: the in-pipeline joins only cover aborts the collection region
#: raises itself; a Ctrl-C, a bare ``sys.exit(N)`` or any other
#: BaseException can land anywhere.
_ACTIVE_SCAN_LANES: list["_BackgroundPhase"] = []


def _join_scan_lanes(phases: list["_BackgroundPhase"]) -> None:
    """Deliberate-abort discipline for the concurrent scan lanes.

    Called before a raise/exit out of the scanner-collection region so
    a failing scanner never orphans a concurrent lane's subprocesses.
    Results are deliberately NOT consumed — the abort wins; lanes that
    already finished join instantly.

    Interrupt-safe: a KeyboardInterrupt landing inside one lane's join
    must not abandon the lanes after it, so the tail is joined in a
    ``finally`` before the interrupt propagates (each lane's own
    timeouts bound every wait, exactly as on the uninterrupted path).
    """
    if not phases:
        return
    phase = phases[0]
    try:
        if not phase.done():
            print(f"[*] waiting for the concurrent {phase.name} lane to"
                  " finish before aborting...", file=sys.stderr)
        phase.join()
    finally:
        _join_scan_lanes(phases[1:])


def _reap_scan_lanes_on_abort() -> None:
    """Join still-live scan lanes before an abort exits the process.

    The collection-region ``_join_scan_lanes`` calls only cover aborts
    raised by the region itself; an operator interrupt, a bare
    ``sys.exit(N)`` or any other BaseException can surface anywhere
    between a lane's start and its collection point. Joining here
    (bounded by each lane's own subprocess timeouts) reaps the lane
    subprocesses before the run marker is stamped cancelled/failed, so
    the marker never closes while lane threads are still writing into
    the run dir. An interrupt DURING this wait is swallowed with a
    loud notice; only the join it landed in is cut short — the
    ``finally``-recursion in :func:`_join_scan_lanes` still joins
    every remaining lane before the notice prints, the exit code is
    unchanged, and the interpreter's non-daemon thread join at exit
    remains the final backstop for the interrupted lane.
    """
    lanes = list(_ACTIVE_SCAN_LANES)
    if not lanes:
        return
    try:
        _join_scan_lanes(lanes)
    except KeyboardInterrupt:
        print(
            "[!] interrupt during the scan-lane reap — only the lane "
            "wait it landed in was cut short; the remaining lanes "
            "were already joined before this notice (each wait "
            "bounded by its lane's own timeouts), and the interpreter "
            "still joins the interrupted lane's thread at exit, so "
            "expect a pause while its subprocesses finish.",
            file=sys.stderr,
        )


class _RunJoernServer:
    """Run-scoped Joern graph client — one broker lease for the run.

    Each phase used to boot its own client and close it on exit; the
    broker reaps the worker shortly after its last lease closes, so a
    run touching Joern from several phases (reachability pre-pass,
    joern-scan, the auto-enable path) paid worker admission + graph
    import per phase. This holder hands every in-process consumer the
    SAME client and keeps its lease open between phases: the broker
    shares workers across leases keyed by graph digest, so later
    consumers — including child processes binding the same cached
    CPG — land on the warm worker.

    Consumers never run concurrently (the scan-lane gating defers the
    pre-pass while the joern-scan lane is active); the lock only
    covers handle creation and teardown. Teardown is atexit-registered
    on first boot — the run process IS the run scope, and the broker
    also self-heals (the lease connection closing at process death
    releases the worker).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._client = None
        self._failed = False

    def client(self):
        """The shared client, created lazily (None once creation failed)."""
        with self._lock:
            if self._failed:
                return None
            if self._client is None:
                try:
                    from packages.joern.client import GraphClient
                    self._client = GraphClient.from_tunables()
                    import atexit
                    atexit.register(self.stop)
                except Exception:  # noqa: BLE001 — joern is best-effort
                    logger.debug("run-scoped joern client unavailable",
                                 exc_info=True)
                    self._failed = True
                    return None
            return self._client

    def acquire(self, cpg):
        """The shared client bound to ``cpg`` (same-graph rebinds skip
        the lease churn), or None when unavailable / binding failed."""
        srv = self.client()
        if srv is None:
            return None
        try:
            if not srv.ensure_graph(cpg):
                return None
        except Exception:  # noqa: BLE001 — joern is best-effort
            logger.debug("run-scoped joern bind failed", exc_info=True)
            return None
        return srv

    def stop(self) -> None:
        with self._lock:
            client, self._client = self._client, None
            self._failed = False
        if client is not None:
            try:
                client.stop()
            except Exception:  # noqa: BLE001 — teardown is best-effort
                logger.debug("run-scoped joern stop failed", exc_info=True)


def _safe_int(value) -> int:
    if value is None:
        return 0
    text = str(value).strip().replace(",", "").rstrip("%")
    try:
        return int(float(text))
    except (TypeError, ValueError):
        return 0


def _safe_float(value) -> float | None:
    if value is None:
        return None
    text = str(value).strip().replace(",", "").rstrip("%")
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _build_fuzz_phase_summary(fuzzing_result: dict | None, fuzz_out: Path | None) -> dict:
    if not fuzzing_result:
        return {"completed": False}
    if fuzzing_result.get("campaign_failed"):
        # Every AFL instance died without a clean exit and nothing was
        # found — the campaign may have executed zero inputs. Reporting
        # completed=True here would contradict the runner's own
        # CAMPAIGN FAILED verdict (and its non-zero exit).
        return {
            "completed": False,
            "campaign_failed": True,
            "fuzzer": fuzzing_result.get("fuzzer"),
            "crashes": 0,
            "telemetry": fuzzing_result.get("telemetry"),
        }
    stats = fuzzing_result.get("stats") or {}
    telemetry = {}
    telemetry_path = fuzzing_result.get("telemetry")
    if telemetry_path:
        _raw = load_json(telemetry_path)
        telemetry = _raw if isinstance(_raw, dict) else {}
    crashes_dir = fuzzing_result.get("crashes_dir")
    crash_paths = []
    if crashes_dir:
        crash_paths = [str(p) for p in _collect_crash_files(Path(crashes_dir))]
    executions = max(
        _safe_int(stats.get("execs_done")),
        _safe_int(stats.get("total_executions")),
        _safe_int(telemetry.get("total_executions")),
    )
    from packages.fuzzing.afl_runner import AFL_PATHS_FOUND_KEYS
    paths_found = max(
        *(_safe_int(stats.get(key)) for key in AFL_PATHS_FOUND_KEYS),
        _safe_int(telemetry.get("paths_found")),
    )
    coverage_percent = next(
        (v for v in (
            _safe_float(telemetry.get("coverage_percent")),
            _safe_float(stats.get("bitmap_cvg")),
            _safe_float(stats.get("coverage_percent")),
        ) if v is not None),
        0.0,
    )
    return {
        "completed": True,
        "fuzzer": fuzzing_result.get("fuzzer"),
        "executions": executions,
        "execs_per_second": (
            _safe_int(telemetry.get("executions_per_second"))
            or _safe_int(stats.get("execs_per_sec"))
            or _safe_int(stats.get("executions_per_second"))
        ),
        "coverage_percent": coverage_percent,
        "paths_found": paths_found,
        "crashes": fuzzing_result.get("crashes", 0),
        "crashes_dir": crashes_dir,
        "crash_paths": crash_paths,
        "telemetry": fuzzing_result.get("telemetry"),
        "events": fuzzing_result.get("events"),
        "generated_corpus": fuzzing_result.get("generated_corpus"),
        "output_dir": str(fuzz_out) if fuzz_out else None,
    }



def _should_run_mechanical_sca(sca_agent, deep_sca_requested: bool) -> bool:
    """Gate for the always-on mechanical SCA subprocess phase.

    Run it only when an SCA agent is installed AND the deep --sca
    pipeline is not going to analyse the same dependency set later in
    the run. Running both would produce the same dependency findings
    twice — once via the mechanical phase's findings.sarif and once via
    the deep phase's findings.json merged during validation — and add
    both counts into total_findings.
    """
    return bool(sca_agent) and not deep_sca_requested


def _persist_redacted_sca_stderr(stderr: str, output_dir: Path) -> str:
    """Persist and return the same redacted SCA diagnostic text."""
    from core.security.redaction import redact_secrets

    safe_stderr = redact_secrets(stderr)
    retained_stderr = safe_stderr[-1024 * 1024:]
    if len(retained_stderr) != len(safe_stderr):
        retained_stderr = (
            "[earlier SCA stderr truncated]\n" + retained_stderr
        )
    stderr_path = output_dir / "stderr.log"
    stderr_path.write_text(retained_stderr, encoding="utf-8")
    stderr_path.chmod(0o600)
    return safe_stderr


def _build_completion_manifest(orch_meta, import_result, import_sarif_files,
                               reanalyze_dir=None):
    manifest = {
        "models": orch_meta.get("fired_models", []),
    }
    if import_result and import_result.stats.total_imported:
        from core.sarif.import_normalizer import import_provenance_block
        tools = sorted({f.get("tool", "external") for f in import_result.findings})
        manifest["sarif_import"] = import_provenance_block(
            import_result,
            sarif_files=[Path(f).name for f in import_sarif_files],
            tools=tools,
        )
    if reanalyze_dir:
        manifest["reanalysis_of"] = str(reanalyze_dir)
    return manifest


# ============================================================================
# AUDIT POST-PASS (opt-in via --gap-audit)
# ============================================================================

def _discover_codeql_dbs(out_dir: Path) -> list:
    """Successfully-created CodeQL database paths from this run's
    codeql phase (one per language).

    ``raptor-audit run`` takes ``--codeql-db`` repeatably and routes
    per-function dispatch by the file's language, so every database
    the scan phase built is handed over.
    """
    report = load_json(out_dir / "codeql" / "codeql_report.json")
    if not isinstance(report, dict):
        return []
    dbs = []
    for result in (report.get("databases_created") or {}).values():
        if not isinstance(result, dict):
            continue
        db_path = result.get("database_path")
        if db_path and result.get("success", True) and Path(db_path).is_dir():
            dbs.append(db_path)
    return dbs


def _gap_audit_adversarial(args: argparse.Namespace) -> bool:
    """Whether the post-pass enables the adversarial reviewer.

    Auto-enabled when two or more analysis models are configured (the
    reviewer needs a second model to challenge positive verdicts);
    --gap-audit-no-adversarial opts out. The decision is recorded in
    the run report so the auto-enable's value can be measured across
    runs instead of staying an unexamined default.
    """
    models = args.model or []
    return len(models) >= 2 and not getattr(
        args, "gap_audit_no_adversarial", False,
    )


def _build_audit_postpass_cmd(
    args: argparse.Namespace, target: Path, audit_dir: Path, agentic_out: Path,
) -> list:
    """argv for the ``raptor-audit run`` subprocess.

    Shared inputs are inherited from the agentic run (models, binaries,
    CodeQL database, the agentic journal as prior finding-grade
    claims); the audit-specific surface is the small prefixed flag set
    (--audit-budget / --audit-strategy / --audit-scope). Anything finer
    belongs in a standalone /audit run.
    """
    raptor_dir = Path(__file__).parent.resolve()
    cmd = [
        str(raptor_dir / "libexec" / "raptor-audit"), "run", str(target),
        "--out", str(audit_dir),
    ]
    # Same-project threading for the gap-audit child (the third
    # sibling chain): its trust markers, binaries, annotations, and
    # journal merges must follow THIS run's project, not whatever the
    # session resolves when the child starts.
    try:
        from core.run.pin import get_process_project
        _pinned = get_process_project()
        if _pinned is not None:
            cmd += ["--project", _pinned]
    except Exception:  # noqa: BLE001 — child falls back to its own layers
        pass
    cmd += [
        # Validation is unified at the pipeline level: audit findings
        # join the --validate post-pass selection instead of spawning
        # a second validate run.
        "--no-validate",
        # Budget-capped pass over an unknown-size residual: review the
        # most promising functions first.
        "--schedule", "priority",
        # The agentic run completes AFTER this subprocess, so its
        # journals are not yet merged into any project index — hand
        # them over directly as prior finding-grade claims. The
        # analysis agent journals under autonomous/; the run root is
        # included for producers that write there (and costs nothing
        # when absent).
        "--prior-journal", str(agentic_out),
        "--prior-journal", str(agentic_out / "autonomous"),
    ]
    if args.gap_audit_reserved_cost:
        cmd += ["--max-cost", str(args.gap_audit_reserved_cost)]
    elif getattr(args, "max_cost_usd", None):
        cmd += ["--max-cost", str(args.max_cost_usd)]
    if args.gap_audit_budget:
        cmd += ["--budget", str(args.gap_audit_budget)]
    if args.gap_audit_strategy:
        cmd += ["--strategy", args.gap_audit_strategy]
    for scope in args.gap_audit_scope or []:
        cmd += ["--scope", scope]
    models = args.model or []
    for model in models:
        cmd += ["--model", model]
    if _gap_audit_adversarial(args):
        cmd.append("--adversarial")
    for binary in args.binary or []:
        cmd += ["--binary", str(binary)]
    if getattr(args, "binary_auto", False):
        cmd.append("--binary-auto")
    if getattr(args, "no_binary_oracle", False):
        cmd.append("--no-binary-oracle")
    for codeql_db in _discover_codeql_dbs(agentic_out):
        cmd += ["--codeql-db", codeql_db]
    return cmd


def _audit_run_status(audit_dir: Path) -> str | None:
    """Lifecycle status recorded in the audit run dir, or None."""
    from core.run.metadata import load_run_metadata
    meta = load_run_metadata(audit_dir)
    if isinstance(meta, dict):
        return meta.get("status")
    return None


def _run_audit_feedback(audit_dir: Path, validate_dir: Path) -> bool:
    """Import /validate verdicts into the audit journal (Reflexion loop).

    Best-effort: a feedback failure costs the correction entries, never
    the run. Uses the same annotations-dir default the audit run itself
    resolved (project-level in project mode).
    """
    validation_report = Path(validate_dir) / "findings.json"
    if not validation_report.is_file():
        logger.info(
            "audit feedback skipped: validate run wrote no findings.json",
        )
        return False
    # Same resolution the audit run applied for its own default.
    from core.audit.record import _resolve_annotations_dir
    raptor_dir = Path(__file__).parent.resolve()
    cmd = [
        str(raptor_dir / "libexec" / "raptor-audit"), "feedback",
        "--validation-report", str(validation_report),
        "--annotations-dir", str(_resolve_annotations_dir(Path(audit_dir))),
        "--audit-out", str(audit_dir),
    ]
    rc, _stdout, stderr = run_command_streaming(
        cmd, "Importing validation verdicts into the audit journal",
        timeout=300,
    )
    if rc != 0:
        logger.warning(
            "audit feedback exited %d: %s", rc, (stderr or "")[-300:],
        )
    return rc == 0


def _gap_audit_skip_reason(args: argparse.Namespace, llm_env, *, block_cc_dispatch: bool) -> str | None:
    """None when the gap-audit post-pass can run, else the skip reason.

    An explicit --model or a configured external LLM always qualifies
    (the audit subprocess builds its own client). Otherwise the
    claudecode transport (claude -p as a real LLM provider — the audit
    orchestrator's documented fallback) carries the run, gated on the
    target-repo trust check since the transport dispatches claude
    against content from the scanned repo.
    """
    if (args.model or []) or llm_env.external_llm:
        return None
    if not llm_env.claude_code:
        return (
            "no LLM available — configure an API key, pass --model, "
            "or install Claude Code"
        )
    if block_cc_dispatch:
        return (
            "no external LLM and the target repo failed the Claude "
            "Code trust check — the claudecode transport will not "
            "dispatch against an untrusted repo (pass --model, or "
            "review with /audit --local)"
        )
    return None


def run_audit_postpass(args: argparse.Namespace, target: Path, out_dir: Path) -> dict:
    """Run ``raptor-audit run`` over the residual coverage gaps.

    Creates a proper lifecycle-managed sibling /audit run (project
    sibling in project mode, global out/ otherwise) so the artifacts
    are discoverable by /review, /validate's audit bridge, and
    cross-run verdict reuse. The subprocess manages its own lifecycle
    completion/failure; this wrapper only backstops early exits that
    die before the orchestrator takes over.

    Returns a phase dict for the final report. Never raises.
    """
    from core.orchestration.skill_dispatch import (
        fail_lifecycle,
        start_lifecycle,
    )

    phase: dict = {"enabled": True, "completed": False}
    t0 = time.time()
    try:
        # Child phase of the agentic run: thread its project pin so
        # the audit run lands in the same project (the child stub
        # otherwise re-resolves ambiently and races mid-run switches
        # of the machine-wide default).
        started = start_lifecycle("audit", target,
                                  parent_run_dir=out_dir)
        audit_dir = started.run_dir
        if audit_dir is None:
            reason = "lifecycle start failed"
            if started.error:
                reason = f"{reason}: {started.error}"
            phase["skipped_reason"] = reason
            return phase
        phase["audit_dir"] = str(audit_dir)

        # Reuse the agentic checklist — same target, same parser;
        # skips a full re-parse of the repo. raptor-audit builds a
        # fresh one when the copy is missing. Accessor round-trip
        # (not a byte copy): reads either on-disk form (single-file
        # or sharded) and re-emits the right form in the audit dir.
        from core.inventory import (
            checklist_exists,
            read_checklist,
            save_checklist,
        )
        if checklist_exists(out_dir):
            try:
                _data = read_checklist(out_dir)
                if _data:
                    save_checklist(audit_dir, _data)
            except (OSError, RuntimeError) as e:
                logger.warning(
                    "audit post-pass: checklist copy failed (%s); "
                    "raptor-audit will rebuild it", e,
                )

        # Stage the deferred-tail marker: this audit runs with
        # --no-validate because the parent pipeline validates the
        # findings itself. If the audit is interrupted and resumed
        # later, the parent has completed — the marker lets
        # `raptor-audit resume` tell the operator which tail steps
        # remain (see core.audit.resume.pipeline_tail_hint).
        try:
            save_json(audit_dir / "pipeline-tail.json", {
                "parent_run": str(out_dir),
                "deferred": ["validate", "feedback"],
                "reason": "validation unified in the parent /agentic "
                          "run (--gap-audit)",
            })
        except Exception:  # noqa: BLE001 — marker is best-effort
            logger.debug("pipeline-tail marker write failed", exc_info=True)

        # Record the adversarial decision: on this surface every
        # enable is the auto rule (2+ models), so the flag's value can
        # be measured across runs rather than staying an unexamined
        # default. adversarial_opted_out marks runs where the operator
        # suppressed an enable the rule would have made.
        phase["adversarial"] = _gap_audit_adversarial(args)
        if len(args.model or []) >= 2 and not phase["adversarial"]:
            phase["adversarial_opted_out"] = True

        cmd = _build_audit_postpass_cmd(args, target, audit_dir, out_dir)
        # No wall timeout here: the audit self-bounds via --max-cost /
        # its own supervisor bound, and a wall kill would waste the
        # spend (an interrupted run stays resumable via
        # `raptor-audit resume`).
        rc, _stdout, stderr = run_command_streaming(
            cmd, "Auditing coverage residual", timeout=0,
        )
        phase["duration_seconds"] = round(time.time() - t0, 1)
        phase["exit_code"] = rc

        if rc == 130:
            phase["skipped_reason"] = (
                "interrupted — resume with: libexec/raptor-audit "
                f"resume {audit_dir}"
            )
            return phase
        if rc != 0:
            # raptor-audit marks its own lifecycle failure for pipeline
            # errors; backstop the early-exit paths (argparse, trust
            # gate) that die before lifecycle handling exists.
            if _audit_run_status(audit_dir) == "running":
                fail_lifecycle(
                    audit_dir, f"audit post-pass exited {rc}",
                )
            cause = (stderr or "")[-300:]
            if _audit_run_status(audit_dir) == "interrupted":
                # Stopped, but resumable: name the cause if the audit gave one.
                cause = next(
                    (line[:1000] for line in reversed((stderr or "").splitlines())
                     if line.startswith("error:") and "raptor-audit resume" in line),
                    "interrupted — resume with: libexec/raptor-audit "
                    f"resume {audit_dir}",
                )
            phase["skipped_reason"] = f"raptor-audit exited {rc}: {cause}"
            return phase

        phase["completed"] = True
        if _audit_run_status(audit_dir) == "interrupted":
            # A cost or time limit stopped it with reviews still open.
            phase["resume_command"] = (
                f"libexec/raptor-audit resume {shlex.quote(str(audit_dir))}")
        report = load_json(audit_dir / "audit-report.json")
        if isinstance(report, dict):
            stats = report.get("stats")
            if isinstance(stats, dict):
                for key in ("reviewed", "clean", "suspicious", "finding",
                            "dormant", "error"):
                    if isinstance(stats.get(key), int):
                        phase[key] = stats[key]
            for key in ("findings_count", "gaps_remaining"):
                if isinstance(report.get(key), int):
                    phase[key] = report[key]
        return phase
    except Exception as e:
        logger.exception("audit post-pass crashed unexpectedly")
        phase["skipped_reason"] = f"unexpected {type(e).__name__}: {e}"
        phase.setdefault("duration_seconds", round(time.time() - t0, 1))
        return phase


def build_parser() -> argparse.ArgumentParser:
    """Build the /agentic CLI parser.

    Factored out of main() so tests exercise the REAL flag
    declarations (defaults, store_true wiring, the
    --deep-validate/--no-deep-validate mutex) instead of
    re-declaring look-alike parsers.
    """
    parser = argparse.ArgumentParser(
        prog="raptor agentic",
        description="RAPTOR Agentic Security Testing - Scan, Analyse, Exploit, Patch",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full autonomous workflow (Semgrep + CodeQL + LLM analysis;
  # raptor.py enables CodeQL by default — --no-codeql skips it)
  python3 raptor.py agentic --repo /path/to/code

  # Semgrep only
  python3 raptor_agentic.py --repo /path/to/code --no-codeql --policy-groups crypto,secrets

  # CodeQL only (skip Semgrep)
  python3 raptor_agentic.py --repo /path/to/code --codeql-only --languages java

  # With custom build command
  python3 raptor_agentic.py --repo /path/to/code --codeql --languages java \\
    --build-command "mvn clean compile -DskipTests"

  # Limit number of findings processed
  python3 raptor.py agentic --repo /path/to/code --max-findings 20

  # Skip exploit generation (analysis + patches only)
  python3 raptor.py agentic --repo /path/to/code --no-exploits

  # Skip exploitability validation (faster, but may include false positives)
  python3 raptor.py agentic --repo /path/to/code --skip-dedup

  # Build a project threat model from /understand and feed it into analysis
  python3 raptor.py agentic --repo /path/to/code --threat-model --validate

  # Focus validation on specific vulnerability type
  python3 raptor.py agentic --repo /path/to/code --vuln-type sql_injection

  # Choose a specific analysis model (overrides models.json auto-detection)
  python3 raptor.py agentic --repo /path/to/code --model gemini-2.5-pro

  # Multi-model: N models independently analyse, results correlated
  python3 raptor.py agentic --repo /path/to/code \\
    --model gemini-2.5-pro --model gpt-5 --model claude-opus-4-6

  # Two analysis models + one aggregate model for downstream triage
  python3 raptor.py agentic --repo /path/to/code \\
    --model claude-opus-4-6 --model gpt-5.4 --aggregate claude-sonnet-4-6

  # Single model + consensus second opinion
  python3 raptor.py agentic --repo /path/to/code --model gemini-2.5-pro \\
    --consensus claude-opus-4-6

  # Single model + judge review
  python3 raptor.py agentic --repo /path/to/code --model gemini-2.5-pro \\
    --judge claude-opus-4-6
        """
    )

    parser.add_argument(
        "--repo", default=os.environ.get("RAPTOR_CALLER_DIR"),
        help=(
            "Path to repository to analyse (default: $RAPTOR_CALLER_DIR "
            "— set by the bin/raptor wrapper to the operator's cwd at "
            "launch time. When the script is invoked directly without "
            "the wrapper, RAPTOR_CALLER_DIR is unset and --repo is "
            "required)."
        ),
    )
    parser.add_argument(
        "--sarif", action="append", default=None, metavar="FILE",
        help=(
            "Import external SARIF file(s) instead of scanning. Repeatable. "
            "Findings are normalized against the source tree at --repo "
            "(URI rebasing, snippet synthesis, CWE inference). "
            "Skips the scan phase unless --also-scan is set."
        ),
    )
    parser.add_argument(
        "--also-scan", action="store_true",
        help=(
            "When --sarif is provided, also run RAPTOR's own scanners "
            "(Semgrep / CodeQL) and merge the results with imported "
            "findings. Without this flag, --sarif replaces the scan step."
        ),
    )
    parser.add_argument(
        "--sarif-out", metavar="FILE",
        help=(
            "Write enriched SARIF after analysis. Each result carries "
            "properties.raptor with RAPTOR's verdict, reachability, "
            "exploitability score, and reasoning. Binary-oracle-suppressed "
            "findings get standard SARIF suppressions."
        ),
    )
    parser.add_argument(
        "--reanalyze", metavar="DIR",
        help=(
            "Re-run analysis on a previous run's output directory. "
            "Reads .raptor-run.json to recover target path and SARIF files, "
            "skips scanning. Equivalent to --sarif <previous SARIFs> --repo <previous target>."
        ),
    )
    parser.add_argument("--policy-groups", default="all", help="Comma-separated policy groups (default: all)")
    parser.add_argument("--max-findings", type=int, default=None, help="Maximum findings to process. Unset = provider-aware default: a LOCAL primary (ollama / loopback endpoint — free inference) analyses ALL findings (bound by --max-seconds / --max-calls), a cloud primary defaults to 10 (each finding runs the full multi-pass LLM chain at ~3-5x per-finding cost). Pass an explicit value to override either way; 0 = no cap.")
    parser.add_argument(
        "--prefer", action="append", default=None, metavar="GLOB",
        help=(
            "Prioritise findings whose file_path matches GLOB. Repeatable for "
            "multiple patterns (OR semantics). Matching findings sort to the "
            "front of the analysis queue before --max-findings caps the set, "
            "so a low cap reaches your attack-surface targets first instead "
            "of analysing in arbitrary file-order. Within each bucket, the "
            "existing ordering (dataflow-prioritised then SARIF-order) is "
            "preserved for stable diffs across re-runs. Example: "
            "``--prefer 'src/http/*' --prefer 'src/protocols/*'``"
        ),
    )
    parser.add_argument(
        "--exclude-dir", action="append", default=None, metavar="GLOB",
        dest="exclude_dir",
        help=(
            "Drop findings whose file_path matches GLOB before analysis. "
            "Repeatable for multiple patterns (OR semantics). Operator escape "
            "hatch for vendored third-party code, test fixtures, generated "
            "dirs the structural filters (binary-oracle, dataflow priority) "
            "can't cover. Applied before --prefer + --max-findings so excluded "
            "paths don't push attack-surface candidates out of the captured "
            "set. Example: ``--exclude-dir 'vendor/*' --exclude-dir '**/tests/*'``"
        ),
    )
    parser.add_argument(
        "--phase-timeout", type=int,
        default=RaptorConfig.DEFAULT_TIMEOUT, metavar="SECONDS",
        help=(
            "Per-phase wall-clock timeout in seconds for the three "
            "long-running subprocess calls (Semgrep scan, CodeQL scan, "
            "analysis subprocess). Default: %(default)s (sourced from "
            "RaptorConfig.DEFAULT_TIMEOUT). Set to 0 to disable the "
            "timeout entirely — useful for kernel-scale targets where "
            "source_intel spatch + LLM analysis can take hours. "
            "Operator is responsible for Ctrl-C when unbounded."
        ),
    )
    parser.add_argument("--no-exploits", action="store_true", help="Skip exploit generation")
    parser.add_argument(
        "--execute-exploits", action="store_true",
        help="Run compiled LLM-emitted exploits in the sandbox and record "
             "the observed outcome (P9 execution oracle). Without an "
             "explicit flag the project 'dynamic' trust marker decides; "
             "default off. Forwarded to the analysis subprocess.",
    )
    parser.add_argument(
        "--no-execute-exploits", action="store_true",
        help="Explicitly disable sandboxed exploit execution, overriding "
             "the project 'dynamic' trust marker. Takes precedence over "
             "--execute-exploits.",
    )
    parser.add_argument("--no-patches", action="store_true", help="Skip patch generation")
    parser.add_argument(
        "--no-journal",
        action="store_true",
        help="Skip per-finding journal emission (default: emit)",
    )
    parser.add_argument(
        "--max-cost-usd", dest="max_cost_usd", type=float, default=None,
        help="Per-run USD budget cap; overrides LLMConfig.max_cost_per_scan "
             "so CostTracker enforces the cap during LLM calls",
    )
    # Non-dollar resource governor — the backstop for free/local runs,
    # where the USD cap is inert ($0 cost). Each is off by default.
    parser.add_argument(
        "--max-seconds", dest="max_seconds", type=float, default=None,
        help="Per-run wall-clock cap (seconds). Stops dispatching LLM "
             "calls once reached. Works regardless of model cost — the "
             "backstop for free/local runs the USD cap can't bound.",
    )
    parser.add_argument(
        "--max-calls", dest="max_calls", type=int, default=None,
        help="Per-run cap on total LLM provider calls. Off by default; "
             "bounds a runaway/looping local run.",
    )
    parser.add_argument(
        "--max-tokens", dest="max_tokens", type=int, default=None,
        help="Per-run cap on aggregate LLM tokens (input+output). Off by "
             "default.",
    )
    parser.add_argument("--out", help="Output directory")
    parser.add_argument(
        "--project", default=None, metavar="NAME",
        help="Pin this run to the named project (precedence over the "
             "session binding and the last-activated default). '-' = "
             "explicitly projectless. Invalid values are a hard error, "
             "never a fallback.",
    )

    # Sanitizer-cut value-bound suppression mode (review #4, PR #794).
    # Replaces the RAPTOR_SANITIZER_CUT* env vars. configure() below
    # exports the resolved state so spawned scan/analysis subprocesses
    # inherit it.
    from core.dataflow import sanitizer_cut_config
    sanitizer_cut_config.add_cli_arguments(parser)

    # CodeQL integration — mutually exclusive. Pre-fix all three
    # flags were independent ``store_true`` booleans, so combinations
    # like ``--codeql-only --no-codeql`` resolved to
    # ``run_semgrep=False, run_codeql=False`` (neither scanner runs)
    # and the pipeline still reported "complete" with zero findings.
    # Mutually exclusive group rejects the contradictory combo at
    # argparse time with a clear error.
    _codeql_group = parser.add_mutually_exclusive_group()
    _codeql_group.add_argument("--codeql", action="store_true", help="Enable CodeQL scanning (in addition to Semgrep)")
    _codeql_group.add_argument("--codeql-only", action="store_true", help="Run CodeQL only (skip Semgrep)")
    _codeql_group.add_argument("--no-codeql", action="store_true", help="Disable CodeQL scanning (Semgrep only)")
    parser.add_argument("--languages", help="Languages for CodeQL (comma-separated, auto-detected if not specified)")
    parser.add_argument("--build-command", help="Custom build command for CodeQL")
    parser.add_argument("--extended", action="store_true", help="Use CodeQL extended security suites")
    parser.add_argument("--codeql-cli", help="Path to CodeQL CLI (auto-detected if not specified)")
    parser.add_argument(
        "--traced-build", action="store_true",
        help="Opt into traced-build C/C++ CodeQL extraction (executes the "
             "repo's build system — asserts trust in the repo). Default is "
             "buildless: no repo code runs during database creation.",
    )
    parser.add_argument(
        "--no-traced-build", action="store_true",
        help="Force buildless CodeQL extraction for this run, overriding "
             "both --traced-build and the active project's 'build' trust "
             "marker (raptor project trust build).",
    )
    parser.add_argument("--no-visualizations", action="store_true", help="Disable dataflow visualizations for CodeQL findings")
    # Joern CPG scan — mutually exclusive opt-in/opt-out pair. The
    # enablement decision (including the auto-enable when the CodeQL
    # analysis covering the target's dominant language did not succeed
    # this run) is owned by
    # core.orchestration.joern_scan.joern_scan_decision.
    _joern_group = parser.add_mutually_exclusive_group()
    _joern_group.add_argument(
        "--joern-scan", action="store_true",
        help="Run the Joern CPG scan phase (interprocedural taint sweep "
             "+ structural C/C++ queries, no build required) regardless "
             "of the language auto-enable rule")
    _joern_group.add_argument(
        "--no-joern-scan", action="store_true",
        help="Disable the Joern CPG scan phase (including the language "
             "auto-enable)")
    parser.add_argument(
        "--taint-crossfile-mad", action="store_true",
        help="Stage the taint seed packs (plus the project's "
             "operator-grade IRIS taint specs) as CodeQL "
             "models-as-data extension packs on the standard "
             "python/javascript suites (forwarded to the CodeQL "
             "agent, which writes taint-mad-augmentation.json naming "
             "the augmented sink surfaces). Additive detection only; "
             "default off.",
    )

    # Compiler-analyzer scan channel (forwarded to the scanner subprocess
    # like --traced-build is forwarded to the codeql agent).
    parser.add_argument(
        "--compiler-scan", action="store_true",
        help="Run the compiler-analyzer scan channel during the scan phase: "
             "gcc -fanalyzer / clang --analyze per C/C++ translation unit, "
             "diagnostics become findings for dedup/analysis. Sandboxed, "
             "network blocked, no build system — no repo code executes. "
             "Off by default (operator opt-in); rides the Semgrep scan "
             "stage, so it is skipped under --codeql-only.",
    )
    parser.add_argument(
        "--no-compiler-scan", action="store_true",
        help="Explicitly disable the compiler-analyzer scan stage. Takes "
             "precedence over --compiler-scan.",
    )
    from core.detectors.budget import DEFAULT_COMPILER_SCAN_SECONDS, positive_seconds
    parser.add_argument(
        "--compiler-scan-max-seconds", type=positive_seconds, default=None, metavar="SECONDS",
        help=f"Shared compiler analysis budget (default {DEFAULT_COMPILER_SCAN_SECONDS:g}s). "
             "Keeps completed findings and reports unfinished coverage. Discovery and cleanup add overhead.",
    )
    parser.add_argument(
        "--compiler-scan-max-tus", type=int, default=None, metavar="N",
        help="Cap the number of translation units the compiler-analyzer "
             "scan compiles (default 2000). Skipped TUs are reported "
             "loudly, never silently truncated.",
    )
    parser.add_argument(
        "--expanded-semgrep", action="store_true",
        help="Re-run the loaded Semgrep ruleset over fidelity-3 "
             "preprocessor-expanded views of macro-heavy C/C++ TUs, with "
             "matches line-mapped back to original coordinates — catches "
             "sinks hidden behind macros (LIST_FOREACH wrappers, allocator "
             "macros). Budget-bounded; preprocessing is sandboxed and no "
             "repo code executes. Off by default; rides the Semgrep scan "
             "stage, so it is skipped under --codeql-only.",
    )
    parser.add_argument(
        "--no-graduated-rules", action="store_true",
        help="Disable the graduated synthesized-rules scan stage "
             "(default on at the scanner: the active project's "
             "precision-gated rules from engine-rules/semgrep/rules/ "
             "run as a standard stage). Rides the Semgrep scan stage.",
    )
    # Reachability gating control
    parser.add_argument(
        "--allow-unreachable",
        action="store_true",
        help=(
            "Admit findings on functions the reachability substrate "
            "marks NOT_CALLED. Default behaviour filters / demotes "
            "these and the analysis prompt asks the LLM to defer. "
            "Use when evaluating code in isolation: CTF challenges, "
            "vendor reference snippets, exploit-research targets, "
            "deliberate dead-code review. Does NOT change handling "
            "of UNCERTAIN cases — those always flow through to "
            "avoid false confidence in non-reachability. Affects 4 "
            "wiring sites: reachability_enrichment (no priority=low "
            "demotion), CodeQL prefilter (no short-circuit), attack-"
            "path demoter (no demote), analysis prompt (engagement "
            "text → informational only)."
        ),
    )
    parser.add_argument(
        "--target-kind",
        choices=("auto", "library", "hybrid", "application"),
        default="auto",
        help=(
            "Classify the target so reachability treats a library's "
            "exported/public symbols as entry points (its API is reachable by "
            "external consumers). 'auto' (default) classifies from package "
            "manifests; force it when auto is wrong. 'library' and 'hybrid' "
            "both enable export-as-entry (a hybrid = lib + CLI, e.g. seer, so "
            "BOTH its API and its CLI/main are entries); 'application' "
            "disables it. Only affects the dynamic/JVM languages "
            "(Python/JS/TS/Java/C#/PHP) — native code (C/C++/Rust/Go) uses "
            "sound linkage regardless. Sets RAPTOR_TARGET_KIND so the "
            "inventory honours it across subprocess boundaries (e.g. the "
            "/validate helper)."
        ),
    )

    # Mitigation analysis options (NEW)
    parser.add_argument(
        "--binary", action="append", default=None,
        help=(
            "Target binary path. Used for (a) mitigation analysis "
            "(pre-exploit checks) and (b) binary-oracle inventory "
            "enrichment — DWARF-joined per-function classification, "
            "drives finding suppression on dead functions. Repeat for "
            "hybrid targets (e.g. --binary lib.so --binary app); a "
            "function is classified ``absent`` only when EVERY declared "
            "binary lacks it."
        ),
    )
    parser.add_argument(
        "--binary-auto", action="store_true",
        help=(
            "Auto-detect debug binaries under the target's build "
            "directories. Honours --target-kind; appends detected paths "
            "to any --binary values."
        ),
    )
    parser.add_argument(
        "--binary-edges", action="store_true",
        help=(
            "Inc 2b Tier 1: extract direct call edges (r2) and "
            "annotate inventory functions with binary-found callers. "
            "Slow; requires --binary."
        ),
    )
    # Keep in sync with core/analysis/binary_oracle_cli.add_binary_args
    # (raptor_codeql.py takes the whole set from that helper; this CLI
    # declares the flags inline because its --binary help documents the
    # agentic-specific mitigation-analysis use). The downstream code
    # has always read no_binary_oracle defensively via getattr, and the
    # >=50%-suppression warning tells operators to re-run with this
    # flag — it must actually parse.
    parser.add_argument(
        "--no-binary-oracle", action="store_true",
        dest="no_binary_oracle",
        help=(
            "Disable binary-oracle reachability filtering for this run. "
            "Default behaviour auto-detects locally-built debug binaries "
            "(untracked by git — repo-committed binaries skipped as "
            "unverified provenance) and uses them to filter dead-code "
            "findings. Pass this flag for library-only targets with no "
            "main binary, runs where you want every finding unfiltered "
            "for review, or when a build mismatch is causing the oracle "
            "to over-suppress. Overrides --binary / --binary-auto with "
            "a warning if combined."
        ),
    )
    parser.add_argument("--check-mitigations", action="store_true",
                       help="Run mitigation analysis before scanning (for binary exploit targets)")

    # Exploitability validation options
    parser.add_argument("--skip-dedup", action="store_true",
                       help="Skip deduplication (pass all scanner findings directly to analysis)")
    parser.add_argument("--vuln-type", help="Vulnerability type to focus on (e.g., command_injection, sql_injection)")

    # Orchestration options
    parser.add_argument("--max-parallel", type=int, default=None,
                       help="Maximum parallel dispatch threads (0 = auto from model RPM)")
    parser.add_argument("--understand", action="store_true",
                        help="Run /understand --map before scanning for architectural context")
    parser.add_argument(
        "--threat-model",
        action="store_true",
        help=(
            "Run /understand --map, create a project threat-model if missing, "
            "and hand unchecked-flow candidates into the normal analysis "
            "pipeline. Existing project models are preserved unless "
            "--threat-model-refresh is set. Implies --understand."
        ),
    )
    parser.add_argument(
        "--threat-model-only",
        action="store_true",
        help=(
            "Run only the /understand-backed threat-model phase, write "
            "threat-model.json, THREAT_MODEL.md, and candidate SARIF, then exit."
        ),
    )
    parser.add_argument(
        "--threat-model-refresh",
        action="store_true",
        help="Overwrite any existing project threat model with the latest /understand map.",
    )
    parser.add_argument(
        "--threat-model-use-stale",
        action="store_true",
        help=(
            "Allow threat-model fallback to reuse a stale /understand "
            "context-map when a fresh map cannot be produced."
        ),
    )
    parser.add_argument("--validate", action="store_true",
                        help="Run /validate on exploitable/high-confidence findings after analysis")
    audit_group = parser.add_argument_group(
        "audit post-pass",
        "Run the /audit orchestrator over the residual — functions no "
        "phase reviewed — after analysis completes. Opt-in: per-function "
        "hypothesis-driven review is the most expensive pass available.",
    )
    audit_group.add_argument(
        "--gap-audit", action="store_true", dest="gap_audit",
        help="Audit the coverage residual after analysis (sibling /audit "
             "run; findings join the --validate post-pass when both flags "
             "are set). Uses the configured external LLM (or --model); "
             "with only Claude Code available it runs on the claudecode "
             "transport, gated on the repo trust check. "
             "Unrelated to --audit, which is the sandbox audit mode.",
    )
    audit_group.add_argument(
        "--gap-audit-budget", type=int, default=None, metavar="N",
        help="Max functions the audit post-pass reviews (default: all gaps)",
    )
    audit_group.add_argument(
        "--gap-audit-strategy", default=None, metavar="NAME",
        help="Restrict the audit post-pass to one strategy (general, "
             "input_handling, concurrency, memory, auth, crypto, "
             "aliasing, integer)",
    )
    audit_group.add_argument(
        "--gap-audit-scope", action="append", default=None, metavar="DIR",
        help="Restrict the audit post-pass to a subdirectory (repeatable)",
    )
    audit_group.add_argument(
        "--gap-audit-no-adversarial", action="store_true",
        help="Do not auto-enable the adversarial reviewer when two or "
             "more --model values are configured. The auto-enable is "
             "recorded in the run report either way, so its value can "
             "be measured across runs.",
    )
    audit_group.add_argument(
        "--gap-audit-share", type=float, default=0.35, metavar="FRACTION",
        help="Fraction of --max-cost-usd reserved UP FRONT for the audit "
             "post-pass (default: 0.35). Analysis phases run under the "
             "remainder, so the audit keeps its budget even when analysis "
             "hits its adaptive cutoff. No effect without --max-cost-usd.",
    )
    parser.add_argument("--sequential", action="store_true",
                       help="Sequential analysis in Phase 3 instead of parallel Phase 4 orchestration")

    # OpenAnt integration
    parser.add_argument("--openant", action="store_true",
                        help="Run OpenAnt LLM semantic scan in addition to Semgrep/CodeQL")
    parser.add_argument("--openant-only", action="store_true",
                        help="Run OpenAnt only (skip Semgrep/CodeQL)")
    # default=None, NOT the env value: the flag is the consent-gated
    # surface (pre-approved argv), the env var is the operator-owned
    # default. main() back-fills $OPENANT_CORE after the gate has seen
    # whether the flag was explicit.
    parser.add_argument("--openant-core", default=None,
                        help="Path to openant-core directory (default: $OPENANT_CORE). "
                             "A core that is not a clean checkout of the pinned "
                             "commit refuses at startup unless consented (see "
                             "--openant-core-unpinned)")
    parser.add_argument("--openant-core-unpinned", action="store_true",
                        help="Consent to run a --openant-core checkout that is not a "
                             "clean checkout of the pinned commit — wrong commit, "
                             "modified/untracked files at the pin, or unverifiable "
                             "provenance (unverified external code executes with "
                             "network access); the project 'config' trust marker "
                             "grants the same standing consent")
    from packages.openant.config import (
        OPENANT_LEVEL_CHOICES,
        OPENANT_LEVEL_DEFAULT,
        OPENANT_MODEL_CHOICES,
        OPENANT_MODEL_DEFAULT,
        env_choice,
        gateway_budget_arg,
        timeout_seconds_arg,
    )
    parser.add_argument("--openant-model",
                        default=env_choice("OPENANT_MODEL",
                                           OPENANT_MODEL_CHOICES,
                                           OPENANT_MODEL_DEFAULT),
                        choices=list(OPENANT_MODEL_CHOICES),
                        help="OpenAnt LLM model (default: $OPENANT_MODEL or sonnet)")
    parser.add_argument("--openant-level",
                        default=env_choice("OPENANT_LEVEL",
                                           OPENANT_LEVEL_CHOICES,
                                           OPENANT_LEVEL_DEFAULT),
                        choices=list(OPENANT_LEVEL_CHOICES),
                        help="OpenAnt analysis depth (default: $OPENANT_LEVEL or reachable)")
    parser.add_argument("--openant-gateway-budget",
                        type=gateway_budget_arg, metavar="USD",
                        # Flag-only like /openant's --gateway-budget:
                        # a spend authority is an operator argv
                        # decision, never env-seeded.
                        default=None,
                        help="Per-run raise of the OpenAnt dispatcher-"
                             "gateway spend cap for gateway-minted "
                             "runs (default: $25; the anti-runaway "
                             "request cap scales with it, never below "
                             "10k). Any positive finite USD amount — "
                             "no uncapped spelling: dispatcher child "
                             "tokens carry a finite budget by "
                             "contract. No effect on direct-credential "
                             "runs (noted loudly)")
    parser.add_argument("--openant-expose-api-key-to-child",
                        action="store_true",
                        # Flag-only like /openant's
                        # --expose-api-key-to-child: credential-
                        # exposure consent is an operator argv
                        # decision, never env-seeded.
                        help="Consent to inject the raw Anthropic API "
                             "key into the network-enabled OpenAnt "
                             "child's environment (direct mode). "
                             "Default posture routes the child's LLM "
                             "calls through the credential-isolating "
                             "dispatcher gateway (scoped, budget-"
                             "capped, revocable token) whenever a "
                             "dispatcher route exists; a direct-"
                             "credential run with no dispatcher route "
                             "refuses without this flag")
    parser.add_argument("--openant-timeout-seconds",
                        type=timeout_seconds_arg, metavar="N",
                        default=None,
                        help="Wall-clock deadline for the OpenAnt "
                             "child in seconds (default: 1800). The "
                             "child is hard-killed at it in every "
                             "credential posture; on gateway-minted "
                             "runs the token TTL follows it (timeout "
                             "+ 600s slack). Positive integer, no "
                             "ceiling")

    # Cross-file taint engine (opt-in; the mechanical native lane)
    parser.add_argument(
        "--taint-crossfile", action="store_true",
        help="Run the cross-file taint engine (spec packs -> per-"
             "function summaries -> interprocedural propagation -> "
             "SARIF-with-codeFlows emission) and merge its candidate "
             "findings after the scan phase. Mechanical, no LLM "
             "calls; findings enter the same dedup/classifier/"
             "validation pipeline as every producer")

    parser.add_argument(
        "--rank", action="store_true",
        help=(
            "Reorder findings most-promising-first (listwise LLM "
            "ranking) before Phase 4 analysis, so --max-findings / "
            "--max-cost caps cut the least promising tail. Needs an "
            "external analysis model (--model). Ordering only — no "
            "finding is dropped."
        ),
    )
    parser.add_argument("--verbose", action="store_true",
                       help="Drop console log level from INFO to DEBUG. "
                            "Surfaces per-LLM-call detail (cache hits, retries, "
                            "per-call cost/duration). Useful for debugging "
                            "multi-model dispatches or schema validation failures.")
    parser.add_argument(
        "--log-level",
        choices=CONSOLE_LOG_LEVELS,
        type=str.upper,
        help=(
            "Set console log level for this run. Use WARNING to hide INFO "
            "sandbox/proxy chatter; overrides --verbose."
        ),
    )

    # Fuzzing integration (Phase 5: dynamic confirmation)
    parser.add_argument("--fuzz", action="store_true",
                       help="Run a short fuzzing campaign (AFL++ or libFuzzer) against --binary "
                            "after SAST findings. Auto-detects target type and selects fuzzer "
                            "based on host capabilities.")
    parser.add_argument("--fuzz-duration", type=int, default=600,
                       help="Fuzzing campaign duration in seconds when --fuzz is set (default: 600)")
    parser.add_argument("--fuzz-corpus", help="Seed corpus for the fuzzing campaign")
    parser.add_argument("--fuzz-dict", help="AFL/libFuzzer dictionary file")
    parser.add_argument("--fuzz-plan-only", action="store_true",
                       help="Print fuzzing campaign plan and exit without running. "
                            "Use this to verify host capabilities before a long campaign.")

    parser.add_argument(
        "--accept-weakened-defenses",
        action="store_true",
        help="Allow analysis to proceed when a model fails the defense envelope "
             "probe. Without this flag, probe failure aborts orchestration. "
             "With it, model-dependent defenses (envelope tags, datamarking, "
             "base64) are disabled; model-independent floor still holds. "
             "Logged in run metadata and flagged in the final report.",
    )
    model_group = parser.add_argument_group(
        "multi-model analysis",
        "Choose which LLMs analyse findings. The primary model is auto-detected "
        "from models.json / API key env vars unless --model overrides it. "
        "Role models (consensus, judge, aggregate) are optional additions.",
    )
    model_group.add_argument(
        "--model",
        metavar="MODEL",
        action="append",
        default=[],
        help="Analysis model (repeatable). Single: --model gemini-2.5-pro. "
             "Multi: --model gemini-2.5-pro --model gpt-5 — each independently "
             "analyses every finding, then results are correlated.",
    )
    model_group.add_argument(
        "--consensus",
        metavar="MODEL",
        help="Blind second opinion — re-analyses each finding independently "
             "without seeing the primary verdict. Majority vote decides.",
    )
    model_group.add_argument(
        "--judge",
        metavar="MODEL",
        help="Non-blind review — sees and critiques the primary analysis "
             "reasoning. Flags missed attack paths or flawed logic.",
    )
    model_group.add_argument(
        "--aggregate",
        metavar="MODEL",
        help="Optional. LLM-written synthesis on top of the deterministic "
             "multi-model correlation. Adds a narrative summary, top findings, "
             "and recommended next actions to the report. Requires at least "
             "two --model values; without --aggregate you still get the "
             "correlation results.",
    )
    model_group.add_argument(
        "--exploit-model",
        metavar="MODEL",
        help="Model for PoC/patch generation. Falls back to code model, "
             "then analysis model if not set.",
    )
    parser.add_argument(
        "--no-validate-dataflow",
        action="store_true",
        help="Disable IRIS-style dataflow validation entirely. By default, "
             "Tier 1 (free, CodeQL-only — runs the pre-built RemoteFlowSource "
             "and RAPTOR-shipped LocalFlowSource queries against the project "
             "database) is on whenever --codeql produced a database. Pass this "
             "flag to skip validation completely.",
    )
    # --deep-validate / --no-deep-validate are contradictory; the
    # help text claimed "Takes precedence over --deep-validate" but
    # argparse didn't enforce that — both flags landed on args and
    # downstream code read them independently. Mutex group makes
    # argparse reject the contradictory combo with a clear error.
    _deep_group = parser.add_mutually_exclusive_group()
    _deep_group.add_argument(
        "--deep-validate",
        action="store_true",
        help="Force-enable Tier 2 / Tier 3 of IRIS validation for ALL "
             "findings: when Tier 1 is inconclusive, ask the LLM to write "
             "source+sink predicates and retry on compile errors. Costs LLM "
             "tokens. Implies dataflow validation is enabled (see "
             "--no-validate-dataflow to opt out). Without this flag, Tier 2/3 "
             "auto-enables per-finding when the LLM emits `path_conditions` "
             "(usage-driven default — only spends tokens on findings the LLM "
             "thinks it can SMT-check); pass --no-deep-validate to disable "
             "even that auto-enable path.",
    )
    _deep_group.add_argument(
        "--no-deep-validate",
        action="store_true",
        help="Hard kill-switch: disable Tier 2 / Tier 3 entirely, including "
             "the default usage-driven auto-enable on findings where the LLM "
             "emitted `path_conditions`. Use when budget pressure is acute or "
             "when bisecting whether deep-validate is responsible for a "
             "verdict change. Takes precedence over --deep-validate.",
    )
    parser.add_argument(
        "--deep-validate-budget",
        type=float,
        default=0.60,
        metavar="FRACTION",
        help="Fraction of LLM budget (0.0-1.0) above which --deep-validate's "
             "Tier 2 / 3 LLM calls are skipped to leave room for downstream "
             "tasks (consensus, exploit, patch). Tier 1 has no LLM cost so "
             "this budget never gates it. Default 0.60.",
    )
    parser.add_argument(
        "--context-expansion",
        action="store_true",
        help="Sequential-path classifier only: re-run each explicitly "
             "uncertain verdict (confidence=low or a full abstention) "
             "once with a doubled context window plus 1-hop "
             "caller/callee context; the re-run replaces the verdict "
             "only when strictly more confident. Bounded per run — "
             "each expansion is one extra analysis call. Requires "
             "--sequential (ignored with a warning otherwise). "
             "Default off.",
    )
    parser.add_argument(
        "--context-toolloop",
        action="store_true",
        help="Sequential-path classifier only: bounded read-only "
             "retrieval tool loop for explicitly uncertain verdicts — "
             "the model may request specific extra context "
             "(read_span / list_callers / list_callees, repo-confined, "
             "hard turn/byte caps) then must verdict on what it has. "
             "Shares the per-run budget with --context-expansion and "
             "supersedes it when both are on. Requires --sequential "
             "(ignored with a warning otherwise). Default off.",
    )
    parser.add_argument(
        "--trust-repo",
        action="store_true",
        help="Trust the target repo's config and skip safety checks. Covers the "
             "Claude Code config check (core/security/cc_trust.py) AND the "
             "CodeQL pack/config check (core/security/codeql_trust.py). New "
             "trust checks read the same signal.",
    )
    parser.add_argument(
        "--no-trust-repo",
        action="store_true",
        help="Keep the strict trust checks for this run, overriding both "
             "--trust-repo and the active project's 'config' trust marker "
             "(raptor project trust config).",
    )

    # SCA integration
    parser.add_argument("--sca", action="store_true",
                        help="Run /sca dependency analysis between scanning and validation")
    parser.add_argument("--skip-sca-review", action="store_true",
                        help="Skip LLM review stages in /sca (mechanical-only)")
    parser.add_argument("--skip-sca-triage", action="store_true",
                        help="Skip LLM triage stage in /sca")

    from core.sandbox import add_cli_args
    add_cli_args(parser)
    from core.reporting.options import add_report_arguments
    add_report_arguments(parser)
    return parser


def _openant_coverage_paths(
    pipeline_output: dict,
    original_repo_path: Path,
) -> list[str]:
    """Resolve OpenAnt-reported finding paths for the reads-manifest.

    ``location.file`` values are derived from the scanned (untrusted)
    repo: an absolute or ``..``-bearing entry would otherwise register
    out-of-repo paths as this run's read coverage. Containment: only
    resolved paths inside the resolved repo root are kept; everything
    else is dropped with a debug note. Tolerance is per-entry — one
    malformed entry (non-dict shapes, a null-byte path the OS refuses
    to resolve) is skipped without voiding the rest of the batch.
    """
    oa_files: set[str] = set()
    for entry in pipeline_output.get("findings") or []:
        if not isinstance(entry, dict):
            continue
        loc = entry.get("location")
        rel = loc.get("file") if isinstance(loc, dict) else None
        if isinstance(rel, str) and rel:
            oa_files.add(rel)
    repo_root = original_repo_path.resolve()
    resolved: list[str] = []
    for rel in sorted(oa_files):
        try:
            fp = (original_repo_path / rel).resolve()
            contained = fp.is_relative_to(repo_root)
            keep = contained and fp.is_file()
        except (OSError, ValueError):
            logger.debug(
                "Coverage: dropped malformed OpenAnt-reported path: %r", rel,
            )
            continue
        if not contained:
            logger.debug(
                "Coverage: dropped OpenAnt-reported path outside the "
                "repo root: %r", rel,
            )
            continue
        if keep:
            resolved.append(str(fp))
    return resolved


def main() -> int:
    from core.dataflow import sanitizer_cut_config
    from core.sandbox import apply_cli_args

    parser = build_parser()
    args = parser.parse_args()
    if args.check_mitigations and not args.binary:
        parser.error("--check-mitigations requires --binary")
    from core.reporting.options import options_from_args
    report_options = options_from_args(args, parser)

    apply_cli_args(args, parser=parser)

    # --openant-only replaces the pattern scanners entirely, so pairing
    # it with an explicit CodeQL request is contradictory. Refuse at
    # parse time (before any run directory or phase work) rather than
    # silently ignoring one of the two flags.
    if getattr(args, "openant_only", False) and (args.codeql or args.codeql_only):
        _codeql_flag = "--codeql-only" if args.codeql_only else "--codeql"
        parser.error(
            f"--openant-only cannot be combined with {_codeql_flag}: "
            "--openant-only disables the pattern scanners while "
            f"{_codeql_flag} requests CodeQL. Drop --openant-only to "
            f"keep CodeQL, drop {_codeql_flag} to run OpenAnt alone, "
            "or use --openant --codeql to run both."
        )

    # Same contradiction class for the Joern CPG scan: --openant-only
    # replaces the pattern scanners, --joern-scan requests one.
    if getattr(args, "openant_only", False) and getattr(args, "joern_scan", False):
        parser.error(
            "--openant-only cannot be combined with --joern-scan: "
            "--openant-only disables the pattern scanners while "
            "--joern-scan requests the Joern CPG scan. Drop "
            "--openant-only to keep the Joern scan, or drop "
            "--joern-scan to run OpenAnt alone."
        )

    if args.project is not None:
        from core.run.pin import set_process_project
        set_process_project(args.project)

    # The parent pipeline bootstraps its own pin after start_run (see
    # below at the lifecycle start): mid-session /project switches must
    # not move this process's ambient consumers once the run is pinned.

    if args.threat_model_only:
        args.threat_model = True
    if args.threat_model:
        args.understand = True

    # ------------------------------------------------------------------
    # --openant-core consent gate (flag surface only): refuse a
    # non-pinned core named on argv unless consented, BEFORE any phase
    # or lifecycle starts. The env / auto-detect default keeps
    # warn-not-refuse.
    # ------------------------------------------------------------------
    _openant_core_explicit = args.openant_core is not None
    if args.openant_core is None:
        args.openant_core = os.environ.get("OPENANT_CORE") or None
    args.openant_gate_provenance = None
    if _openant_core_explicit and (args.openant or args.openant_only):
        from packages.openant.scanner import (
            OpenAntCoreConsentError,
            enforce_core_consent,
        )
        # Resolve ONCE, before the gate: the gate's verdict and the
        # Phase 1b spawn (an entire pattern-scan phase later) must
        # name the same directory.
        args.openant_core = str(Path(args.openant_core).resolve())
        try:
            args.openant_gate_provenance = enforce_core_consent(
                Path(args.openant_core),
                consented=args.openant_core_unpinned,
                target_path=str(args.repo) if args.repo else None,
            )
        except OpenAntCoreConsentError as e:
            print(f"\n✗ {e}", file=sys.stderr)
            return 2

    # --gap-audit budget reserve: carve the audit share out of
    # --max-cost-usd UP FRONT so an analysis-phase overrun can't starve
    # the pass the operator explicitly asked for. args.max_cost_usd is
    # reduced in place — every downstream consumer (the Phase 4
    # llm_config cap) sees only the analysis share. Without
    # --max-cost-usd the audit post-pass runs uncapped, matching a
    # bare standalone /audit.
    # Helper passes inherit the operator cap, before the analysis/audit
    # split mutates args.max_cost_usd. Their own defaults apply only
    # when the operator did not supply a cap.
    helper_max_cost_usd = getattr(args, "max_cost_usd", None)
    args.gap_audit_reserved_cost = None
    if args.gap_audit and getattr(args, "max_cost_usd", None):
        share = min(max(args.gap_audit_share, 0.05), 0.95)
        args.gap_audit_reserved_cost = round(args.max_cost_usd * share, 2)
        args.max_cost_usd = round(
            args.max_cost_usd - args.gap_audit_reserved_cost, 2,
        )

    # Apply --phase-timeout uniformly. ``0`` is the unbounded
    # sentinel — set RaptorConfig.DEFAULT_TIMEOUT to None so
    # downstream subprocess calls that use the named constant
    # (or that read ``args.phase_timeout or None``) all see the
    # operator's choice. Same pattern as raptor_codeql.py for
    # cross-command consistency.
    if args.phase_timeout != RaptorConfig.DEFAULT_TIMEOUT:
        RaptorConfig.DEFAULT_TIMEOUT = args.phase_timeout if args.phase_timeout > 0 else None

    # Run-level console verbosity. File audit logging remains DEBUG;
    # this only controls what the operator sees on stderr.
    configure_run_logging(
        getattr(args, "log_level", None),
        getattr(args, "verbose", False),
    )

    # --reanalyze: seed --sarif and --repo from a previous run's metadata
    if getattr(args, "reanalyze", None):
        from core.run.metadata import load_run_metadata
        reanalyze_dir = Path(args.reanalyze).resolve()
        args.reanalyze = str(reanalyze_dir)
        if not reanalyze_dir.is_dir():
            parser.error(f"--reanalyze directory does not exist: {args.reanalyze}")
        prev_meta = load_run_metadata(reanalyze_dir)
        if not prev_meta:
            parser.error(f"--reanalyze: no .raptor-run.json in {reanalyze_dir}")
        prev_target = prev_meta.get("target_path")
        if not prev_target:
            parser.error("--reanalyze: previous run has no target_path in metadata")
        if args.repo and str(Path(args.repo).resolve()) != str(Path(prev_target).resolve()):
            logger.warning(
                "--reanalyze: explicit --repo %s differs from previous run's "
                "target %s — using --repo (SARIF may not match)",
                args.repo, prev_target,
            )
        if not args.repo:
            args.repo = prev_target
        prev_sarif = _reanalyze_sarif_selection(reanalyze_dir, prev_meta)
        if not prev_sarif:
            parser.error(f"--reanalyze: no SARIF files found in {reanalyze_dir}")
        args.sarif = (args.sarif or []) + prev_sarif
        logger.info("--reanalyze: re-using %d SARIF files from %s", len(prev_sarif), reanalyze_dir)
        # The NEW run adopts the OLD run's project pin: a reanalysis
        # of project P's SARIF must consume P's trust markers and
        # write into P's stores, whatever the session happens to be
        # bound to today. An explicit --project must AGREE or it is a
        # hard error — never a silent pick.
        try:
            from core.run.pin import (
                ProjectArgvError,
                resolve_run_pin,
                set_process_project,
            )
            _old_pin = resolve_run_pin(reanalyze_dir)
            if _old_pin.authoritative:
                _wanted = _old_pin.project if _old_pin.project else "-"
                if args.project is not None and args.project != _wanted:
                    msg = (
                        f"--project {args.project!r} conflicts with the "
                        f"reanalyzed run's pin {_old_pin.project!r} — "
                        "a reanalysis runs under the original run's "
                        "project"
                    )
                    raise ProjectArgvError(msg)
                if args.project is None:
                    args.project = _wanted
                    set_process_project(_wanted)
                    logger.info(
                        "--reanalyze: adopting the previous run's "
                        "project pin (%s)",
                        _old_pin.project or "projectless")
        except Exception as _e:  # noqa: BLE001 — hard error passes through
            from core.run.pin import ProjectArgvError as _PAE
            if isinstance(_e, _PAE):
                parser.error(str(_e))
            logger.debug("--reanalyze: pin adoption failed", exc_info=True)

    # (Runs BEFORE apply_project_trust_flags: the adopted pin
    # must steer trust-marker resolution, not the session's
    # ambient project.)

    # Project trust markers (schema v4): resolve the active project's
    # 'config' / 'build' markers into args.trust_repo / args.traced_build.
    # Per-run flags always win (negative > positive > marker > off);
    # a banner line prints when a marker affects this run. Mirrors the
    # persisted-binaries loading path (binary_oracle_cli).
    from core.project.trust import (
        apply_project_sandbox_floor,
        apply_project_trust_flags,
    )
    apply_project_trust_flags(args)
    # Project sandbox-floor consent (schema v4 setting): consumed at
    # run start like the trust markers — plumbed into core.sandbox
    # state; the per-run --sandbox-floor flag wins in both directions
    # at floor resolution, and disagreements banner from the sandbox
    # side. Same one-target rule as the markers.
    apply_project_sandbox_floor(args)

    # Propagate --trust-repo to every target-repo trust check so each
    # in-process consumer (cc_trust, codeql_trust, build_detector, ...)
    # agrees on the operator's intent. New checks added here must keep
    # this list in sync.
    if getattr(args, "trust_repo", False):
        set_trust_override(True)
        from core.security.codeql_trust import set_trust_override as _ql_set
        _ql_set(True)

    # --target-kind: translate the operator's choice into RAPTOR_TARGET_KIND
    # (the env override consulted by inventory's library-mode resolver). 'auto'
    # leaves it unset → per-target manifest detection. Setting the env var is
    # how the intent reaches build_inventory both in-process and across the
    # /validate libexec subprocess boundary.
    _target_kind = getattr(args, "target_kind", "auto")
    if _target_kind != "auto":
        os.environ[RaptorConfig.ENV_TARGET_KIND] = _target_kind
    else:
        # No per-run flag: the active project's persisted target-kind
        # setting (`/project set target-kind <kind>`) fills in, exported
        # through the same env channel. Env > flag > setting > auto;
        # same one-target rule as the trust markers.
        from core.project.trust import apply_project_target_kind
        apply_project_target_kind(args)

    if not args.repo:
        parser.error("--repo is required (or launch via `raptor` from the target directory)")
    if not Path(args.repo).exists():
        parser.error(f"--repo path does not exist: {args.repo}")

    # Resolve paths
    script_root = Path(__file__).parent.resolve()  # RAPTOR-daniel-modular directory
    repo_path = Path(args.repo).resolve()
    if not repo_path.exists():
        print(f"✗ Repository not found: {repo_path}", file=sys.stderr)
        sys.exit(1)

    # Track temp git copy for cleanup
    _git_temp_dir = None
    # Keep original target path for metadata/findings (even if we scan a temp copy)
    original_repo_path = repo_path

    # Clean up stale raptor_git_* dirs leaked by prior runs killed with
    # SIGKILL (atexit handlers don't fire on SIGKILL). Defer to the
    # shared tmp reaper: it covers the raptor_git_ prefix and applies
    # the age floor, ownership, and liveness gates. The pre-fix bare
    # glob+rmtree here deleted EVERY raptor_git_* unconditionally, so
    # two concurrent agentic runs destroyed each other's live clone
    # scratch at start.
    from core.run.tmp_reaper import reap_stale_tmp
    reap_stale_tmp()

    # From here on a stage may launch a sandboxed command, the first of them
    # for a target without .git. (The detection is cached for the process.)
    from core.run import agentic_keys
    from core.llm.config import get_configured_models
    from core.llm.models_config_perm import WorldReadableModelsConfigError
    from packages.llm_analysis import detect_llm_availability
    try:
        get_configured_models()  # A refused models.json stops the run before the scan.
    except WorldReadableModelsConfigError as refusal:
        sys.exit(str(refusal))
    _available = detect_llm_availability()
    agentic_keys.prepare_main(
        analysis=_available.llm_available, models=_available.external_llm,
        sequential=args.sequential, sca_review=args.sca,
        exploits=not args.no_exploits, journal=not args.no_journal)
    if _available.llm_available or getattr(args, "taint_crossfile", False):
        # The specs that earlier runs learned guide the data flow checks.
        from core.iris.api import prepare_for_run as prepare_learned_specs
        prepare_learned_specs(Path(args.out) if args.out else None, None)
    from core.sandbox._private_view import require_codeql_view, require_private_view
    from packages.codeql import is_available as _codeql_available
    from packages.codeql.language_detector import has_codeql_language
    require_private_view()
    if ((args.codeql or args.codeql_only) and not args.no_codeql
            and not (args.sarif and not args.also_scan)
            and not getattr(args, "openant_only", False)
            and (args.codeql_cli or _codeql_available())):
        require_codeql_view(lambda: has_codeql_language(repo_path, args.languages))

    # Check for .git directory (required for semgrep)
    git_dir = repo_path / ".git"
    if not git_dir.exists():
        print(f"\n  No .git directory found in {repo_path}")
        print("    Semgrep requires a git repository. Creating a temporary copy...")
        logger.info("Target %s is not a git repo — creating temp copy", repo_path)

        try:
            import atexit
            import shutil
            import tempfile
            temp_dir = Path(tempfile.mkdtemp(prefix="raptor_git_"))
            _git_temp_dir = temp_dir
            # atexit-register BEFORE any work that can sys.exit — otherwise the
            # end-of-function rmtree (line ~1033) is bypassed on the sys.exit(1)
            # paths in the except handlers below, leaking raptor_git_*/ under
            # /tmp on every failed non-git target. atexit fires on sys.exit too.
            def _cleanup_git_temp(p=temp_dir) -> None:
                # ``atexit`` callbacks run after most interpreter
                # shutdown teardown — by which point the logging
                # module may have closed its file handles. Pre-fix
                # we relied on ``logger.warning(...)`` to surface
                # cleanup failures, but at exit time that often
                # raised "I/O operation on closed file" and the
                # warning was swallowed by the surrounding
                # ``except Exception: pass``. Defer to ``sys.stderr``
                # which is fd-2 and stays writable past logging
                # shutdown — cleanup failures are visible to the
                # operator even on Ctrl-C.
                try:
                    shutil.rmtree(str(p))
                except FileNotFoundError as e:
                    # Root already gone: this run's own late-path
                    # rmtree, an outer cleaner (a containing test
                    # harness's scratch sweep, tmpfiles reaping)...
                    # Nothing leaked, so warning would be a false
                    # alarm — but only when the tree really is gone:
                    # pre-3.13 rmtree can propagate a mid-walk child
                    # ENOENT with siblings still on disk, so re-check
                    # before staying quiet.
                    if os.path.lexists(str(p)):
                        with contextlib.suppress(OSError, ValueError):
                            sys.stderr.write(
                                f"[atexit] git_temp_dir cleanup "
                                f"failed for {p}: {e}\n",
                            )
                except OSError as e:
                    # At interpreter teardown stderr can be a closed
                    # stream (ValueError) or broken fd (OSError).
                    with contextlib.suppress(OSError, ValueError):
                        sys.stderr.write(
                            f"[atexit] git_temp_dir cleanup failed for "
                            f"{p}: {e}\n",
                        )
            atexit.register(_cleanup_git_temp)
            temp_repo = temp_dir / repo_path.name
            # Copy symlinks as-is, don't follow them into files outside the repo
            shutil.copytree(str(repo_path), str(temp_repo), symlinks=True)

            env = RaptorConfig.get_safe_env()
            env.update({
                "GIT_TERMINAL_PROMPT": "0",
                # Prevent git hooks and filters from executing on untrusted content
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
            })
            # Disable hooks and filters — a malicious .gitattributes filter
            # directive would otherwise execute arbitrary commands during
            # git add. commit_snapshot layers its overrides on
            # core.git._SAFE_GIT_OVERRIDES.
            # Suppress per-call sandbox INFO lines for internal git
            # housekeeping — the operator already sees the "Creating a
            # temporary copy" message; 3 repeated sandbox lines are noise.
            import logging as _logging

            from core.git.snapshot import commit_snapshot
            _sb_log = _logging.getLogger("core.sandbox.context")
            _sb_prev = _sb_log.level
            _sb_log.setLevel(_logging.WARNING)
            try:
                result = commit_snapshot(temp_repo, env)
            finally:
                _sb_log.setLevel(_sb_prev)
            if result.returncode == 0:
                repo_path = temp_repo
                print("  Temporary git repo created for scanning")
                logger.debug("Using temp git repo: %s", temp_repo)
            else:
                print("  ✗ Failed to initialize git repository: "
                      f"{sanitise_for_terminal(str(result.stderr), max_len=300)}",
                      file=sys.stderr)
                logger.error("Git init failed: %s", result.stderr)
                sys.exit(1)

        except SandboxSetupError:
            # Sandbox couldn't engage — not a git error. Propagate to the
            # top-level handler so the operator gets the actionable message.
            raise
        except subprocess.TimeoutExpired:
            print("  ✗ Git initialisation timed out", file=sys.stderr)
            logger.error("Git init timeout")
            sys.exit(1)
        except FileNotFoundError:
            print("  ✗ Git is not installed. Please install git and try again.", file=sys.stderr)
            logger.error("Git not found in PATH")
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            print(f"  ✗ Error initializing git: {sanitise_for_terminal(str(e), max_len=300)}", file=sys.stderr)
            logger.error("Git init error: %s", e)
            sys.exit(1)

    # Generate output directory with repository name and timestamp
    repo_name = repo_path.name  # Define repo_name for logging
    from core.run import get_output_dir
    # target_path wired through so the project target-mismatch gate
    # actually fires for direct invocations (pre-fix it only ran when
    # RAPTOR_CALLER_DIR happened to be set).
    out_dir = get_output_dir(
        "agentic", target_name=repo_name,
        explicit_out=args.out or None,
        target_path=str(repo_path),
    )
    # Parent (RAPTOR_DIR/out/, project dir, or --out target's parent) is
    # raptor-controlled — plain mkdir is fine. The leaf is the predictable
    # timestamp+PID name and gets the symlink/UID/world-write check.
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    safe_run_mkdir(out_dir)

    # Resolve the sanitizer-cut mode now the run dir is known, and
    # export it so the scan / codeql / analysis subprocesses inherit it
    # (review #4, PR #794). No-op when --sanitizer-cut isn't passed.
    _sc = sanitizer_cut_config.configure_from_args(
        args, run_dir=str(out_dir), export_env=True,
    )
    if _sc is not None:
        logger.info("Sanitizer-cut mode: %s", _sc.mode)

    try:
        from core.run import start_run
        start_run(out_dir, "agentic", target=str(original_repo_path))
        # Pin bootstrap: freeze THIS process's ambient project
        # resolution to the run's recorded pin — a mid-session
        # /project switch must not move trust markers, IRIS stores,
        # exemplar pools, or threat models under an in-flight run
        #. No-op when --project already set the override.
        from core.run.pin import bootstrap_process_pin
        bootstrap_process_pin(out_dir)
    except Exception as e:  # noqa: BLE001
        # Run-start contention must not be swallowed like an optional
        # metadata failure: another session's live run owns the project.
        # (When raptor.py's lifecycle wrapper drove this run, it already
        # stamped the dir and this start_run is a re-entrant enrich —
        # the gate skips those, so reaching here means a DIRECT
        # raptor_agentic.py invocation raced a live run.)
        from core.project.oplock import OpLockContention
        from core.run.pin import ProjectArgvError
        if isinstance(e, (OpLockContention, ProjectArgvError)):
            # ProjectArgvError is a hard error by contract: an invalid
            # --project must never fall back to an ambient layer.
            # Remove the just-created (still empty) dir so a refused
            # direct invocation leaves no phantom run behind.
            import contextlib as _ctx
            with _ctx.suppress(OSError):
                out_dir.rmdir()
            print(f"✗ {sanitise_for_terminal(str(e), max_len=300)}", file=sys.stderr)
            sys.exit(1)
        logger.debug("Run metadata: %s", e)  # Optional — don't fail the pipeline
    # Arm the entry-point backstop: from here on an uncaught exception
    # or Ctrl-C must close the lifecycle instead of leaving the marker
    # at "running" forever (see _cli_entry).
    global _LIFECYCLE_OUT_DIR
    _LIFECYCLE_OUT_DIR = out_dir

    logger.info("=" * 70)
    logger.info("RAPTOR AGENTIC WORKFLOW STARTED")
    logger.info("=" * 70)
    logger.info("Repository: %s", repo_name)
    logger.info("Full path: %s", original_repo_path)
    logger.info("Output: %s", out_dir)
    logger.info("Policy groups: %s", args.policy_groups)
    logger.info(
        "Max findings: %s",
        args.max_findings if args.max_findings is not None
        else "provider default (local=all, cloud=10)",
    )
    if args.binary:
        logger.info("Target binary(s): %s", args.binary)
    # All ``--binary`` / ``--binary-auto`` / ``--binary-edges`` plumbing
    # — path validation, auto-detect walk, active-project binary
    # layering, RaptorConfig mutation, and the no-leak-across-runs
    # guarantee — lives in the shared CLI helper. raptor_codeql.py
    # uses the same call site to keep behaviour aligned.
    #
    # Explicit --binary paths resolve early here (Phase 0 mitigation
    # check needs them). Default autodetect is deferred to the
    # post-scan call site below — CodeQL may compile the target
    # (C/C++/Go/Java), leaving build artefacts that autodetect finds.
    from core.analysis.binary_oracle_cli import apply_to_config, missing_edges_notice
    no_edges = missing_edges_notice(args)
    if no_edges:
        print(f"⚠️  {no_edges}", file=sys.stderr)
    if getattr(args, "binary", None) or getattr(args, "no_binary_oracle", False):
        apply_to_config(args, Path(args.repo))

    workflow_start = time.time()

    # Detect LLM availability once — single source of truth for all phases
    llm_env = detect_llm_availability()

    # ========================================================================
    # PHASE 0: PRE-EXPLOIT MITIGATION ANALYSIS (Optional but recommended)
    # ========================================================================
    mitigation_result = None
    if args.check_mitigations or args.binary:
        print("\n" + "=" * 70)
        print("MITIGATION ANALYSIS")
        print("=" * 70)
        print("\nChecking system and binary mitigations BEFORE scanning...")
        print("This prevents wasted effort on impossible exploits.\n")

        try:
            # Optional source_intel wire: hand the reconciler the
            # target's compile-time _FORTIFY_SOURCE level (extracted
            # from compile_commands.json / Makefile / kconfig by
            # ``core.build.build_flags.extract_flags``) so the %n
            # verdict can override the ELF-derived ``__printf_chk``
            # heuristic when they disagree. Defensive — returns an
            # empty BuildFlagsContext on missing build metadata, which
            # leaves the reconciler's pre-wire behaviour intact.
            from core.build.build_flags import extract_flags
            from packages.exploit_feasibility import (
                analyze_binary,
                format_analysis_summary,
            )
            _agentic_build_flags = extract_flags(
                Path(args.repo) if args.repo else Path.cwd()
            )

            # --binary is action='append' (list) for binary-oracle's
            # hybrid multi-binary case; mitigation analysis is per-binary,
            # so analyse the FIRST declared binary.
            binary_path = str(Path(args.binary[0]))
            mitigation_result = analyze_binary(
                binary_path,
                output_dir=str(out_dir),
                build_flags=_agentic_build_flags,
            )

            # Display formatted summary
            print(format_analysis_summary(mitigation_result, verbose=True))

            verdict = mitigation_result.get('verdict', 'unknown')
            if verdict == 'unsupported_platform':
                print("\n" + "=" * 70)
                print("NOTE: EXPLOIT FEASIBILITY REQUIRES LINUX — SKIPPED")
                print("=" * 70)
                print("\nContinuing scan without mitigation analysis...")

            elif verdict == 'unlikely':
                print("\n" + "=" * 70)
                print("NOTE: EXPLOITATION UNLIKELY WITH CURRENT MITIGATIONS")
                print("=" * 70)
                print("\nContinuing scan anyway (for vulnerability discovery)...")

            elif verdict == 'difficult':
                print("\n" + "=" * 70)
                print("NOTE: EXPLOITATION DIFFICULT - REVIEW CONSTRAINTS ABOVE")
                print("=" * 70)

            elif verdict == 'unknown':
                print("\n" + "=" * 70)
                print("NOTE: EXPLOITABILITY UNKNOWN - SEE THE WARNINGS ABOVE")
                print("=" * 70)
                print("\nRAPTOR could not read everything it needs from the binary. "
                      "Continuing scan...")

            else:
                print("\nMitigation check passed - exploitation may be feasible")

            logger.info("Mitigation analysis complete: %s", verdict)

        except ImportError:
            print("Mitigation analysis module not available")
        except Exception as e:  # noqa: BLE001
            print(f"⚠️  Mitigation check failed: {sanitise_for_terminal(str(e), max_len=300)}", file=sys.stderr)
            logger.error("Mitigation check error: %s", e)

    # ========================================================================
    # PRE-SCAN: Check target repo for malicious Claude Code settings
    # ========================================================================
    # Early loud warning only — the verdict is NOT threaded through the
    # phases. Scanning/analysis runs untrusted target code and LLM-driven
    # sessions that can write .claude/settings.json / .mcp.json mid-run,
    # so each CC dispatch site below re-invokes check_repo_claude_trust
    # immediately before dispatching (the scan cache is keyed on a
    # config-file fingerprint, so an unchanged repo re-checks for free).
    check_repo_claude_trust(str(original_repo_path))

    # ========================================================================
    # PHASE 1: CODE SCANNING (Semgrep + CodeQL)
    # ========================================================================
    print("\n" + "=" * 70)
    print("SCANNING")
    print("=" * 70)

    # Build inventory checklist (independent of scanning, available to all phases)
    try:
        _prepare_file_list(original_repo_path, out_dir)
    except Exception as e:  # noqa: BLE001
        logger.warning("Inventory build failed (continuing without metadata): %s", e)

    # ========================================================================
    # PRE-PASS: /understand --map (opt-in via --understand)
    # Creates a lifecycle-managed sibling /understand run (discoverable to the
    # bridge tier-2/3) AND enriches the agentic checklist with priority
    # markers. The analysis prompt surfaces those markers per finding, so
    # --understand pays off in this run too — not just in any later /validate.
    # ========================================================================
    # --gap-audit depends on a context map for sink/entry-point priority
    # ordering. Bridge-search first (co-located, project siblings,
    # global out/ with hash-freshness ranking) — only enable the
    # understand pre-pass when nothing usable exists, so projects that
    # already carry a map don't pay for a re-map.
    if args.gap_audit and not args.understand:
        _map_dir = None
        try:
            from core.orchestration.understand_bridge import (
                find_understand_output,
            )
            _map_dir, _ = find_understand_output(
                out_dir, str(original_repo_path),
            )
        except Exception:  # noqa: BLE001 — bridge miss = run the map
            logger.debug("--gap-audit map bridge-search failed", exc_info=True)
        if _map_dir is None:
            print("\n  --gap-audit: no /understand map found for this "
                  "target — enabling the understand pre-pass")
            args.understand = True

    prepass_result = None
    threat_model_phase: _ThreatModelSummary = {"enabled": bool(args.threat_model), "completed": False}
    # Serial pre-scan execution is required ONLY when --threat-model
    # consumes the context map before the scanners launch (the phase's
    # candidate SARIF joins all_sarif_files ahead of the scanner spawn).
    # Without --threat-model the map has no scanner consumer — its
    # readers are the checklist enrichment chain (reachability pre-pass,
    # Phase 3 prompts) and the post-analysis bridge — so the pre-pass
    # runs as a concurrent phase lane beside the scanners instead
    # (defined with the other lanes below, collected before the
    # reachability pre-pass that reads its priority upgrades).
    _understand_serial = bool(args.understand and args.threat_model)
    if _understand_serial:
        from core.orchestration import run_understand_prepass
        print("\n" + "=" * 70)
        print("UNDERSTAND PRE-PASS")
        print("=" * 70)
        prepass_result = run_understand_prepass(
            target=original_repo_path,
            agentic_out_dir=out_dir,
            max_cost_usd=helper_max_cost_usd,
            # Re-check at dispatch time — the pre-scan verdict may be stale.
            block_cc_dispatch=check_repo_claude_trust(str(original_repo_path)),
        )
        if prepass_result.ran:
            logger.info(
                "Pre-pass wrote %s in %s (checklist enriched: %s, took %.1fs)",
                prepass_result.context_map_path,
                prepass_result.understand_dir,
                prepass_result.checklist_enriched,
                prepass_result.duration_s,
            )
        else:
            logger.warning("Pre-pass skipped: %s", prepass_result.skipped_reason)

    if args.threat_model:
        try:
            threat_model_phase = _materialise_threat_model_phase(
                target=original_repo_path,
                out_dir=out_dir,
                prepass_result=prepass_result,
                refresh=args.threat_model_refresh,
                allow_stale=args.threat_model_use_stale,
            )
        except Exception as e:  # noqa: BLE001
            logger.error("Threat model phase failed: %s", e)
            threat_model_phase = {"enabled": True, "completed": False, "skipped_reason": str(e)}
        _print_threat_model_phase(threat_model_phase)

        if args.threat_model_only:
            report_file = out_dir / "raptor_agentic_report.json"
            final_report: _AgenticReport = {
                "repository": str(original_repo_path),
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "duration_seconds": time.time() - workflow_start,
                "phases": {
                    "threat_model": threat_model_phase,
                    "scanning": {"enabled": False, "skipped_reason": "--threat-model-only"},
                    "exploitability_validation": {"completed": False},
                    "autonomous_analysis": {"completed": False},
                },
                "outputs": {
                    "threat_model_json": threat_model_phase.get("threat_model_json"),
                    "threat_model_markdown": threat_model_phase.get("threat_model_markdown"),
                    "threat_model_report": threat_model_phase.get("threat_model_report"),
                    "threat_model_lint": threat_model_phase.get("threat_model_lint"),
                    "threat_model_drift": threat_model_phase.get("threat_model_drift"),
                    "threats": threat_model_phase.get("threats"),
                    "threat_model_summary": str(out_dir / "threat-model-summary.json") if threat_model_phase.get("completed") else None,
                    "threat_model_candidates": threat_model_phase.get("candidate_sarif"),
                    "context_map": threat_model_phase.get("context_map"),
                },
            }
            save_json(report_file, final_report)
            try:
                if threat_model_phase.get("completed"):
                    from core.run import complete_run
                    complete_run(out_dir, extra={
                        "findings_count": threat_model_phase.get("generated_candidates", 0),
                        "threat_model": threat_model_phase,
                        "duration_seconds": round(time.time() - workflow_start, 1),
                    })
                else:
                    from core.run import fail_run
                    fail_run(out_dir, threat_model_phase.get("skipped_reason") or "threat model phase did not complete")
            except Exception as e:  # noqa: BLE001
                logger.debug("Run metadata: %s", e)
            if _git_temp_dir and _git_temp_dir.exists():
                import shutil
                try:
                    shutil.rmtree(str(_git_temp_dir))
                except Exception as e:  # noqa: BLE001
                    logger.debug("Failed to clean temp git dir: %s", e)
            completed = threat_model_phase.get("completed", False)
            print(f"\nThreat model only {'complete' if completed else 'skipped'}.")
            print(f"   Report: {report_file}")
            return 0 if completed else 1

    # ========================================================================
    # PRE-PASS: reachability — always-on companion to /understand.
    # Marks dead-code functions priority=low in the agentic checklist using
    # core.analysis.reachability. Runs regardless of --understand because
    # the agentic LLM analysis prompt reads priority/priority_reason and
    # benefits from the dead-code signal even without context-map upgrades.
    # The returned inventory is threaded through to downstream consumers
    # (codeql analyzer, /validate post-pass) so they don't re-walk the tree.
    # EXECUTION moved to the concurrent phase lanes below: only the lane
    # body and its inputs are defined here — no scanner consumes the
    # pre-pass output, so it no longer blocks the scanner launch.
    # ========================================================================
    reachability_prepass_result = None
    scan_inventory = None
    from core.inventory import checklist_exists as _checklist_exists
    from core.inventory import read_checklist as _read_checklist
    if _checklist_exists(out_dir):
        # Accessor read (either on-disk form): unreadable/corrupt
        # input reads as {} → normalised to None below.
        scan_inventory = _read_checklist(out_dir) or None
    # Run-scoped Joern client: every in-process consumer (reachability
    # pre-pass, joern-scan lane, PHASE 1a serial/auto path) shares one
    # broker lease so the worker JVM + imported graph survive between
    # phases instead of being re-admitted per phase. Torn down at
    # process exit (atexit, registered on first boot).
    _run_joern = _RunJoernServer()

    def _try_cached_joern(target: Path, run_out_dir: Path):
        """Bind the run-scoped Joern client to this project's cached CPG.

        Returns None (no server) unless a cached CPG already exists —
        the prepass never pays a CPG build.
        """
        try:
            from packages.joern.prereqs import is_available
            if not is_available():
                return None
            project_dir = run_out_dir.parent
            if project_dir == run_out_dir:
                return None
            from packages.joern.runner import load_cached_cpg
            cpg = load_cached_cpg(target, project_dir)
            if cpg is None:
                return None
            # Checked contract: binding returns None on handled
            # failures — an unchecked call here handed the prepass a
            # CPG-less server that read as loaded (same class as the
            # audit-path fix in core/audit/joern_backend).
            srv = _run_joern.acquire(cpg)
            if srv is None:
                logger.warning(
                    "Joern cached-CPG import failed for prepass — "
                    "running without the joern reachability channel")
                return None
            logger.info("Joern server bound to cached CPG for prepass")
            return srv
        except Exception:
            logger.debug("Joern cached CPG not available for prepass",
                         exc_info=True)
            return None

    def _reachability_prepass_lane():
        """Lane body for the reachability pre-pass (print-free; logs only).

        Runs as a _BackgroundPhase beside the scanner children: no
        scanner consumes its output — the checklist marks are first
        read by the Phase 3 analysis child, and the checklist write
        rides update_checklist's flock (atomic read-modify-write
        against any concurrent writer in the run family). Collected
        before PHASE 1c, the next checklist WRITER in the pipeline.
        """
        from core.orchestration import run_reachability_prepass
        if _understand_bg is not None:
            # Map-before-demotion ordering (see the understand lane
            # comment). Waiting BEFORE the Joern boot keeps the JVM
            # from idling for the whole map run.
            _understand_bg.wait_completed()
        # Run-scoped client: no stop here — the lease stays open so
        # later phases (and same-graph child processes, via the
        # broker's digest-keyed worker sharing) reuse the warm worker.
        joern_srv = _try_cached_joern(original_repo_path, out_dir)
        return run_reachability_prepass(
            target=original_repo_path,
            agentic_out_dir=out_dir,
            allow_unreachable=getattr(args, "allow_unreachable", False),
            joern_server=joern_srv,
            inventory=scan_inventory,
        )

    all_sarif_files = []
    semgrep_metrics: dict = {}
    codeql_metrics: dict = {}
    threat_candidate_sarif = threat_model_phase.get("candidate_sarif")
    if threat_candidate_sarif and Path(threat_candidate_sarif).exists():
        all_sarif_files.append(Path(threat_candidate_sarif))
    import_sarif_files: list = getattr(args, "sarif", None) or []

    if args.also_scan and not import_sarif_files:
        logger.warning("--also-scan has no effect without --sarif; ignoring")

    # When --sarif is provided without --also-scan, skip RAPTOR's own
    # scanners entirely — the imported SARIF replaces the scan step.
    skip_scan = bool(import_sarif_files) and not args.also_scan

    # Launch scanners in parallel when both are enabled
    # --openant-only skips Semgrep/CodeQL entirely
    _openant_only = getattr(args, "openant_only", False)
    _openant_enabled = getattr(args, "openant", False) or _openant_only
    run_semgrep = not args.codeql_only and not skip_scan and not _openant_only
    run_codeql = (args.codeql or args.codeql_only) and not args.no_codeql and not skip_scan and not _openant_only

    # Defensive guard for the "no scanners enabled" case. OpenAnt
    # (--openant or --openant-only) IS an enabled scanner — the Phase
    # 1b semantic scan — so the guard fires only when truly nothing
    # will run: no SARIF import replacing the scan step, no OpenAnt
    # phase, and both pattern scanners disabled.
    if not skip_scan and not _openant_enabled and not (run_semgrep or run_codeql):
        print(
            "\n✗ Both Semgrep and CodeQL are disabled — nothing to scan.\n"
            "  Re-run without --codeql-only / --no-codeql, pass only one "
            "of those flags,\n"
            "  or enable the OpenAnt semantic scan (--openant / "
            "--openant-only).",
            file=sys.stderr,
        )
        return 2

    _set_aside_earlier_run(out_dir, import_sarif_files)

    semgrep_cmd = None
    codeql_cmd = None
    semgrep_proc = None
    codeql_proc = None
    semgrep_drain: _PipeDrainer
    codeql_drain: _PipeDrainer

    # Propagate sandbox CLI flags to the scanner subprocesses. Without
    # this, `python raptor.py agentic --audit` would set audit mode in
    # the agentic process but the actual sandbox-using subprocesses
    # (scanner.py, codeql/agent.py) would inherit nothing — audit signal
    # in the run dir would be empty even though --audit was requested.
    # Discovered by E2E against /tmp/vulns: the outer process logged
    # "audit engaged" but no sandbox-summary.json appeared in any
    # subprocess's run dir.
    sandbox_passthrough = []
    if getattr(args, "sandbox", None) is not None:
        sandbox_passthrough.extend(["--sandbox", args.sandbox])
    if getattr(args, "no_sandbox", False):
        sandbox_passthrough.append("--no-sandbox")
    if getattr(args, "audit", False):
        sandbox_passthrough.append("--audit")
    if getattr(args, "audit_verbose", False):
        sandbox_passthrough.append("--audit-verbose")
    # Worker-inherit invariant for the per-run floor consent: the
    # flag rides the worker COMMAND LINE (never an env var — targets
    # can then neither observe nor influence sandbox policy; the
    # project setting is re-read by each worker's own run-pin
    # bootstrap, and the legacy env var already has its
    # SAFE_ENV_ALLOWLIST + TARGET_ENV_STRIP_SET entries).
    if getattr(args, "sandbox_floor", None) is not None:
        sandbox_passthrough.extend(["--sandbox-floor", args.sandbox_floor])

    if run_semgrep:
        print("\n[*] Running Semgrep analysis...")
        semgrep_cmd = [
            "python3",
            str(script_root / "packages/static-analysis/scanner.py"),
            "--repo", str(repo_path),
            "--policy_groups", args.policy_groups,
            # Write into the run dir's scan/ subdir (mirrors codeql/) so the
            # scanner's coverage records (semgrep + cocci) are first-class run
            # artifacts the coverage store reads — no transient dir, no copy.
            "--out", str(out_dir / "scan"),
            *sandbox_passthrough,
        ]
        if not report_options.enabled:
            semgrep_cmd.append("--no-report")
        # Compiler-analyzer + expanded-semgrep channels ride the scanner
        # subprocess — forwarded verbatim (same pattern as --traced-build
        # on the codeql agent). --no wins over --on at the scanner too,
        # but resolve here so the child's argv reflects the decision.
        if args.compiler_scan and not args.no_compiler_scan:
            semgrep_cmd.append("--compiler-scan")
            if args.compiler_scan_max_seconds is not None:
                semgrep_cmd.extend(["--compiler-scan-max-seconds", str(args.compiler_scan_max_seconds)])
            if args.compiler_scan_max_tus is not None:
                semgrep_cmd.extend([
                    "--compiler-scan-max-tus",
                    str(args.compiler_scan_max_tus),
                ])
        if args.expanded_semgrep:
            semgrep_cmd.append("--expanded-semgrep")
        # Graduated synthesized rules are default-on at the scanner;
        # forward only the opt-out.
        if args.no_graduated_rules:
            semgrep_cmd.append("--no-graduated-rules")
        logger.debug("Running: Scanning code with Semgrep")
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        # ``semgrep_cmd`` is a list of RAPTOR-constructed argv;
        # env inherits from RAPTOR's own process (the operator's
        # env). PYTHONUSERBASE inheritance is intentional — see
        # F102 comment below.
        # F102: semgrep is typically installed via
        # ``pip install --user``; without PYTHONUSERBASE flowing
        # through, an operator with a non-default user-base sees
        # ``ModuleNotFoundError: No module named 'semgrep'`` here.
        # PYTHONUSERBASE remains stripped by default (it is a real
        # RCE vector via .pth files); the opt-in restores it only
        # for this scanner spawn.
        # preserve_proxy: the scanner fetches registry packs via
        # its own egress proxy, whose upstream autodetect reads
        # this child's env.
        scanner_env = RaptorConfig.get_safe_env(
            preserve_proxy=True, include_python_user_base=True,
        )
        scanner_env.update(RaptorConfig.operator_settings_env())
        # Orphan opt-in (core.run.parent_liveness): paired with the
        # start_new_session detachment below by contract — the scanner
        # leads its own group and must never outlive this process.
        # Our pid as the value lets the scanner detect a parent lost
        # inside the spawn window.
        scanner_env["RAPTOR_PARENT_WATCHDOG"] = str(os.getpid())
        # Disable-consent extension: the scanner child re-runs the
        # sandbox CLI gate on the forwarded flags with PIPE stdio and
        # a scrubbed env, so a disable THIS process already holds an
        # accepted consent for must ride along as a backed nonce or
        # the child refuses. No-op unless this process is in the
        # accepted-disable state (it can never create a grant).
        _export_disable_consent(scanner_env)
        semgrep_proc = subprocess.Popen(
            semgrep_cmd, stdin=subprocess.DEVNULL,  # See main-Popen comment.
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            bufsize=1,  # Line-buffered, see main-Popen comment.
            env=scanner_env,
            start_new_session=True,  # See main-Popen comment.
            # Parent-death signaling — see the main-Popen comment in
            # run_command_streaming (the guarded helper enforces the
            # main-thread constraint; the watchdog env above covers
            # the cases PDEATHSIG misses).
            preexec_fn=_parent_death_preexec(),
        )
        # Drain immediately — see _PipeDrainer: without concurrent
        # readers the sibling child deadlocks on a full pipe.
        semgrep_drain = _PipeDrainer(semgrep_proc)

    if run_codeql:
        print("\n[*] Running CodeQL analysis...")
        codeql_cmd = [
            "python3",
            str(script_root / "packages/codeql/agent.py"),
            "--repo", str(repo_path),
            "--out", str(out_dir / "codeql"),
            *sandbox_passthrough,
        ]
        if not report_options.enabled:
            codeql_cmd.append("--no-report")
        if args.languages:
            codeql_cmd.extend(["--languages", args.languages])
        if args.traced_build:
            codeql_cmd.append("--traced-build")
        if args.build_command:
            # SECURITY: build_command flows to `codeql database
            # create --command <cmd>`. CodeQL splits --command on
            # whitespace WITHOUT shell interpretation (no &&, ||,
            # ;, | etc.), then either runs the resulting argv
            # directly OR wraps it in a temp shell script when
            # the operator's command needs shell semantics
            # (handled in `database_manager._wrap_in_shell_script`
            # — see its docstring).
            #
            # Pre-fix this comment said "build_command is
            # shell-evaluated" without context. That's true for
            # the SHELL-WRAPPED path (database_manager wraps in
            # bash when `;`/`&&` are present) but NOT for the
            # default direct-argv path. The misleading absolute
            # made operators assume any shell-meta in
            # build_command was always live, which is true for
            # security purposes (the value MUST be operator-
            # supplied, never repo-derived) but the runtime
            # behaviour is more nuanced.
            #
            # Net: same security requirement (operator-supplied
            # only), but the comment now reflects reality:
            # CodeQL's own splitter is no-shell; only the
            # explicit shell-script wrap path runs under bash.
            codeql_cmd.extend(["--build-command", args.build_command])
        if args.extended:
            codeql_cmd.append("--extended")
        if args.codeql_cli:
            codeql_cmd.extend(["--codeql-cli", args.codeql_cli])
        # Taint-pack models-as-data augmentation: the tolerant read
        # of the wider flag-family member means enabling cross-file
        # taint as a whole also augments the CodeQL suites, without
        # an argparse dependency between the two flags.
        if (getattr(args, "taint_crossfile_mad", False)
                or getattr(args, "taint_crossfile", False)):
            codeql_cmd.append("--taint-crossfile-mad")
        logger.debug("Running: Scanning code with CodeQL")
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        # Explicit ``env=RaptorConfig.get_safe_env()`` — strips
        # DANGEROUS_ENV_VARS (LD_PRELOAD / DYLD_* / GCONV_PATH
        # etc.) per the env-allowlist convention. Semgrep's rule
        # can't infer that the helper is safety-strip-aware.
        # preserve_proxy: pack downloads inside the CodeQL agent
        # chain through an egress proxy fed from this child's env.
        codeql_env = RaptorConfig.get_safe_env(preserve_proxy=True)
        codeql_env.update(RaptorConfig.operator_settings_env())
        # Orphan opt-in — same contract as the scanner spawn above.
        codeql_env["RAPTOR_PARENT_WATCHDOG"] = str(os.getpid())
        # The later steps read the databases too, so they are removed here.
        from packages.codeql.run_copies import remove_at_exit
        remove_at_exit()
        # Disable-consent extension — same contract as the scanner
        # spawn above.
        _export_disable_consent(codeql_env)
        codeql_proc = subprocess.Popen(
            codeql_cmd, stdin=subprocess.DEVNULL,  # See main-Popen comment.
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            bufsize=1,  # Line-buffered, see main-Popen comment.
            env=codeql_env,
            start_new_session=True,  # See main-Popen comment.
            # Parent-death signaling — see run_command_streaming's
            # Popen (same guarded helper).
            preexec_fn=_parent_death_preexec(),
        )
        codeql_drain = _PipeDrainer(codeql_proc)

    # ---- Concurrent phase lanes ----
    # Phases with no data dependency on the pattern scanners start
    # here, beside the scanner children, and are consumed at each
    # phase's ORIGINAL position below (see _BackgroundPhase: lanes
    # compute silently; every print and failure classification stays
    # at the collection point, so output ordering and error surfaces
    # match the serial pipeline).
    #
    # Determinism gate: traced/commanded CodeQL extraction EXECUTES the
    # repo's build (the codeql agent opts a language into build-mode
    # extraction when traced-build consent or a build command is set),
    # and that build MUTATES the target tree while the codeql child
    # runs. The lanes read that same tree (Joern's CPG build, SCA's
    # manifest reads, OpenAnt's scan), so overlapping them with the
    # build lets them observe mid-build state — half-written manifests,
    # transient build artifacts — making their verdicts nondeterministic
    # run to run. The build actor already controls tree content, so
    # this is a consistency property, not a trust boundary; the lanes
    # defer to their original collection points (post-collection,
    # settled tree) whenever the run will execute a build.
    _overlap_scan_lanes = not (run_codeql and bool(
        args.traced_build or args.build_command))
    _scan_lanes: list[_BackgroundPhase] = []

    # Explicit --joern-scan lane: the explicit decision consumes no
    # CodeQL coverage (requested short-circuits the auto rule), so the
    # phase can overlap CodeQL collection instead of waiting for it.
    # The auto-enable path keeps the post-collection ordering in
    # PHASE 1a below — it reads the per-language coverage this run
    # achieved. Overlap is resource-gated: a second full-size JVM
    # beside CodeQL and Semgrep is refused on constrained tuning
    # profiles (joern_concurrency_gate), keeping the serial ordering.
    _joern_bg: _BackgroundPhase | None = None
    _joern_bg_decision = None
    if (getattr(args, "joern_scan", False) and not skip_scan
            and not _openant_only):
        try:
            from core.orchestration.joern_scan import (
                joern_concurrency_gate,
                joern_scan_decision,
                run_joern_scan_phase,
            )
            _joern_bg_decision = joern_scan_decision(
                requested=True,
                disabled=getattr(args, "no_joern_scan", False),
                skip_scan=skip_scan,
                openant_only=_openant_only,
                target_path=original_repo_path,
            )
            if _joern_bg_decision.run:
                if _overlap_scan_lanes:
                    _joern_allowed, _joern_gate_reason = (
                        joern_concurrency_gate(
                            codeql_running=bool(run_codeql)))
                else:
                    # Unlike SCA/OpenAnt there is no deferred lane
                    # here: the serial phase below re-decides from
                    # scratch and keeps its post-collection ordering.
                    _joern_allowed = False
                    _joern_gate_reason = (
                        "traced build mutates the target tree while"
                        " the scanners run")
                if _joern_allowed:
                    print("\n[*] Starting Joern CPG scan (concurrent"
                          " with the scanners)...")

                    def _joern_lane(
                        _target: Path = original_repo_path,
                        _out: Path = out_dir,
                    ):
                        return run_joern_scan_phase(
                            _target, _out,
                            joern_server=_run_joern.client())

                    _joern_bg = _BackgroundPhase("joern-scan", _joern_lane)
                    _scan_lanes.append(_joern_bg)
                else:
                    logger.info("joern scan overlap refused: %s",
                                _joern_gate_reason)
                    _joern_bg_decision = None
            else:
                # The serial phase below re-decides and reports the
                # skip with its normal surface.
                _joern_bg_decision = None
        except Exception:
            # Never lose the phase to a failed early start — the
            # serial phase below recomputes the decision from scratch.
            logger.debug("concurrent joern start failed; the serial"
                         " phase will run", exc_info=True)
            _joern_bg = None
            _joern_bg_decision = None

    # Mechanical SCA lane: SCA reads only the target tree and the
    # network vulnerability feeds and writes only <run>/sca — zero
    # data dependency on the scanners — so its sandboxed subprocess
    # overlaps them. Parsing, printing and failure accounting stay at
    # PHASE 1b below.
    _sca_bg: _BackgroundPhase | None = None
    sca_out = out_dir / "sca"
    try:
        from packages.sca.agent import _find_sca_agent, run_sca_subprocess
        sca_agent = _find_sca_agent()
    except ImportError:
        sca_agent = None
    run_mechanical_sca = _should_run_mechanical_sca(sca_agent, args.sca)
    if run_mechanical_sca and sca_agent is not None:
        if _overlap_scan_lanes:
            print("\n[*] Starting SCA (concurrent with the scanners)...")
        chosen = "none" if getattr(args, "no_sandbox", False) else getattr(args, "sandbox", None)
        if chosen and not SANDBOX_PROFILES[chosen]["use_landlock"]:
            print(f"[*] The dependency scan stays in its sandbox; --sandbox {chosen} "
                  "does not apply to it.")

        def _sca_lane(
            _agent: Path = sca_agent,
            _target: Path = original_repo_path,
            _out: Path = sca_out,
        ):
            # Route via sandbox egress proxy so SCA's HTTP calls are
            # hostname-allowlisted. The allowlist is SCA_ALLOWED_HOSTS
            # (vuln feeds + registries + archives). The sandbox options
            # of this run already apply to the launch; passed on, they
            # would open a second sandbox inside the first.
            return run_sca_subprocess(_agent, _target, _out)

        _sca_bg = _BackgroundPhase("sca", _sca_lane,
                                   overlap=_overlap_scan_lanes)
        _scan_lanes.append(_sca_bg)

    # OpenAnt lane: the LLM scan has no input dependency on
    # Semgrep/CodeQL — only its SARIF-dedup step consumes scan output
    # — so the scan subprocess overlaps the scanners. Dedup and all
    # result processing stay at PHASE 1b below, where the scan outputs
    # exist. Config build rides inside the lane so a not-configured
    # RuntimeError surfaces at collection with its original
    # classification.
    _openant_bg: _BackgroundPhase | None = None
    if _openant_enabled:
        if _overlap_scan_lanes:
            print("\n[*] Starting OpenAnt semantic scan (concurrent with"
                  " the scanners)...")

        def _openant_lane(
            _args=args,
            _root: Path = script_root,
            _target: Path = original_repo_path,
            _out: Path = out_dir,
        ):
            from packages.openant import get_config, run_openant_scan
            from packages.openant.config import OpenAntConfig

            if getattr(_args, "openant_core", None):
                _gate_prov = getattr(_args, "openant_gate_provenance", None)
                oa_config = OpenAntConfig(
                    core_path=Path(_args.openant_core),
                    gate_provenance=_gate_prov,
                    expect_clean_pinned=(
                        (_gate_prov or {}).get("consent")
                        == "clean-pinned"),
                )
            else:
                oa_config = get_config(raptor_dir=_root)
            oa_config.model = getattr(_args, "openant_model", "sonnet")
            oa_config.level = getattr(_args, "openant_level", "reachable")
            oa_config.gateway_budget_usd = getattr(
                _args, "openant_gateway_budget", None)
            oa_config.direct_credential_consent = bool(getattr(
                _args, "openant_expose_api_key_to_child", False))
            _oa_timeout = getattr(_args, "openant_timeout_seconds", None)
            if _oa_timeout is not None:
                oa_config.timeout_seconds = _oa_timeout
            oa_out = _out / "openant_scan"
            oa_out.mkdir(exist_ok=True)
            oa_result = run_openant_scan(
                repo_path=str(_target),
                out_dir=str(oa_out),
                config=oa_config,
            )
            return oa_config, oa_result

        _openant_bg = _BackgroundPhase("openant", _openant_lane,
                                       overlap=_overlap_scan_lanes)
        _scan_lanes.append(_openant_bg)

    # Understand pre-pass lane (opt-in via --understand, auto-enabled by
    # --gap-audit; serial-only when --threat-model consumes the map
    # pre-scan — that path already ran above). The claude -p map run
    # only READS the target tree and writes its own run dir plus
    # flock-guarded checklist priority upgrades, so it overlaps the
    # scanners under the same determinism gate as every other lane.
    # Ordering with the reachability pre-pass is load-bearing: the
    # dead-code demotion skips functions the map marked priority=high,
    # while the map's enrichment upgrades unconditionally — map first,
    # demotion second (the shipped serial order). The reachability lane
    # waits for this worker; when both are deferred, the collection
    # points below run them inline in the same order.
    _understand_bg: _BackgroundPhase | None = None
    if args.understand and not _understand_serial:
        if _overlap_scan_lanes:
            print("\n[*] Starting understand pre-pass (concurrent with "
                  "the scanners)...")

        def _understand_prepass_lane():
            """Lane body for the understand pre-pass (print-free; the
            dispatch logs via logger only). ``run_understand_prepass``
            never raises by contract; collection still guards —
            best-effort pre-pass, never breaks the base pipeline."""
            from core.orchestration import run_understand_prepass
            return run_understand_prepass(
                target=original_repo_path,
                agentic_out_dir=out_dir,
                max_cost_usd=helper_max_cost_usd,
                # Re-check at dispatch time — the pre-scan verdict may
                # be stale by the time the lane actually dispatches.
                block_cc_dispatch=check_repo_claude_trust(
                    str(original_repo_path)),
            )

        _understand_bg = _BackgroundPhase(
            "understand-prepass", _understand_prepass_lane,
            overlap=_overlap_scan_lanes)
        _scan_lanes.append(_understand_bg)

    # Reachability pre-pass lane (lane body defined with its inputs at
    # the PRE-PASS block above): always-on checklist enrichment with no
    # scanner consumer — collected before PHASE 1c below, the next
    # checklist writer in the pipeline. JVM pressure: with a cached CPG
    # the pre-pass boots its own Joern server, so overlap defers to the
    # lane's collection point (the shipped serial behavior) when the
    # explicit joern-scan lane already runs a JVM beside the scanners,
    # or when the tuning-driven concurrency gate says the host cannot
    # fund another JVM beside the scanner children. Any decision
    # failure also keeps serial ordering — always correct (same
    # doctrine as the joern-scan lane's gate).
    _prepass_overlap = _overlap_scan_lanes
    if _prepass_overlap and _joern_bg is not None:
        _prepass_overlap = False
        logger.info(
            "reachability prepass overlap refused: joern-scan lane "
            "already runs a JVM beside the scanners")
    elif _prepass_overlap:
        try:
            from packages.joern.prereqs import is_available as _joern_avail
            if _joern_avail():
                # A cached-CPG JVM boot is possible — same RAM gate as
                # the joern-scan lane. (When no cached CPG exists the
                # lane boots nothing and the gate was conservative;
                # probing the cache here would re-add the serial cost
                # this lane removes.)
                from core.orchestration.joern_scan import (
                    joern_concurrency_gate as _prepass_jvm_gate,
                )
                _pp_allowed, _pp_gate_reason = _prepass_jvm_gate(
                    codeql_running=bool(run_codeql))
                if not _pp_allowed:
                    _prepass_overlap = False
                    logger.info(
                        "reachability prepass overlap refused: %s",
                        _pp_gate_reason)
        except Exception:
            _prepass_overlap = False
            logger.debug(
                "reachability prepass overlap decision failed; "
                "keeping serial ordering", exc_info=True)
    _reachability_bg: _BackgroundPhase = _BackgroundPhase(
        "reachability-prepass", _reachability_prepass_lane,
        overlap=_prepass_overlap)
    _scan_lanes.append(_reachability_bg)

    # Cross-file taint lane (opt-in via --taint-crossfile): the engine
    # reads only the target tree, the checklist and the IRIS store —
    # its findings merge at the validation phase, never into
    # all_sarif_files — so the compute overlaps the scanners. Banner,
    # summary print and failure classification stay at PHASE 1c below.
    # Checklist ordering: the engine READS the checklist the
    # reachability pre-pass enriches, so the lane overlaps only when
    # the pre-pass lane does too, and waits for the pre-pass worker
    # before running — the shipped prepass-then-taint input ordering
    # holds on every path (both deferred lanes run serially at their
    # collection points, in the same order).
    _taint_bg: _BackgroundPhase | None = None
    if getattr(args, "taint_crossfile", False):
        _taint_overlap = _overlap_scan_lanes and _prepass_overlap
        if _taint_overlap:
            print("\n[*] Starting cross-file taint (concurrent with the"
                  " scanners)...")

        def _taint_lane(
            _target: Path = original_repo_path,
            _out: Path = out_dir,
        ):
            _reachability_bg.wait_completed()
            from core.taint.run import run_crossfile_taint
            return run_crossfile_taint(_target, _out)

        _taint_bg = _BackgroundPhase("taint-crossfile", _taint_lane,
                                     overlap=_taint_overlap)
        _scan_lanes.append(_taint_bg)

    # Deep SCA lane (opt-in via --sca): manifest parsing, OSV lookups,
    # LLM review and triage read only the target's manifests and the
    # network — no scanner input; findings merge at the validation
    # phase. The mechanical SCA lane above already overlaps; this moves
    # the expensive half (LLM reviews) off the critical path too.
    # Banner, completion summary and failure classification (including
    # the ImportError surface — imports ride the lane body) stay at the
    # deep-SCA PHASE 1b block below. The lane waits for the mechanical
    # SCA worker first: both phases pin the same disk cache, and the
    # shipped ordering never ran them concurrently. The in-process TTY
    # progress display is disabled when the lane overlaps (concurrent
    # cursor updates would garble the scanner children's progress
    # stream); a deferred lane keeps it — the shipped serial behavior.
    _sca_deep_bg: _BackgroundPhase | None = None
    if args.sca:
        if _overlap_scan_lanes:
            print("\n[*] Starting deep SCA (concurrent with the"
                  " scanners)...")

        def _sca_deep_lane(
            _target: Path = original_repo_path,
            _out: Path = out_dir,
            _overlapped: bool = _overlap_scan_lanes,
        ):
            if _sca_bg is not None:
                _sca_bg.wait_completed()
            from packages.sca.pipeline import RunOptions as ScaRunOptions
            from packages.sca.pipeline import run_sca
            sca_deep_out = _out / "sca_deep"
            sca_deep_out.mkdir(exist_ok=True)
            sca_options = ScaRunOptions(
                enable_llm_review=not args.skip_sca_review,
                enable_triage=not args.skip_sca_triage,
                enable_progress=not _overlapped,
            )
            result = run_sca(
                target=_target,
                output_dir=sca_deep_out,
                options=sca_options,
            )
            return result, sca_deep_out

        _sca_deep_bg = _BackgroundPhase("sca-deep", _sca_deep_lane,
                                        overlap=_overlap_scan_lanes)
        _scan_lanes.append(_sca_deep_bg)

    # ---- Collect Semgrep results ----
    semgrep_problem = ""  # one sentence if this run has no Semgrep results
    semgrep_next = ""
    semgrep_marks: dict[str, dict] = {}  # for the run record
    raise_limit = "Raise --phase-timeout (0 means no limit) and run the command again."
    if semgrep_proc:
        try:
            # ``args.phase_timeout`` 0 → ``None`` = unbounded (operator
            # opt-in for kernel-scale targets via ``--phase-timeout 0``).
            _semgrep_stdout, _semgrep_stderr = semgrep_drain.collect(
                timeout=(args.phase_timeout or None)
            )
            rc = semgrep_proc.returncode
        except subprocess.TimeoutExpired:
            # Group kill — see _kill_process_tree: the scanner's own
            # subprocesses must not survive the phase timeout.
            _kill_process_tree(semgrep_proc)
            # Bound the post-kill drain — pre-fix bare
            # ``communicate()`` had no timeout and could wedge on a
            # child stuck in uninterruptible IO inside the sandbox.
            # 30s is generous for a kill-9'd process to release its
            # FDs; on TimeoutExpired here we abandon the streams
            # (FDs leaked, but the kill has already been sent).
            try:
                semgrep_drain.collect(timeout=30)
            except subprocess.TimeoutExpired:
                logger.warning(
                    "Semgrep child did not drain after kill; "
                    "abandoning communicate (FDs may leak)"
                )
            rc = None  # the time limit
            semgrep_problem = (f"Semgrep did not finish: it was stopped after {args.phase_timeout} s "
                               f"(--phase-timeout). {_SEMGREP_LOST}")
            semgrep_next = raise_limit
            print(
                f"✗ Semgrep scan timed out ({args.phase_timeout}s)",
                file=sys.stderr,
            )
            logger.error("Semgrep scan timed out")
            # Surface the timeout in the agentic-run summary even when
            # CodeQL also runs. Pre-fix the `if not run_codeql:
            # sys.exit(1)` asymmetry made the timeout LOUDLY fail
            # Semgrep-only runs but SILENTLY continue mixed runs —
            # operator scrolling past the error mid-run could miss
            # it and ship a "scan complete" report that was actually
            # missing all Semgrep findings. Write a marker file so
            # downstream consumers (project merge, /project status,
            # final summary) see an unambiguous "Semgrep timed out"
            # signal instead of just absent semgrep_*.json files
            # (which look indistinguishable from "scan was disabled").
            semgrep_marks["semgrep_timeout"] = {"timed_out_at_seconds": args.phase_timeout, "stage": "semgrep"}
            try:
                from core.json import save_json as _save_json
                _save_json(out_dir / ".semgrep_timeout", semgrep_marks["semgrep_timeout"])
            except Exception as e:  # noqa: BLE001
                logger.warning("failed to write semgrep timeout marker: %s", e)
            if not run_codeql:
                _join_scan_lanes(_scan_lanes)
                _fail_run_and_exit(
                    out_dir,
                    f"Semgrep scan timed out ({args.phase_timeout}s)",
                )

        if rc == SANDBOX_ENGAGE_EXIT_CODE:
            # The semgrep subprocess reported the sandbox could not engage
            # (it already printed the actionable message). Abort the whole
            # run loud — never fall through into LLM analysis on a silent
            # "0 findings". Kill the sibling codeql child first.
            if codeql_proc and codeql_proc.poll() is None:
                _kill_process_tree(codeql_proc)
                try:
                    codeql_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            _join_scan_lanes(_scan_lanes)
            msg = (
                "the semgrep scan subprocess reported the sandbox could not "
                f"engage (exit {SANDBOX_ENGAGE_EXIT_CODE}); see its output above"
            )
            raise SandboxSetupError(
                msg,
                "its message names what to do. "
                "RAPTOR will not silently downgrade.",
            )

        if rc == 0:
            # The scanner now writes into the run dir's scan/ subdir (--out
            # above), so its outputs — combined.sarif, scan_metrics.json, and
            # the coverage records — are first-class run artifacts. No transient
            # dir to discover, no copy.
            actual_scan_dir = out_dir / "scan"
            logger.debug("Semgrep output in run dir: %s", actual_scan_dir)

            semgrep_metrics, semgrep_sarifs, semgrep_problem = _semgrep_results(actual_scan_dir)
            all_sarif_files.extend(semgrep_sarifs)
            if not semgrep_problem:
                from core.reporting.scan_coverage import render_scan_execution
                print("\nSemgrep scan results:")
                execution_summary = render_scan_execution(semgrep_metrics)
                if execution_summary:
                    print(f"  - {execution_summary}")
                print(f"  - Files scanned: {semgrep_metrics.get('total_files_scanned', 0)}")
                print(f"  - Findings: {semgrep_metrics.get('total_findings', 0)}")
                print(f"  - Critical: {semgrep_metrics.get('findings_by_severity', {}).get('error', 0)}")
                print(f"  - Warnings: {semgrep_metrics.get('findings_by_severity', {}).get('warning', 0)}")
        elif rc is not None:  # the time limit is already reported
            semgrep_problem, semgrep_next = _semgrep_failure(
                rc, _semgrep_stderr, out_dir / "scan" / "scan_metrics.json")

        if semgrep_problem and rc is not None:
            print(f"✗ {semgrep_problem}", file=sys.stderr)
            if semgrep_next and semgrep_next != SEE_ABOVE:
                print(f"  {semgrep_next}", file=sys.stderr)
            # Durable marker, mirroring .semgrep_timeout above: with
            # CodeQL also running the pipeline continues and the run
            # completes, so this one stderr line is the only trace —
            # and absent semgrep_*.json files look indistinguishable
            # from "scan was disabled". Record WHY the Semgrep
            # findings are missing; the completion path surfaces the
            # marker in the run summary and metadata.
            semgrep_marks["semgrep_failed"] = {"exit_code": rc, "stage": "semgrep", "reason": semgrep_problem}
            try:
                from core.json import save_json as _save_json
                _save_json(out_dir / ".semgrep_failed", semgrep_marks["semgrep_failed"])
            except Exception as e:  # noqa: BLE001
                logger.warning("failed to write semgrep failure marker: %s", e)
            if not run_codeql:
                _join_scan_lanes(_scan_lanes)
                _fail_run_and_exit(out_dir, " ".join(filter(None, [semgrep_problem, semgrep_next])))

    # ---- Collect CodeQL results ----
    codeql_reason = codeql_next = ""
    codeql_sarifs: list[Path] = []
    if codeql_proc:
        codeql_stderr = ""
        try:
            _codeql_stdout, codeql_stderr = codeql_drain.collect(
                timeout=(args.phase_timeout or None)
            )
            rc = codeql_proc.returncode
        except subprocess.TimeoutExpired:
            # Group kill — see _kill_process_tree.
            _kill_process_tree(codeql_proc)
            # See Semgrep post-kill drain above for the rationale.
            try:
                codeql_drain.collect(timeout=30)
            except subprocess.TimeoutExpired:
                logger.warning(
                    "CodeQL child did not drain after kill; "
                    "abandoning communicate (FDs may leak)"
                )
            rc = None  # the time limit
            print(
                f"✗ CodeQL scan timed out ({args.phase_timeout}s)",
                file=sys.stderr,
            )
            logger.error("CodeQL scan timed out")

        if rc == SANDBOX_ENGAGE_EXIT_CODE:
            # CodeQL subprocess reported the sandbox could not engage —
            # abort loud rather than continuing with partial findings.
            _print_codeql_stderr_tail(codeql_stderr)
            _join_scan_lanes(_scan_lanes)
            msg = (
                "the codeql scan subprocess reported the sandbox could not "
                f"engage (exit {SANDBOX_ENGAGE_EXIT_CODE}); see its output above"
            )
            raise SandboxSetupError(
                msg,
                "its message names what to do. "
                "RAPTOR will not silently downgrade.",
            )

        codeql_report = load_json(out_dir / "codeql" / "codeql_report.json") if rc else None
        if isinstance(codeql_report, dict) and codeql_report.get("execution_status") == NOT_APPLICABLE:
            codeql_metrics = codeql_report
            print(f"\nCodeQL: {NO_CODEQL_LANGUAGE}.")
            if args.codeql_only:
                _join_scan_lanes(_scan_lanes)
                _fail_run_and_exit(out_dir, f"CodeQL: {NO_CODEQL_LANGUAGE}, and --codeql-only allows no other scanner.")
        elif rc != 0:
            if rc is None:
                codeql_reason = f"it was stopped after {args.phase_timeout} s (--phase-timeout)"
                codeql_next = raise_limit
            else:
                codeql_reason, codeql_next = codeql_failure(codeql_report, rc, codeql_stderr)
            if all_sarif_files:
                print("⚠️  CodeQL scan failed — continuing with existing findings", file=sys.stderr)
            else:
                print("⚠️  CodeQL scan failed — no findings from any scanner", file=sys.stderr)
            # Surface the captured stderr so the operator can see WHY codeql
            # exited non-zero. Pre-fix the agentic wrapper threw away
            # codeql_stderr and only logged "rc={rc}", leaving the operator
            # to spelunk through out/codeql_*/ to find the actual reason
            # (often empty on early failure — language detector returns
            # before writing any report).
            _print_codeql_stderr_tail(codeql_stderr)
            logger.warning("CodeQL scan failed - rc=%s", rc)
            if args.codeql_only:
                print("✗ CodeQL-only mode failed", file=sys.stderr)
                _join_scan_lanes(_scan_lanes)
                _fail_run_and_exit(out_dir, " ".join([
                    f"CodeQL failed: {codeql_reason.rstrip('.')}.", codeql_next]).rstrip())
        else:
            codeql_metrics, codeql_sarifs = _load_codeql_results(out_dir / "codeql", codeql_stderr)
            all_sarif_files.extend(codeql_sarifs)
            if not codeql_metrics:
                codeql_reason = "its record codeql_report.json is missing or cannot be read"
            elif not codeql_sarifs:
                codeql_reason = _codeql_missing(codeql_metrics)
    _note_unscanned(semgrep_metrics, codeql_metrics, codeql_sarifs, out_dir, Path(repo_path))

    # ========================================================================
    # PHASE 1a: JOERN CPG SCAN (taint sweep + structural C/C++ queries)
    # ========================================================================
    # Runs after CodeQL collection so the auto-enable rule can read the
    # actual per-language coverage this run achieved, and before the
    # source_scan_empty computation so Joern findings count as scan
    # results. Never fatal: a degraded phase warns and the run
    # continues on the other scanners' findings.
    joern_scan_metrics: dict = {}
    joern_findings_count = 0
    try:
        from core.orchestration.joern_scan import (
            joern_scan_decision,
            run_joern_scan_phase,
        )
        if _joern_bg is not None and _joern_bg_decision is not None:
            # Explicit-request lane already running (started beside
            # the scanners above) — its decision consumed no CodeQL
            # coverage, so the early and late decisions are identical.
            _joern_decision = _joern_bg_decision
        else:
            # Coverage means an ANALYSIS completed, not that CodeQL merely
            # detected the language: on a mixed repo whose cpp database
            # build fails (the unbuildable-target case this phase exists
            # for) the run still exits 0 with "cpp" in languages_detected.
            _codeql_analyses = codeql_metrics.get("analyses_completed") or {}
            _codeql_covered = frozenset(
                lang for lang, analysis in _codeql_analyses.items()
                if isinstance(analysis, dict) and analysis.get("success"))
            _joern_decision = joern_scan_decision(
                requested=getattr(args, "joern_scan", False),
                disabled=getattr(args, "no_joern_scan", False),
                skip_scan=skip_scan,
                openant_only=_openant_only,
                target_path=original_repo_path,
                codeql_covered_languages=_codeql_covered,
            )
        # Decision reasons are module-authored constants, but every
        # value this writer prints goes through the terminal chokepoint.
        _joern_reason = sanitise_for_terminal(_joern_decision.reason,
                                              max_len=300)
        if _joern_decision.run:
            if _joern_bg is not None:
                print(f"\n[*] Collecting Joern CPG scan ({_joern_reason})...")
                joern_outcome = _joern_bg.result()
            else:
                print(f"\n[*] Running Joern CPG scan ({_joern_reason})...")
                # The run-scoped client may still be serving an
                # overlapped reachability pre-pass; a rebind here would
                # cut its queries mid-flight. The join is bounded by
                # the pre-pass itself (started at scanner launch,
                # normally long done by this post-collection point); a
                # deferred pre-pass runs later on this thread — no-op.
                _reachability_bg.wait_completed()
                joern_outcome = run_joern_scan_phase(
                    original_repo_path, out_dir,
                    joern_server=_run_joern.client())
            joern_scan_metrics = joern_outcome.metrics()
            joern_findings_count = joern_outcome.finding_count
            if joern_outcome.sarif_path is not None:
                all_sarif_files.append(joern_outcome.sarif_path)
            if joern_outcome.errors:
                # Error text can quote scanned-repo code / Scala
                # exception payloads — render inert before the terminal.
                print("⚠️  Joern scan degraded: "
                      f"{sanitise_for_terminal('; '.join(joern_outcome.errors), max_len=300)}",
                      file=sys.stderr)
            _joern_mark = ("⚠️  Joern scan completed degraded"
                           if joern_outcome.degraded
                           else "✓ Joern scan complete")
            print(f"{_joern_mark}: {joern_outcome.finding_count} findings "
                  f"({joern_outcome.taint_flow_count} taint flows, "
                  f"{joern_outcome.structural_hit_count} structural hits, "
                  f"{joern_outcome.elapsed_s:.1f}s)")
        else:
            if _joern_decision.requested:
                # An explicitly requested phase that cannot run is an
                # operator-visible condition, not a debug line.
                print(f"⚠️  Joern scan skipped: {_joern_reason}",
                      file=sys.stderr)
            logger.debug("joern scan skipped: %s", _joern_decision.reason)
    except Exception:
        logger.warning("Joern scan phase failed; continuing without it",
                       exc_info=True)
        joern_scan_metrics = {
            **joern_scan_metrics, "degraded": True,
            "errors": [*(joern_scan_metrics.get("errors") or []),
                       "the scan phase failed; see the log"]}
        print("⚠️  Joern scan phase failed — continuing without it",
              file=sys.stderr)

    # Check if we have any findings from source-code scanners.
    # SCA may still contribute findings even when Semgrep/CodeQL found nothing,
    # so we don't exit here — we proceed to the SCA phase first.
    source_scan_empty = not all_sarif_files

    # ========================================================================
    # PHASE 1b: SOFTWARE COMPOSITION ANALYSIS
    # ========================================================================
    # Agent discovery and the mechanical-run decision happened at the
    # lane-launch site above (run_mechanical_sca / sca_agent / sca_out /
    # _sca_bg); this block is the collection point.
    sca_metrics = {}
    sca_problem = ""
    if sca_agent and not run_mechanical_sca:
        # Deferred: the opt-in deep SCA phase (PHASE 1b below) analyses
        # the same dependency set with LLM review + triage. Running the
        # mechanical subprocess phase too would double-produce and
        # double-count dependency findings.
        sca_findings_count = 0
        logger.info("--sca set — deferring dependency analysis to the deep SCA phase")
    elif run_mechanical_sca and _sca_bg is not None:
        print("\n" + "=" * 70)
        print("SOFTWARE COMPOSITION ANALYSIS")
        print("=" * 70)
        print("\n[*] Collecting SCA (dependencies, supply chain, reachability)...")
        try:
            # The sandboxed subprocess ran concurrently with the
            # scanners (_sca_bg lane above); a lane exception re-raises
            # here so the failure surface below is unchanged.
            rc, sca_stdout, sca_stderr = _sca_bg.result()
            safe_stderr = ""
            if sca_stderr:
                safe_stderr = _persist_redacted_sca_stderr(
                    sca_stderr, sca_out,
                )
            if rc == 0:
                sca_sarif = sca_out / "findings.sarif"
                # Parse the one-line JSON summary from stdout
                import json as _json
                for line in reversed(sca_stdout.strip().splitlines()):
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            sca_metrics = _json.loads(line)
                        except Exception as e:  # noqa: BLE001
                            logger.warning("failed to parse SCA metrics from %s: %s", sca_out, e)
                        break
            sca_problem = _sca_problem(rc, sca_metrics, safe_stderr)
            if not sca_problem:
                sca_findings_count = sca_metrics.get("vuln_findings", 0) + \
                                     sca_metrics.get("supply_chain_findings", 0)
                # Only register the SARIF when it carries findings —
                # an empty SARIF must not suppress the sole-scanner
                # hard-failure gate downstream.
                if sca_sarif.exists() and sca_findings_count:
                    all_sarif_files.append(sca_sarif)
                print("\n✓ SCA complete:")
                print(f"  - Dependencies: {sca_metrics.get('deps_analysed', 0)}")
                print(f"  - Vulnerability findings: {sca_metrics.get('vuln_findings', 0)}")
                print(f"  - Supply chain findings: {sca_metrics.get('supply_chain_findings', 0)}")
                print(f"  - Hygiene findings: {sca_metrics.get('hygiene_findings', 0)}")

                # SAGE: store SCA vulnerability findings for cross-run learning
                try:
                    from core.sage.hooks import store_sca_outcomes
                    sca_findings_path = sca_out / "findings.json"
                    if sca_findings_path.exists():
                        # Bounded loader: the findings file sits in a
                        # run directory whose write grant sandboxed
                        # code holds — never slurp it unbounded.
                        sca_data = load_json(sca_findings_path)
                        sca_sage_outcomes = []
                        for row in (sca_data if isinstance(sca_data, list) else []):
                            sca_info = row.get("sca") or {}
                            if not sca_info.get("name"):
                                continue
                            cve_ids = []
                            if row.get("cve_id"):
                                cve_ids.append(row["cve_id"])
                            sca_sage_outcomes.append({
                                "package_name": sca_info["name"],
                                "ecosystem": sca_info.get("ecosystem", ""),
                                "version": sca_info.get("installed_version", ""),
                                "kind": "vuln",
                                "verdict": "vulnerable",
                                "severity": row.get("severity", ""),
                                "cve_ids": cve_ids,
                                "detail": row.get("message", "")[:200],
                            })
                        if sca_sage_outcomes:
                            stored = store_sca_outcomes(
                                repo_path=str(original_repo_path),
                                outcomes=sca_sage_outcomes[:30],
                            )
                            if stored:
                                print(f"📚 SAGE: Stored {stored} SCA outcomes")
                except Exception:
                    logger.debug("SAGE SCA store skipped", exc_info=True)
            else:
                logger.warning("SCA failed (rc=%d) — continuing without dep findings", rc)
                sca_findings_count = 0
        except (Exception, SandboxSetupError) as e:  # noqa: BLE001
            sca_problem = _sca_refusal(e)
            logger.warning("SCA failed — continuing without dep findings: %s", e)
            sca_findings_count = 0
        if sca_problem:
            _print_sca_failure(sca_problem)
    else:
        sca_findings_count = 0
        if not source_scan_empty:
            logger.info("raptor-sca not installed — skipping SCA phase")

    # ========================================================================
    # PHASE 1b: OPENANT SEMANTIC SCAN (opt-in via --openant / --openant-only)
    # ========================================================================
    openant_findings = []
    openant_findings_count = 0
    openant_metrics = {}
    # Set when the OpenAnt scan was attempted and hard-failed (timeout,
    # launch failure, exit >= 2, missing output) — distinct from a
    # not-configured skip. Consulted at the no-results gates below so a
    # run whose only possible finding source was OpenAnt cannot end as
    # if the target scanned clean.
    openant_hard_error = ""
    if _openant_enabled and _openant_bg is not None:
        try:
            from packages.openant import (
                deduplicate_with_sarif,
                translate_pipeline_output,
                unit_span_index,
            )

            # The scan subprocess ran concurrently with the scanners
            # (_openant_lane above — config build included, so a
            # not-configured RuntimeError re-raises HERE, before the
            # banner, keeping its original pre-banner surface). Only
            # the SARIF-dedup below consumes scan output.
            oa_out = out_dir / "openant_scan"
            oa_config, oa_result = _openant_bg.result()

            print("\n" + "=" * 70)
            print("OPENANT SEMANTIC SCAN")
            print("=" * 70)
            # Provenance travels to THIS run's report too — the
            # standalone workflow already records it, and dropping it
            # here left /agentic output with no record of which
            # OpenAnt core produced the findings.
            openant_metrics["core_provenance"] = (
                oa_result.get("core_provenance") or {}
            )

            if oa_result.get("skipped"):
                # The error text can quote the subprocess's stderr
                # (target-influenced) — escape before the terminal.
                _oa_err = sanitise_for_terminal(
                    str(oa_result.get("error") or "unknown"), max_len=600)
                # The failure is PERSISTED, not just printed: a hard
                # failure beside a successful Semgrep/CodeQL scan let
                # the run complete with scan_metrics.openant carrying
                # only core_provenance — post-run consumers could not
                # distinguish "OpenAnt failed" from "found nothing".
                openant_metrics["error"] = _oa_err
                if oa_result.get("hard_error"):
                    openant_hard_error = _oa_err
                    openant_metrics["hard_error"] = True
                    print(f"✗ OpenAnt scan failed: {_oa_err}", file=sys.stderr)
                    # Coverage overlay, best-effort even on the failed
                    # scan: units analysed BEFORE the failure are paid
                    # work sitting in the scan artifacts (a truncated
                    # results.json, or the per-unit checkpoints — the
                    # fallback lane's shipped consumer). A projection
                    # failure never changes how this phase already
                    # failed.
                    try:
                        from packages.openant.coverage import (
                            project_scan_coverage,
                        )
                        _overlay = project_scan_coverage(
                            out_dir, oa_out, level=oa_config.level,
                            repo_path=original_repo_path)
                        if _overlay:
                            print(f"  {_overlay} (partial scan)")
                    except Exception as _cov_exc:  # noqa: BLE001 — overlay is additive; the failure outcome stands
                        print(f"⚠️  OpenAnt coverage overlay failed: "
                              f"{sanitise_for_terminal(str(_cov_exc), max_len=300)}",
                              file=sys.stderr)
                else:
                    # stderr like its hard-error twin and every other
                    # degrade lane — a piped stdout consumer must not
                    # swallow the skip notice.
                    print(f"⚠️  OpenAnt unavailable: {_oa_err}",
                          file=sys.stderr)
            else:
                # Unit spans from the scan's own dataset.json give the
                # translated findings approximate line ranges, so the
                # SARIF dedup below collapses only genuinely
                # overlapping same-file same-CWE pairs.
                raw = translate_pipeline_output(
                    oa_result.get("pipeline_output") or {},
                    span_index=unit_span_index(oa_out),
                )
                # Checkpoint-verdict recovery: hint-tier candidates for
                # unit verdicts the scanner's own report dropped
                # (caller/callee dedup — see packages/openant/recovery).
                # They join the SARIF dedup like any OpenAnt finding
                # (a SARIF record covering the same file+CWE makes the
                # recovered candidate redundant) but are counted
                # separately everywhere — never blended into the
                # scanner-stood-behind findings count.
                from packages.openant import (
                    RECOVERED_TIER,
                    recover_dropped_verdicts,
                )
                raw += recover_dropped_verdicts(
                    oa_out, oa_result.get("pipeline_output") or {})
                if raw and not _openant_only and all_sarif_files:
                    # Cached: the prep subprocess parses the same corpus
                    # later — whichever side parses first publishes the
                    # findings sidecar and the other side reuses it.
                    from core.sarif.parser import parse_sarif_findings_cached
                    sarif_flist = []
                    for sf in all_sarif_files:
                        sarif_flist.extend(parse_sarif_findings_cached(str(sf)))
                    merged, dropped = deduplicate_with_sarif(
                        raw, sarif_flist, repo_path=original_repo_path)
                    openant_findings = [f for f in merged if f.get("tool") == "openant"]
                    if dropped:
                        print(f"  Deduped {dropped} OpenAnt finding(s) already in SARIF")
                else:
                    openant_findings = raw
                openant_findings_count = len(openant_findings)
                save_json(out_dir / "openant_findings.json", openant_findings)
                _oa_recovered = sum(
                    1 for f in openant_findings
                    if (f.get("metadata") or {}).get("provenance_tier")
                    == RECOVERED_TIER)
                if _oa_recovered:
                    print(f"✓ OpenAnt: "
                          f"{openant_findings_count - _oa_recovered} unique "
                          f"finding(s) + {_oa_recovered} recovered "
                          f"checkpoint verdict(s)")
                else:
                    print(f"✓ OpenAnt: {openant_findings_count} unique finding(s)")
                openant_metrics.update({
                    # Scanner-stood-behind findings ONLY — recovered
                    # checkpoint verdicts ride their own present-only
                    # key below (never blended; the artifact total is
                    # the sum of the two).
                    "total_findings": openant_findings_count - _oa_recovered,
                    # The row count of openant_findings.json as written
                    # for this run (scanner findings + recovered
                    # verdicts, post-dedup) — for consumers reconciling
                    # the metrics against the artifact file.
                    "artifact_findings_total": openant_findings_count,
                    "model": oa_config.model,
                    "level": oa_config.level,
                    # Present-only: zero recovered adds no key (no noise
                    # on healthy runs).
                    **({"recovered_checkpoint_verdicts": _oa_recovered}
                       if _oa_recovered else {}),
                })
                token_usage = oa_result.get("token_usage") or {}
                if token_usage:
                    openant_metrics["token_usage"] = token_usage

                # Coverage: register files OpenAnt analysed.
                # The PostToolUse Read hook can't see subprocess reads,
                # so extract file paths from pipeline_output findings
                # and append to the run's .reads-manifest.
                try:
                    resolved = _openant_coverage_paths(
                        oa_result.get("pipeline_output") or {},
                        original_repo_path,
                    )
                    if resolved:
                        manifest = out_dir / ".reads-manifest"
                        with open(manifest, "a", encoding="utf-8") as mf:
                            mf.write("\n".join(resolved) + "\n")
                        logger.debug(
                            "Coverage: registered %d OpenAnt-analysed files",
                            len(resolved),
                        )
                except Exception:
                    logger.debug("Coverage tracking for OpenAnt failed", exc_info=True)

                # Coverage overlay (best-effort): project the scan's
                # analyzed UNITS into a scanner-grade coverage record
                # (coverage-openant.json; packages/openant/coverage.py)
                # — function-precise, unlike the finding-file manifest
                # append above, and the source of the --scanners /
                # residual views. Fail-open by contract: a projection
                # failure prints loudly and never fails the phase.
                try:
                    from packages.openant.coverage import (
                        project_scan_coverage,
                    )
                    _overlay = project_scan_coverage(
                        out_dir, oa_out, level=oa_config.level,
                        repo_path=original_repo_path)
                    if _overlay:
                        # Count-only summary (nothing artifact-derived).
                        print(f"  {_overlay}")
                except Exception as _cov_exc:  # noqa: BLE001 — overlay is additive; the scan result stands
                    print(f"⚠️  OpenAnt coverage overlay failed (scan "
                          f"results unaffected): "
                          f"{sanitise_for_terminal(str(_cov_exc), max_len=300)}",
                          file=sys.stderr)
                    logger.debug("OpenAnt coverage overlay failed",
                                 exc_info=True)
        except RuntimeError as e:
            openant_metrics["error"] = f"not configured: {e}"
            logger.warning("OpenAnt not configured (continuing without it): %s", e)
        except Exception as e:
            # In-process failure AFTER the subprocess (translate,
            # dedup, save): this is a hard failure of the OpenAnt
            # phase — record it and set openant_hard_error so a
            # sole-scanner run fails with the REAL reason at the gate
            # below, not "no SARIF files generated from scanning".
            openant_hard_error = sanitise_for_terminal(str(e), max_len=600)
            openant_metrics["error"] = openant_hard_error
            openant_metrics["hard_error"] = True
            logger.warning("OpenAnt scan failed (continuing): %s", e)

    # ---- Collect the understand pre-pass lane ----
    # Before the reachability collection: a deferred understand lane
    # runs inline HERE, so the deferred reachability lane right below
    # still executes after it — the map-before-demotion order holds on
    # the all-deferred path too. ``prepass_result`` feeds the end-of-run
    # cost join and the summary; downstream map readers (gap-audit,
    # /validate bridge) rediscover the run dir from disk.
    if _understand_bg is not None:
        try:
            prepass_result = _understand_bg.result()
            if prepass_result.ran:
                logger.info(
                    "Pre-pass wrote %s in %s (checklist enriched: %s, "
                    "took %.1fs)",
                    prepass_result.context_map_path,
                    prepass_result.understand_dir,
                    prepass_result.checklist_enriched,
                    prepass_result.duration_s,
                )
            else:
                logger.warning("Pre-pass skipped: %s",
                               prepass_result.skipped_reason)
        except Exception:
            prepass_result = None
            logger.warning(
                "Understand pre-pass failed; continuing without it",
                exc_info=True,
            )

    # ---- Collect the reachability pre-pass lane ----
    # Latest safe point: the marks' first reader is the Phase 3
    # analysis child, and the next checklist WRITER is the cross-file
    # taint phase directly below — collecting here keeps the shipped
    # writer ordering (prepass marks land before taint's). A deferred
    # lane runs inline here; failure surface matches the original
    # serial block verbatim.
    try:
        reachability_prepass_result = _reachability_bg.result()
        if reachability_prepass_result.ran:
            logger.info(
                "Reachability pre-pass marked "
                "%s dead-code "
                "function(s) priority=low "
                "(took %.1fs)",
                reachability_prepass_result.marked_count,
                reachability_prepass_result.duration_s,
            )
        else:
            logger.debug(
                "Reachability pre-pass skipped: %s",
                reachability_prepass_result.skipped_reason,
            )
    except Exception:
        reachability_prepass_result = None
        logger.warning(
            "Reachability pre-pass failed; continuing without it",
            exc_info=True,
        )

    # ========================================================================
    # PHASE 1c: CROSS-FILE TAINT (opt-in via --taint-crossfile)
    # ========================================================================
    # Post-scan producer: findings merge into the validation phase's
    # findings set AFTER the scanner SARIF conversion (the OpenAnt
    # channel) — the engine writes nothing into all_sarif_files, so
    # scanner-side postpasses never see its cross-file paths in their
    # input set.
    taint_findings_count = 0
    taint_metrics = {}
    taint_findings_file = None
    if _taint_bg is not None:
        print("\n" + "=" * 70)
        print("CROSS-FILE TAINT")
        print("=" * 70)
        try:
            # Lane collection (a deferred lane runs the engine inline
            # right here — the shipped serial ordering); exceptions
            # re-raise verbatim so the classification below is
            # unchanged.
            taint_report = _taint_bg.result()
            taint_findings_count = taint_report.emitted
            taint_metrics = taint_report.metrics()
            if taint_report.emitted:
                taint_findings_file = taint_report.findings_path
            # Counts + frontier + caps only — no target text.
            print(f"✓ {taint_report.summary_line()}")
        except Exception as e:
            # Infrastructure failure (packs, inventory) — recorded
            # loudly; target content never raises out of the engine,
            # and the other producers' results still stand.
            _taint_err = sanitise_for_terminal(str(e), max_len=600)
            taint_metrics = {"error": _taint_err, "hard_error": True}
            print(f"✗ Cross-file taint phase failed: {_taint_err}",
                  file=sys.stderr)
            logger.warning(
                "Cross-file taint phase failed (continuing): %s", e)

    # ---- External SARIF import ----
    import_result = None
    if import_sarif_files:
        from core.sarif.import_normalizer import (
            findings_to_sarif,
            format_import_summary,
            normalize_imported_findings,
        )
        from core.sarif.parser import parse_sarif_findings

        print("\n" + "=" * 70)
        print("SARIF IMPORT")
        print("=" * 70)

        imported_findings = []
        for sf in import_sarif_files:
            sf_path = Path(sf)
            if not sf_path.exists():
                print(f"  ✗ SARIF file not found: {sf}", file=sys.stderr)
                continue
            findings = parse_sarif_findings(sf_path)
            logger.info("Parsed %d findings from %s", len(findings), sf_path.name)
            imported_findings.extend(findings)

        if imported_findings:
            import_result = normalize_imported_findings(
                imported_findings,
                original_repo_path,
            )
            print(format_import_summary(
                import_result,
                [Path(f).name for f in import_sarif_files],
            ))
            normalized_sarif = findings_to_sarif(import_result.findings)
            normalized_path = out_dir / "imported-normalized.sarif"
            save_json(normalized_path, normalized_sarif)
            all_sarif_files.append(normalized_path)
        elif (not all_sarif_files and not openant_findings_count
                and not taint_findings_count):
            reason = "no findings in imported SARIF and no scan results"
            if openant_hard_error:
                reason += f"; OpenAnt scan failed: {openant_hard_error}"
            print("\n✗ No findings in imported SARIF and no scan results", file=sys.stderr)
            _fail_run_and_exit(out_dir, reason)

    if (not all_sarif_files and not openant_findings_count
            and not taint_findings_count):
        if openant_hard_error:
            # OpenAnt was the only scanner that could have produced
            # results and it hard-failed — that failure IS the run's
            # failure, not a clean scan with nothing to report.
            print("\n✗ OpenAnt scan failed and no other scan results exist",
                  file=sys.stderr)
            _fail_run_and_exit(
                out_dir, f"OpenAnt scan failed: {openant_hard_error}")
        print("\n✗ No SARIF files generated from scanning", file=sys.stderr)
        why = " ".join(filter(None, [
            semgrep_problem, semgrep_next if semgrep_next != SEE_ABOVE else "",
            f"CodeQL failed: {codeql_reason.rstrip('.')}." if codeql_reason else "",
            codeql_next if codeql_next != SEE_ABOVE else "",
            f"CodeQL: {NO_CODEQL_LANGUAGE}." if codeql_metrics.get("execution_status") == NOT_APPLICABLE else ""]))
        if why:
            print(f"  {why}", file=sys.stderr)
            _fail_run_and_exit(out_dir, f"No scanner gave results. {why}")
        _fail_run_and_exit(out_dir, "no SARIF files generated from scanning")

    # Combine metrics
    threat_model_findings_count = (
        threat_model_phase.get("generated_candidates", 0)
        if threat_model_phase.get("completed") else 0
    )
    imported_findings_count = import_result.stats.total_imported if import_result else 0
    total_findings = (semgrep_metrics.get('total_findings', 0)
                      + codeql_metrics.get('total_findings', 0)
                      + joern_findings_count
                      + sca_findings_count
                      + openant_findings_count
                      + taint_findings_count
                      + threat_model_findings_count
                      + imported_findings_count)
    scan_metrics = {
        'total_findings': total_findings,
        'total_files_scanned': semgrep_metrics.get('total_files_scanned', 0),
        'findings_by_severity': semgrep_metrics.get('findings_by_severity', {}),
        'semgrep': semgrep_metrics,
        'codeql': codeql_metrics,
        'joern': joern_scan_metrics,
        'sca': sca_metrics,
        'openant': openant_metrics,
        'taint_crossfile': taint_metrics,
        'threat_model': threat_model_phase,
    }
    if import_result:
        scan_metrics['import'] = {
            'total_imported': import_result.stats.total_imported,
            'findings_skipped': import_result.stats.findings_skipped,
            'cwe_inferred': import_result.stats.cwe_inferred,
        }

    sarif_files = all_sarif_files

    # Only scanners that were started have an entry.
    scanner_counts: dict[str, int | str] = {}
    if semgrep_proc is not None:
        from core.reporting.scan_coverage import scan_execution_status
        scanner_counts["Semgrep"] = _scanner_count(
            semgrep_metrics,
            complete=not semgrep_problem and scan_execution_status(semgrep_metrics) == "ok")
    if run_codeql:
        scanner_counts["CodeQL"] = _scanner_count(
            codeql_metrics, complete=not _codeql_problem(codeql_metrics, codeql_reason))

    print(f"\nTotal findings: {total_findings}")
    for name, number in scanner_counts.items():
        print(f"  {name}: {number}" + (" findings" if isinstance(number, int) else ""))
    if joern_scan_metrics:
        print(f"  Joern: {joern_findings_count} findings"
              + (" (scan incomplete)" if joern_scan_metrics.get("degraded") else ""))
    if sca_problem:
        print("  SCA: failed, no dependency findings")
    elif sca_findings_count:
        print(f"  SCA: {sca_findings_count} findings")
    if openant_findings_count:
        print(f"  OpenAnt: {openant_findings_count} findings")
    if taint_findings_count:
        print(f"  Cross-file taint: {taint_findings_count} findings")
    if threat_model_findings_count:
        print(f"  Threat model: {threat_model_findings_count} candidates")
    if imported_findings_count:
        print(f"  Imported: {imported_findings_count} findings")
    print(f"SARIF files: {len(sarif_files)}")

    # ========================================================================
    # PHASE 1b: SCA — DEPENDENCY ANALYSIS (opt-in via --sca)
    # ========================================================================
    sca_result = None
    sca_findings_path = None
    if _sca_deep_bg is not None:
        print("\n" + "=" * 70)
        print("SCA — DEPENDENCY ANALYSIS")
        print("=" * 70)

        try:
            # Lane collection (a deferred lane runs the pipeline inline
            # right here — the shipped serial ordering); exceptions
            # re-raise verbatim, so the ImportError / Exception
            # classification below is unchanged.
            sca_result, sca_deep_out = _sca_deep_bg.result()
            sca_findings_path = sca_deep_out / "findings.json"

            print("\n✓ SCA complete:")
            print(f"  - Dependencies analysed: {sca_result.deps_analysed}")
            print(f"  - Vulnerability findings: {sca_result.vuln_findings}")
            print(f"  - Hygiene findings: {sca_result.hygiene_findings}")
            print(f"  - Supply-chain findings: {sca_result.supply_chain_findings}")
            if sca_result.llm_reviews_run:
                print(f"  - LLM reviews: {sca_result.llm_reviews_run}")
            if sca_result.triage_run:
                print("  - Triage: completed")
            logger.info("SCA complete: %d vulns, %d hygiene, %d supply-chain",
                        sca_result.vuln_findings, sca_result.hygiene_findings,
                        sca_result.supply_chain_findings)
            sca_deep_count = sca_result.vuln_findings + sca_result.supply_chain_findings
            total_findings += sca_deep_count
        except ImportError:
            sca_problem = "packages/sca is not available"
            _print_sca_failure(sca_problem)
            logger.warning("SCA import failed — packages/sca not installed")
        except (Exception, SandboxSetupError) as e:
            sca_problem = _sca_refusal(e)
            _print_sca_failure(sca_problem)
            logger.exception("SCA phase failed: %s", e)  # noqa: TRY401


    # ========================================================================
    # PHASE 2: EXPLOITABILITY VALIDATION
    # ========================================================================
    # Run validation phase (handles all modes: skip, dedup-only, full
    # validation).
    steps = RunSteps()  # what follows the scan; a failure here must not cost the report
    validation_result, validated_findings = _run_validation_phase_checked(
        steps,
        repo_path=str(original_repo_path),
        out_dir=out_dir,
        sarif_files=sarif_files,
        total_findings=total_findings,
        vuln_type=args.vuln_type,
        # First binary used for downstream per-binary helpers (mitigation,
        # fuzzing). Binary-oracle's multi-binary combine still happens via
        # RaptorConfig.BINARY_ORACLE_PATHS independently.
        binary_path=args.binary[0] if args.binary else None,
        skip_dedup=args.skip_dedup,
        skip_feasibility=not (args.binary or args.check_mitigations),
        external_llm=llm_env.external_llm,
        sca_findings_path=sca_findings_path,
        openant_findings_path=(
            out_dir / "openant_findings.json" if openant_findings_count else None
        ),
        taint_findings_path=taint_findings_file,
    )

    # Enrichment summary — pre-LLM visibility of mechanical enrichments
    _enrichment_lines = []
    if validation_result and validation_result.get("completed"):
        dupes = validation_result.get("duplicates_removed", 0)
        if dupes > 0:
            _enrichment_lines.append(f"  Dedup: {dupes} duplicates removed")
        sca_m = validation_result.get("sca_merged", 0)
        if sca_m > 0:
            _enrichment_lines.append(f"  SCA: {sca_m} dependency findings merged")
        openant_m = validation_result.get("openant_merged", 0)
        if openant_m > 0:
            _enrichment_lines.append(f"  OpenAnt: {openant_m} semantic findings merged")
        taint_m = validation_result.get("taint_merged", 0)
        if taint_m > 0:
            _enrichment_lines.append(
                f"  Cross-file taint: {taint_m} findings merged")
    if import_result and import_result.stats.total_imported > 0:
        stats = import_result.stats
        _enrichment_lines.append(
            f"  SARIF import: {stats.total_imported} findings "
            f"({stats.cwe_inferred} CWEs inferred, "
            f"{stats.findings_skipped} skipped)"
        )
        sca_tagged = sum(
            1 for f in import_result.findings if f.get("source_type") == "dependency"
        )
        if sca_tagged > 0:
            _enrichment_lines.append(f"  SCA tagged: {sca_tagged} imported findings")
    if reachability_prepass_result and reachability_prepass_result.ran:
        _enrichment_lines.append(
            f"  Reachability: {reachability_prepass_result.marked_count} "
            f"dead-code marks"
        )
    suppression_file = out_dir / "suppressions.jsonl"
    if suppression_file.exists():
        # dropped:true records only — the file also carries record-only
        # evidence rows (see _count_dropped_suppressions).
        suppressed = _count_dropped_suppressions(suppression_file)
        if suppressed > 0:
            _enrichment_lines.append(
                f"  Binary oracle: {suppressed} findings suppressed (absent)"
            )
    if _enrichment_lines:
        print("\n" + "-" * 40)
        print("ENRICHMENT SUMMARY (pre-LLM)")
        print("-" * 40)
        for line in _enrichment_lines:
            print(line)
        print(f"  Findings entering LLM analysis: {validated_findings}")

    # ========================================================================
    # POST-SCAN: Binary oracle autodetect (deferred from pre-scan)
    # ========================================================================
    # Autodetect runs AFTER CodeQL because CodeQL may compile the target
    # (C/C++/Go/Java), leaving build artefacts that autodetect can find.
    # Explicit --binary and --no-binary-oracle are handled early (before
    # Phase 0); this covers the default autodetect + --binary-auto paths.
    if not getattr(args, "binary", None) and not getattr(args, "no_binary_oracle", False):
        steps.run("The search for a built program of the project", lambda: apply_to_config(args, repo_path))

    # ========================================================================
    # PHASE 3: AUTONOMOUS ANALYSIS
    # ========================================================================
    print("\n" + "=" * 70)
    print("PREPARING FINDINGS")
    print("=" * 70)

    analysis = {}
    autonomous_out = None
    analysis_report = None
    analysis_refusal: list[Gap] = []  # why no analysis started, if none did
    if not llm_env.llm_available:
        analysis_refusal.append(Gap("no usable model is set up.", NO_MODEL_NEXT))
        print("\n⚠️  The findings are not analysed: no usable model is set up")
        print("    To have them analysed, either:")
        print("    1. Set ANTHROPIC_API_KEY environment variable, OR")
        print("    2. Set OPENAI_API_KEY / GEMINI_API_KEY / MISTRAL_API_KEY, OR")
        print("    3. Run Ollama locally (https://ollama.ai), OR")
        print("    4. Run inside Claude Code (claude)")
        logger.warning("Phase 3 skipped - No LLM provider configured")
    else:
        autonomous_out = out_dir / "autonomous"
        autonomous_out.mkdir(exist_ok=True)

        # Check if validation produced enriched findings
        validated_findings_path = out_dir / "validation" / "findings.json"
        # Only forward --max-findings when the operator set it; otherwise
        # let the child resolve its own provider-aware default (local →
        # unlimited, cloud → 10). str(None) would be a bug.
        _mf_flag = (
            ["--max-findings", str(args.max_findings)]
            if args.max_findings is not None else []
        )
        # Only if this run's validation wrote it: the folder may be a reused one.
        if validation_result and validated_findings_path.exists():
            logger.info("Using findings from Phase 2 for analysis")
            analysis_cmd = [
                "python3",
                str(script_root / "packages/llm_analysis/agent.py"),
                "--repo", str(repo_path),
                "--findings", str(validated_findings_path),
                "--out", str(autonomous_out),
            ] + _mf_flag
        else:
            analysis_cmd = [
                "python3",
                str(script_root / "packages/llm_analysis/agent.py"),
                "--repo", str(repo_path),
                "--sarif"
            ] + [str(f) for f in sarif_files] + [
                "--out", str(autonomous_out),
            ] + _mf_flag

        # Forward --prefer GLOB(s) so the agent re-orders findings
        # before applying --max-findings. Each --prefer becomes a
        # separate flag on the child argv.
        for pref in (args.prefer or []):
            analysis_cmd += ["--prefer", pref]
        # Same forwarding for --exclude-dir; agent applies it before
        # the prefer/cap so excluded paths don't compete for slots.
        for excl in (args.exclude_dir or []):
            analysis_cmd += ["--exclude-dir", excl]

        # Attach checklist for metadata lookup. The flag names the
        # SLOT path; the analysis agent resolves single-file vs
        # sharded through the accessor.
        if _checklist_exists(out_dir):
            analysis_cmd.extend(["--checklist", str(out_dir / "checklist.json")])

        # Forward --no-journal opt-out so operators who don't
        # want journal side effects (CI / scratch runs) can suppress.
        if args.no_journal:
            analysis_cmd.append("--no-journal")
        # NOTE: an earlier design forwarded a SAGE pre-recall file
        # (sage_precall_scan.json) to the analysis child here, but no
        # producer ever wrote the file and the child never accepted
        # the flag — the forwarding was removed as dead plumbing. If a
        # scan-time SAGE precall is designed, it needs a producer
        # (core.sage.hooks recall writing the file before this exec)
        # and an envelope-disciplined consumer in the analysis agent.
        if args.no_exploits:
            analysis_cmd.append("--no-exploits")
        if args.no_patches:
            analysis_cmd.append("--no-patches")
        # P9 execution-oracle flags ride the analysis subprocess; the
        # child resolves them against the project 'dynamic' trust
        # marker (explicit flag > marker > off).
        if args.execute_exploits:
            analysis_cmd.append("--execute-exploits")
        if args.no_execute_exploits:
            analysis_cmd.append("--no-execute-exploits")
        # Verdict-triggered context expansion rides the SEQUENTIAL
        # analysis child only — the orchestrated Phase 4 path has its
        # own per-finding dispatch and does not consume the flag. On
        # a non-sequential run the child is prep-only (no LLM path),
        # so forwarding would be a silent no-op: warn instead.
        if getattr(args, "context_expansion", False):
            if args.sequential:
                analysis_cmd.append("--context-expansion")
            else:
                print(
                    "⚠️  --context-expansion applies to the sequential "
                    "classifier only — ignored on this run "
                    "(add --sequential)",
                    file=sys.stderr,
                )
        # The context tool loop rides the same sequential-only seam,
        # for the same reason: the orchestrated Phase 4 path never
        # consumes the flag, so forwarding it there would be a silent
        # no-op.
        if getattr(args, "context_toolloop", False):
            if args.sequential:
                analysis_cmd.append("--context-toolloop")
            else:
                print(
                    "⚠️  --context-toolloop applies to the sequential "
                    "classifier only — ignored on this run "
                    "(add --sequential)",
                    file=sys.stderr,
                )

        # Phase 3 preps data; Phase 4 handles LLM work (unless --sequential)
        if (llm_env.claude_code or llm_env.external_llm) and not args.sequential:
            analysis_cmd.append("--prep-only")

        prepared = steps.run("The preparation of the findings", lambda: run_command_streaming(
            analysis_cmd, "Preparing findings for analysis",
            timeout=args.phase_timeout,
        ), stop=True)
        rc, _stdout, stderr = prepared or (None, "", "")

        if rc == SANDBOX_ENGAGE_EXIT_CODE:
            # The program does not say which refusal it met, so nothing more
            # is started. The run ends with this code once the report is written.
            steps.record("The preparation of the findings", SandboxSetupError(
                f"the sandbox could not engage, exit {SANDBOX_ENGAGE_EXIT_CODE}; see the output above",
                "its message names what to do. RAPTOR will not silently downgrade.",
            ), stop=True)

        # Parse analysis results
        analysis_report = autonomous_out / "autonomous_analysis_report.json"
        if analysis_report.exists():
            analysis = load_json(analysis_report)
            if not isinstance(analysis, dict):
                analysis = {}
            _warn_analysis_rc_with_report(rc, analysis)

            if analysis.get('mode') == 'prep_only':
                print(f"\n✓ {analysis.get('processed', 0)} findings prepared for analysis")
            else:
                print("\n✗ No finding was analysed:" if analysis.get("execution_status") == "failed" else "\n✓ Analysis complete:")
                print(f"  - Analysed: {analysis.get('analyzed', 0)}")
                print(f"  - Exploitable: {analysis.get('exploitable', 0)}")
                print(f"  - Exploits generated: {analysis.get('exploits_generated', 0)}")
                print(f"  - Patches generated: {analysis.get('patches_generated', 0)}")

                if args.codeql or args.codeql_only:
                    print(f"  - CodeQL dataflow paths validated: {analysis.get('dataflow_validated', 0)}")

                # Witness summary — recorded by ``AutonomousSecurityAgentV2``
                # when ``--no-record-witnesses`` wasn't passed. Lives under
                # ``<autonomous_out>/witnesses/``. Silent when empty.
                from core.reporting import render_witness_summary
                witness_block = render_witness_summary(
                    autonomous_out / "witnesses",
                )
                if witness_block:
                    print(f"\n  Witnesses ({autonomous_out / 'witnesses'}):")
                    for line in witness_block.splitlines():
                        # Strip one level of leading indent so it sits
                        # consistently under the analysis-complete bullets.
                        print(f"  {line}")

                # ZKPoX eligibility — FREE surfacing: classification only, no bundle assembly,
                # no execution. Shows how many witnesses are ZK-proof
                # candidates.
                from packages.zkpox import render_run_eligibility
                elig_block = render_run_eligibility(
                    autonomous_out / "witnesses",
                )
                if elig_block:
                    for line in elig_block.splitlines():
                        print(f"  {line}")
        elif prepared is None:
            analysis_refusal.append(Gap("the run had to stop before the analysis.", SEE_ABOVE))
        else:
            # rc != 0 → failed phase: run marked failed, nonzero exit.
            # rc == 0 with no report keeps the warn-and-degrade path.
            _fail_or_warn_missing_analysis(steps, rc, stderr or "")
            analysis_refusal.append(Gap(
                "the analysis step gave no report.",
                "See the messages above, then run the command again."))
            analysis = {}

    # ========================================================================
    # PHASE 4: AGENTIC ORCHESTRATION
    # ========================================================================
    try:
        from core.llm.log_quiet import quiet_noisy_loggers
        quiet_noisy_loggers()
    except ImportError:
        pass
    orchestration_result = None
    if getattr(args, "rank", False) and args.sequential:
        print(
            "⚠️  --rank has no effect with --sequential "
            "(Phase 4 orchestration is skipped)",
            file=sys.stderr,
        )
    if (llm_env.claude_code or llm_env.external_llm) and not args.sequential:
        print("\n" + "=" * 70)
        print("ANALYSING", flush=True)
        print("=" * 70)

        if analysis_report and analysis_report.exists():
            from packages.llm_analysis.orchestrator import (
                build_llm_config_from_flags,
                orchestrate,
            )

            llm_config = build_llm_config_from_flags(
                models=getattr(args, "model", []) or [],
                consensus=getattr(args, "consensus", None),
                judge=getattr(args, "judge", None),
                aggregate=getattr(args, "aggregate", None),
                exploit=getattr(args, "exploit_model", None),
                auto_detect=llm_env.external_llm,
            )
            if llm_config and getattr(args, "max_cost_usd", None) is not None:
                llm_config.max_cost_per_scan = args.max_cost_usd
            # Non-dollar governor caps (off unless set). Independent of
            # the USD cap so they bound free/local runs too.
            if llm_config and getattr(args, "max_seconds", None) is not None:
                llm_config.max_seconds_per_scan = args.max_seconds
            if llm_config and getattr(args, "max_calls", None) is not None:
                llm_config.max_calls_per_scan = args.max_calls
            if llm_config and getattr(args, "max_tokens", None) is not None:
                llm_config.max_tokens_per_scan = args.max_tokens
            # Dataflow validation is on by default when CodeQL ran;
            # `--no-validate-dataflow` opts out entirely. `--deep-validate`
            # opts into LLM-backed Tier 2/3 on top of the always-free Tier 1.
            orchestration_result = steps.run("The analysis of the findings", lambda: orchestrate(
                prep_report_path=analysis_report,
                repo_path=original_repo_path,
                out_dir=out_dir,
                max_parallel=args.max_parallel or 0,
                max_findings=args.max_findings,
                no_exploits=args.no_exploits,
                no_patches=args.no_patches,
                llm_config=llm_config,
                # Re-check at dispatch time — scanning phases ran untrusted
                # target code after the pre-scan; the verdict may be stale.
                block_cc_dispatch=check_repo_claude_trust(str(original_repo_path)),
                accept_weakened_defenses=args.accept_weakened_defenses,
                dataflow_validation_enabled=not getattr(args, "no_validate_dataflow", False),
                deep_validate=getattr(args, "deep_validate", False),
                deep_validate_disabled=getattr(args, "no_deep_validate", False),
                deep_validate_budget=getattr(args, "deep_validate_budget", 0.60),
                allow_unreachable=getattr(args, "allow_unreachable", False),
                checklist=scan_inventory,
                rank_findings=getattr(args, "rank", False),
                refusal=analysis_refusal,
                steps=steps,
            ), effect="Findings without an answer are listed as not analysed.")

            # Journal the orchestrated per-finding analyses. The
            # orchestrator has no journal writer of its own, so without
            # this the review journal carries only the prep phase's
            # mechanical suppressions in the default mode — downstream
            # kind-aware consumers (audit prior claims, agentic-labelled
            # coverage) saw nothing from the actual LLM analyses.
            if orchestration_result and not args.no_journal:
                try:
                    from packages.llm_analysis.journal_emit import (
                        journal_orchestrated_results,
                    )
                    journal_orchestrated_results(
                        out_dir, original_repo_path,
                        orchestration_result.get("results") or [],
                    )
                except Exception:  # noqa: BLE001 — journaling is best-effort
                    logger.debug(
                        "orchestrated journal emit failed", exc_info=True,
                    )
        else:
            print("\n  No analysis report from Phase 3 — skipping orchestration")
    elif not llm_env.llm_available:
        print("\n  No usable model is set up: the findings are listed, but not analysed.")

    # ========================================================================
    # POST-PASS: /audit (opt-in via --gap-audit)
    # Runs the audit orchestrator over the coverage residual — functions
    # neither the scanners nor the analysis phase reviewed — as a proper
    # sibling /audit run. The kind-aware gap fold makes "residual" exact:
    # this run's per-finding analyses never count as function reviews,
    # but ride into the audit as prior claims (--prior-journal).
    # ========================================================================
    audit_postpass: dict = {"enabled": bool(args.gap_audit), "completed": False}
    audit_dir = None
    if args.gap_audit:
        print("\n" + "=" * 70)
        print("AUDIT POST-PASS")
        print("=" * 70)
        _audit_skip = _gap_audit_skip_reason(
            args, llm_env,
            # Re-check at dispatch time — the pre-scan verdict may be
            # stale (scanning ran untrusted target code since).
            block_cc_dispatch=check_repo_claude_trust(str(original_repo_path)),
        )
        if _audit_skip is None:
            audit_postpass = steps.run("The gap audit (--gap-audit)", lambda: run_audit_postpass(
                args, original_repo_path, out_dir,
            )) or {"enabled": False, "completed": False, "skipped_reason": "see the list of steps not done"}
            if audit_postpass.get("audit_dir"):
                audit_dir = Path(audit_postpass["audit_dir"])
            if audit_postpass.get("completed"):
                logger.info(
                    "Audit post-pass reviewed %s functions, %s findings "
                    "(took %.1fs)",
                    audit_postpass.get("reviewed", "?"),
                    audit_postpass.get("findings_count", "?"),
                    audit_postpass.get("duration_seconds", 0.0),
                )
            else:
                logger.warning(
                    "Audit post-pass did not complete: %s",
                    audit_postpass.get("skipped_reason"),
                )
        else:
            audit_postpass["skipped_reason"] = _audit_skip
            print(f"\n  ⚠️  --gap-audit skipped: {_audit_skip}")

    # ========================================================================
    # POST-PASS: /validate (opt-in via --validate)
    # Selects findings flagged exploitable or high-confidence, runs full
    # validate pipeline against them.
    # ========================================================================
    postpass_result = None
    if args.validate:
        from core.orchestration import run_validate_postpass
        print("\n" + "=" * 70)
        print("VALIDATE POST-PASS")
        print("=" * 70)
        validate_input_report = (
            out_dir / "orchestrated_report.json"
            if orchestration_result
            else (analysis_report or out_dir / "autonomous" / "autonomous_analysis_report.json")
        )
        postpass_result = steps.run("The validation (--validate)", lambda: run_validate_postpass(
            target=original_repo_path,
            agentic_out_dir=out_dir,
            analysis_report=validate_input_report,
            max_cost_usd=helper_max_cost_usd,
            # Re-check at dispatch time — the pre-scan verdict may be stale.
            block_cc_dispatch=check_repo_claude_trust(str(original_repo_path)),
            allow_unreachable=getattr(args, "allow_unreachable", False),
            # --gap-audit: the sibling audit run's findings join the
            # selection, so one validate pass covers both pipelines.
            audit_dir=audit_dir if audit_postpass.get("completed") else None,
        ), effect="No finding counts as validated by it.")
        if postpass_result is None:
            logger.warning("The validation after the analysis did not finish")
        elif postpass_result.ran:
            logger.info(
                "Post-pass validated %d findings (took %.1fs)",
                postpass_result.selected_count,
                postpass_result.duration_s,
            )
            # Close the Reflexion loop: import the validation verdicts
            # into the audit journal (disproven findings downgrade,
            # corroborated ones get confirmation entries).
            if audit_dir is not None and audit_postpass.get("completed") \
                    and postpass_result.validate_dir is not None:
                steps.run("Handing the validation's answers to the audit",
                          lambda: _run_audit_feedback(audit_dir, postpass_result.validate_dir))
        else:
            logger.warning("Post-pass skipped: %s", postpass_result.skipped_reason)
            if postpass_result.skipped_reason and not postpass_result.nothing_to_do:
                steps.record("The validation (--validate)", RuntimeError(postpass_result.skipped_reason),
                             effect="No finding counts as validated by it.")
    elif audit_postpass.get("completed"):
        print(
            "\n  ⚠️  --gap-audit findings are UNVALIDATED (--validate not "
            "set). The audit is the wide net; /validate is the filter "
            "that kills false positives. Re-run with --validate, or run "
            f"/validate against {audit_postpass.get('audit_dir')}/findings.json."
        )

    # ========================================================================
    # FINAL REPORT
    # ========================================================================
    workflow_duration = time.time() - workflow_start

    analysed = analysis.get("results") or []
    scanned = ((validation_result or {}).get("findings") or {}).get("findings") or []
    if not scanned and not analysed:
        scanned = _scanner_findings(steps, sarif_files)

    def _all_findings() -> list[dict]:
        """Every finding of this run, with its answer where there is one."""
        rows = merge_findings(scanned, analysed, (orchestration_result or {}).get("results")
                              or list(steps.answers.values()))
        mark_left_out(rows, args.exclude_dir)
        return rows

    all_findings = _all_findings()
    nothing_left, left_out_notes = left_out(all_findings)
    if validation_result is None and not all_findings and steps.final is None:
        # Zero findings beside a failed check is no result: it must not look like one.
        steps.record("The run", RuntimeError("the check of the findings failed and no finding could be listed"),
                     stop=True)
    analysis_missing = [*nothing_left, *analysis_gaps(
        all_findings, refusal=analysis_refusal[0] if analysis_refusal else None,
        limit=args.max_findings, limited=args.sequential)]
    outcome = RunOutcome(count_states(all_findings), _run_gaps(
        analysis=analysis_missing, semgrep_problem=semgrep_problem, semgrep=semgrep_metrics,
        codeql_problem=_codeql_problem(codeql_metrics, codeql_reason) if run_codeql else "",
        semgrep_next=semgrep_next, codeql_next=codeql_next,
        joern=joern_scan_metrics, sca_problem=sca_problem, openant_error=openant_hard_error,
        taint_error=str(taint_metrics.get("error") or ""), audit=audit_postpass, steps=steps.gaps),
        left_out=[*(without_build(codeql_metrics) if semgrep_metrics.get("not_scanned") else []),
                  *sentences(semgrep_metrics if semgrep_metrics.get("not_scanned") else codeql_metrics)[1], *left_out_notes],
        nothing_scanned=nothing_scanned(semgrep_metrics) and not total_findings)

    print("\n" + "=" * 70)
    if outcome.nothing_scanned:
        print("⚠️  RAPTOR AGENTIC WORKFLOW FINISHED, BUT NOTHING WAS SCANNED")
    elif outcome.state == "partial":
        print("⚠️  RAPTOR AGENTIC WORKFLOW FINISHED, BUT NOT COMPLETE")
    elif outcome.state == "prepared":
        print("RAPTOR AGENTIC WORKFLOW COMPLETE — findings prepared for this session")
    else:
        print("🎉 RAPTOR AGENTIC WORKFLOW COMPLETE")
    print("=" * 70)
    if outcome.gaps or outcome.left_out:
        print()
        for text in _outcome_lines(outcome):
            print(sanitise_for_terminal(text, max_len=1000))
    if no_edges:
        print(f"\n⚠️  {no_edges}")

    # Coverage nudge: /agentic reviews what the scanners flag; make the
    # size of what it DIDN'T review visible instead of implying
    # "scanned = reviewed". Estimate only — the audit's own gap
    # computation is authoritative.
    if not args.gap_audit:
        residual = _estimate_review_residual(out_dir)
        if residual and residual[0] > 0:
            unreviewed, total_funcs = residual
            print(
                f"\n  Coverage: ~{unreviewed} of {total_funcs} inventory "
                "functions have no review record — /agentic analyses "
                "scanner findings only. Add --gap-audit (or run /audit) "
                "to review the residual."
            )

    sca_phase = _sca_phase(
        args.sca or run_mechanical_sca, sca_metrics, sca_result, sca_problem)
    final_report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repository": str(original_repo_path),
        "duration_seconds": workflow_duration,
        "tools_used": {
            "semgrep": bool(semgrep_metrics) and not semgrep_problem,
            "codeql": bool(codeql_metrics) and codeql_metrics.get("execution_status") in ("ok", "partial"),
            "sca": sca_phase["completed"],
        },
        "phases": {
            "scanning": {
                "completed": not skip_scan,
                "skipped": skip_scan,
                "total_findings": scan_metrics.get('total_findings', 0),
                "files_scanned": scan_metrics.get('total_files_scanned', 0),
                "threat_model_candidates": threat_model_findings_count,
                "semgrep": {
                    "enabled": semgrep_proc is not None,
                    "completed": bool(semgrep_metrics) and not semgrep_problem,
                    "findings": semgrep_metrics.get("total_findings") if semgrep_metrics else None,
                },
                **_codeql_phase(args.codeql or args.codeql_only, codeql_metrics, ran=run_codeql,
                                reason=codeql_reason),
                "joern": _joern_phase(joern_scan_metrics),
            },
            "threat_model": threat_model_phase,
            "sca": sca_phase,
            "exploitability_validation": {
                "completed": bool(validation_result),
                "skipped": not validation_result,
                **({} if validation_result else {
                    "skipped_reason": "--skip-dedup" if args.skip_dedup else "no findings"}),
                "original_findings": total_findings,
                "validated_findings": validated_findings,
                "noise_reduction_percent": ((total_findings - validated_findings) / total_findings * 100) if total_findings > 0 else 0,
            },
            "autonomous_analysis": _analysis_phase(
                analysis, outcome.counts, analysis_missing, llm_available=llm_env.llm_available,
                show_dataflow=args.codeql or args.codeql_only),
            "orchestration": _orchestration_phase(orchestration_result, analysis_missing),
            "audit": audit_postpass,
        },
        "outcome": outcome.to_dict(),
        "outputs": {
            "sarif_files": [str(f) for f in sarif_files],
            "threat_model_json": threat_model_phase.get("threat_model_json"),
            "threat_model_markdown": threat_model_phase.get("threat_model_markdown"),
            "threat_model_report": threat_model_phase.get("threat_model_report"),
            "threat_model_lint": threat_model_phase.get("threat_model_lint"),
            "threat_model_drift": threat_model_phase.get("threat_model_drift"),
            "threats": threat_model_phase.get("threats"),
            "threat_model_summary": str(out_dir / "threat-model-summary.json") if threat_model_phase.get("completed") else None,
            "threat_model_candidates": threat_model_phase.get("candidate_sarif"),
            "sca_findings": str(sca_findings_path) if sca_findings_path and sca_findings_path.exists() else None,
            "sca_report": _sca_report(out_dir, sca_metrics, sca_result),
            "validation_report": str(out_dir / "validation" / "findings.json") if validation_result else None,
            "autonomous_report": str(analysis_report) if analysis_report and analysis_report.exists() else None,
            "orchestrated_report": str(out_dir / "orchestrated_report.json") if orchestration_result else None,
            "aggregation_report": str(out_dir / "aggregation.json") if orchestration_result and orchestration_result.get("aggregation") else None,
            "exploits_directory": str(autonomous_out / "exploits") if autonomous_out else None,
            "patches_directory": str(autonomous_out / "patches") if autonomous_out else None,
            "audit_report": (
                str(audit_dir / "audit-report.json")
                if audit_dir and (audit_dir / "audit-report.json").exists()
                else None
            ),
            "audit_findings": (
                str(audit_dir / "findings.json")
                if audit_dir and (audit_dir / "findings.json").exists()
                else None
            ),
            "exploit_feasibility": str(out_dir / "exploit_feasibility.txt") if mitigation_result else None,
            "enriched_sarif": None,  # populated after --sarif-out write
        }
    }

    scan_faults = [final_report["phases"]["scanning"].get("error", ""), semgrep_problem,
                   *(what for what, _step in scan_gaps(semgrep_metrics or {}))]
    if any(scan_faults):
        final_report["phases"]["scanning"]["error"] = " ".join(filter(None, scan_faults))

    report_file = out_dir / "raptor_agentic_report.json"
    save_json(report_file, final_report)

    # ========================================================================
    # PHASE 5: DYNAMIC CONFIRMATION VIA FUZZING (optional)
    # ========================================================================
    # If --fuzz is set and a binary target is configured, run a short fuzzing
    # campaign and merge any crashes into the final report. The fuzzing
    # orchestrator handles platform compatibility, target type detection,
    # and fuzzer selection automatically.
    fuzzing_result = None
    if getattr(args, "fuzz", False) or getattr(args, "fuzz_plan_only", False):
        if not args.binary:
            print("\n⚠️  --fuzz requires --binary <path>; skipping fuzz phase.")
            logger.warning("--fuzz requested but no --binary specified")
            final_report["phases"]["dynamic_fuzzing"] = {
                "completed": False,
                "skipped_reason": "--fuzz requires --binary",
            }
            save_json(report_file, final_report)
        elif steps.final is not None:
            print("\n⚠️  Fuzzing is not started, because the run had to stop.")
            final_report["phases"]["dynamic_fuzzing"] = {
                "completed": False, "skipped_reason": "the run had to stop"}
        else:
            print("\n" + "=" * 70)
            print("PHASE 5: Fuzzing")
            print("=" * 70)
            try:
                from packages.fuzzing.orchestrator import FuzzingOrchestrator
                orch = FuzzingOrchestrator(llm=None)
                # Fuzzing is per-binary; use the first --binary.
                plan = orch.plan(Path(args.binary[0]))
                print(plan.summary())

                if args.fuzz_plan_only:
                    print("\n  --fuzz-plan-only set; not running campaign.")
                    final_report["phases"]["dynamic_fuzzing"] = {
                        "completed": False,
                        "plan_only": True,
                        "fuzzer": plan.fuzzer,
                        "can_run": plan.can_run,
                        "blockers": plan.blockers,
                    }
                    final_report["outputs"]["fuzzing_result"] = None
                    save_json(report_file, final_report)
                elif not plan.can_run:
                    print("\n  Cannot run fuzz campaign on this host. See blockers above.")
                    final_report["phases"]["dynamic_fuzzing"] = {
                        "completed": False,
                        "fuzzer": plan.fuzzer,
                        "can_run": False,
                        "blockers": plan.blockers,
                    }
                    save_json(report_file, final_report)
                else:
                    fuzz_out = out_dir / "fuzzing"
                    fuzz_out.mkdir(parents=True, exist_ok=True)
                    fuzzing_result = orch.execute(
                        plan,
                        out_dir=fuzz_out,
                        duration_seconds=args.fuzz_duration,
                        corpus_dir=Path(args.fuzz_corpus) if args.fuzz_corpus else None,
                        dict_path=Path(args.fuzz_dict) if args.fuzz_dict else None,
                        source_context_dir=original_repo_path,
                    )
                    fuzz_phase = _build_fuzz_phase_summary(fuzzing_result, fuzz_out)
                    final_report["phases"]["dynamic_fuzzing"] = fuzz_phase
                    final_report["outputs"]["fuzzing_result"] = str(fuzz_out / "fuzzing_plan.json")
                    final_report["outputs"]["fuzzing_output_dir"] = str(fuzz_out)
                    final_report["outputs"]["fuzzing_telemetry"] = str(fuzz_out / "fuzz-summary.json")
                    final_report["outputs"]["fuzzing_events"] = str(fuzz_out / "fuzz-events.jsonl")
                    final_report["outputs"]["fuzzing_crashes_dir"] = fuzzing_result.get("crashes_dir")
                    final_report["outputs"]["fuzzing_crash_paths"] = fuzz_phase.get("crash_paths", [])
                    final_report["outputs"]["fuzzing_generated_corpus"] = fuzzing_result.get("generated_corpus")
                    print(f"   Fuzzing complete: {fuzzing_result}")
                    save_json(report_file, final_report)

                    # Analyse fuzz crashes immediately so the final report has
                    # deduped root causes, replay logs, and a validation handoff.
                    if fuzzing_result and fuzzing_result.get("crashes", 0) > 0:
                        try:
                            print(f"\n  Triaging {fuzzing_result['crashes']} fuzz crashes...")
                            crash_outputs = _prepare_fuzz_crashes_for_validate(
                                # Per-binary crash triage uses the first --binary.
                                binary_path=Path(args.binary[0]),
                                fuzzing_result=fuzzing_result,
                                fuzz_out=fuzz_out,
                                # None (unspecified) → unlimited crash triage;
                                # an explicit --max-findings still caps.
                                limit=args.max_findings if args.max_findings is not None else 0,
                            )
                            final_report["outputs"]["fuzzing_crash_analysis"] = str(
                                crash_outputs["contexts"]
                            )
                            final_report["outputs"]["fuzzing_validation_findings"] = str(
                                crash_outputs["findings"]
                            )
                            final_report["outputs"]["fuzzing_validation_handoff"] = str(
                                crash_outputs["findings"]
                            )
                            final_report["outputs"]["fuzzing_triage"] = str(
                                crash_outputs["triage"]
                            )
                            final_report["phases"]["dynamic_fuzzing"]["validation_handoff"] = str(
                                crash_outputs["findings"]
                            )
                            final_report["phases"]["dynamic_fuzzing"]["triage"] = str(
                                crash_outputs["triage"]
                            )
                            if args.validate:
                                validation_smoke = _run_fuzz_validation_smoke(
                                    crash_outputs["findings"],
                                    Path(args.binary[0]),
                                    fuzz_out,
                                )
                                final_report["outputs"]["fuzzing_validation_run"] = validation_smoke.get("dir")
                                final_report["outputs"]["fuzzing_validation_report"] = validation_smoke.get("report")
                                final_report["phases"]["dynamic_fuzzing"]["validation_smoke"] = validation_smoke
                            save_json(report_file, final_report)
                            print(
                                "   Crash findings ready for validation at "
                                f"{crash_outputs['findings']}"
                            )
                        except Exception as e:  # noqa: BLE001
                            # Mirror the outer fuzz-phase handler: at the
                            # default INFO console level a debug-only log
                            # made a failed triage look like a silent
                            # no-op right after the "Triaging N fuzz
                            # crashes..." progress line.
                            logger.warning(
                                "Crash → validate handoff failed: %s", e
                            )
                            print(
                                f"\n  ✗ Crash triage / validation handoff "
                                f"failed: {sanitise_for_terminal(str(e), max_len=300)}",
                                file=sys.stderr,
                            )
            except (Exception, SandboxSetupError) as e:
                logger.exception("Fuzz phase failed: %s", e)  # noqa: TRY401
                steps.record("The fuzzing (--fuzz)", e)
                outcome.gaps.append(steps.failed[-1])
                final_report["phases"]["dynamic_fuzzing"] = {"completed": False, "error": steps.failed[-1].what}
                final_report["outcome"] = outcome.to_dict()
                save_json(report_file, final_report)
                print(f"\n  ✗ Fuzz phase error: {sanitise_for_terminal(str(e), max_len=300)}", file=sys.stderr)

    print("\n📊 Summary:")
    print(f"   Total findings: {scan_metrics.get('total_findings', 0)}")
    if threat_model_findings_count:
        print(f"     Threat model candidates: {threat_model_findings_count}")
    for name, number in scanner_counts.items():
        print(f"     {name}: {number}")
    # Build findings funnel from orchestration results
    analysed_count = outcome.counts["analysed"]
    true_positives = 0
    false_positives = 0
    unverdicted = 0
    exploitable_count = 0
    inconsistent_count = 0
    inconsistent_findings: list = []
    failed_count = 0
    blocked_count = 0
    severity_mismatches = []
    exploits_count = analysis.get('exploits_generated', 0)
    patches_count = analysis.get('patches_generated', 0)

    if orchestration_result:
        orch = orchestration_result.get("orchestration", {})
        exploits_count = max(exploits_count, orchestration_result.get('exploits_generated', 0))
        patches_count = max(patches_count, orchestration_result.get('patches_generated', 0))
        # gh #549: distinguish is_true_positive=None (q<0.5 empty
        # dispatch) from True at bucket time; otherwise total
        # dispatch failure looks like a successful run.
        from core.orchestration.funnel import bucket_orchestration_results
        _buckets = bucket_orchestration_results(orchestration_result.get("results", []))
        true_positives = _buckets["true_positives"]
        false_positives = _buckets["false_positives"]
        unverdicted = _buckets["unverdicted"]
        exploitable_count = _buckets["exploitable"]
        inconsistent_count = _buckets["inconsistent"]
        inconsistent_findings = _buckets["inconsistent_findings"]
        failed_count = _buckets["failed"]
        blocked_count = _buckets["blocked"]
        severity_mismatches = _buckets["severity_mismatches"]
    else:
        exploitable_count = analysis.get('exploitable', 0)

    # Post-process orchestration results: compute CVSS, infer CWE, fix severity
    if orchestration_result:
        _postprocess_findings(orchestration_result.get("results", []))
        # Write corrected results back to disk
        orch_report_path = out_dir / "orchestrated_report.json"
        if orch_report_path.exists():
            save_json(orch_report_path, orchestration_result)
    all_findings = _all_findings()
    final_report["findings"] = findings_overview(all_findings)
    save_json(report_file, final_report)

    # Enriched SARIF output
    sarif_out_path = getattr(args, "sarif_out", None)
    if sarif_out_path:
        from core.sarif.enriched_writer import write_enriched_sarif
        if all_findings:
            sarif_out_resolved = Path(sarif_out_path)
            if not sarif_out_resolved.is_absolute():
                sarif_out_resolved = out_dir / sarif_out_resolved
            n = write_enriched_sarif(all_findings, sarif_out_resolved)
            print(f"\n✓ Enriched SARIF written: {sarif_out_resolved} ({n} findings)")
            final_report["outputs"]["enriched_sarif"] = str(sarif_out_resolved)
            save_json(report_file, final_report)
        else:
            logger.warning("--sarif-out: no findings to write")

    # Findings funnel
    if validation_result:
        print(f"   After dedup: {validated_findings}")
        if total_findings > validated_findings:
            reduction = ((total_findings - validated_findings) / total_findings) * 100
            print(f"   Duplicates removed: {reduction:.0f}%")
    print(f"   Analysed: {analysed_count} of {outcome.counts['total']}")
    if outcome.counts["settled"]:
        print(f"   Settled without a model: {outcome.counts['settled']}")
    if outcome.counts["left_out"]:
        print(f"   Left out by --exclude-dir: {outcome.counts['left_out']}")
    if outcome.counts["not_analysed"]:
        print(f"   {'' if outcome.state == 'prepared' else '⚠️  '}Not analysed: {outcome.counts['not_analysed']}")
    if failed_count > 0 or blocked_count > 0:
        parts = []
        if blocked_count > 0:
            parts.append(f"{blocked_count} blocked by content filter")
        if failed_count > 0:
            parts.append(f"{failed_count} failed")
        print(f"   ⚠️  {', '.join(parts)}")
        # Per-model failure breakdown — operator can see which model
        # failed and why (first error truncated to 200 chars).
        if orchestration_result:
            failed_by_model = (
                orchestration_result.get("orchestration", {})
                .get("failed_by_model", {})
            )
            for model, info in sorted(failed_by_model.items()):
                first_err = info.get("first_error") or ""
                err_snippet = (first_err[:120] + "...") if len(first_err) > 120 else first_err
                print(f"     {model}: {info.get('count', 0)} error{'s' if info.get('count') != 1 else ''}"
                      + (f" — {err_snippet}" if err_snippet else ""))
    if true_positives > 0 or false_positives > 0:
        print(f"   True positives: {true_positives}")
        if false_positives > 0:
            print(f"   False positives: {false_positives}")
    if unverdicted > 0:
        # Per-finding LLM dispatch returned empty / low-quality response
        # (q<0.5 from cc_dispatch leaves verdict fields as None). Pre-fix
        # `else: true_positives += 1` counted these as confirmed findings,
        # so total dispatch failure looked like a successful run.
        # gh #549 — print loudly so the operator sees the analysis gap.
        print(f"   ⚠️  Unverdicted: {unverdicted} "
              f"(LLM dispatch returned empty/low-quality — analysis is incomplete)")
    contradictions = sum(1 for r in orchestration_result.get("results", [])
                         if r.get("self_contradictory")) if orchestration_result else 0
    if contradictions > 0:
        print(f"   ⚠️  Self-contradictory: {contradictions} (review recommended)")
    if severity_mismatches:
        print(f"   ⚠️  {len(severity_mismatches)} high-severity finding{'s' if len(severity_mismatches) != 1 else ''} "
              f"ruled as false positive (review recommended)")
    # Binary-oracle suppression visibility: when the chokepoint
    # dropped a meaningful fraction of candidate findings as
    # ``absent`` from the analysed binary, surface that BEFORE the
    # Exploitable count so the operator can spot a build-mismatch
    # signal (oracle filtering too aggressively against a binary
    # that doesn't match the analysis target). At >=50% suppression,
    # the soft summary becomes a loud warning with the re-run hint —
    # the most common cause is a partial / wrong-target build, and
    # ``--no-binary-oracle`` is the right escape hatch.
    _suppr_path = out_dir / "suppressions.jsonl"
    if _suppr_path.is_file():
        # dropped:true records only — record-only (dropped:false) rows
        # describe findings that SURVIVED to the LLM and must not
        # inflate the count that trips the build-mismatch warning.
        _suppr_count = _count_dropped_suppressions(_suppr_path)
        if _suppr_count > 0:
            _candidates = total_findings or _suppr_count
            _pct = (_suppr_count / _candidates * 100) if _candidates else 0
            if _pct >= 50.0:
                print(
                    f"   ⚠️  binary-oracle suppressed: {_suppr_count} of "
                    f"{_candidates} candidates ({_pct:.0f}%) — likely "
                    f"build mismatch; verify binary matches analysis "
                    f"target or re-run with --no-binary-oracle. See "
                    f"suppressions.jsonl."
                )
            else:
                print(
                    f"   binary-oracle suppressed: {_suppr_count} of "
                    f"{_candidates} candidates ({_pct:.0f}%, see "
                    f"suppressions.jsonl)"
                )
    # Analysis gaps: files a parser abandoned (budget exceeded,
    # stalled worker, escaped parse error). Loud by contract — a
    # crafted file that defeats a parser must be visible in the run
    # summary, never a silent skip.
    from core.run.gaps import gap_summary as _gap_summary
    _gap_counts = _gap_summary(out_dir)
    if _gap_counts:
        _gap_total = sum(_gap_counts.values())
        _gap_desc = ", ".join(
            f"{n} {reason}" for reason, n in sorted(_gap_counts.items())
        )
        print(
            f"   ⚠️  Analysis gaps: {_gap_total} record(s) — files NOT "
            f"analysed ({_gap_desc}); see analysis-gaps.jsonl"
        )
    if analysed_count or not all_findings:  # without a verdict, 0 would say too much
        print(f"   Exploitable: {exploitable_count}")
    if inconsistent_count > 0:
        # Findings the LLM marked exploitable but whose own reasoning
        # was internally contradictory (post-Stage-F retry). Excluded
        # from the Exploitable count above to keep the headline
        # arithmetic honest — operator can review these separately.
        print(f"   ⚠️  Inconsistent (review needed): {inconsistent_count} "
              f"(exploitable verdict but self-contradictory reasoning)")
        # Per-finding list so the operator doesn't have to grep the
        # report for which findings these were. Truncated at 10 to
        # keep the summary scannable on larger runs; full set is in
        # ``orchestrated_report.json::results[*].self_contradictory``.
        from core.reporting.formatting import display_rule_id
        for r in inconsistent_findings[:10]:
            fp = r.get("file_path") or "?"
            line = r.get("line") or r.get("start_line") or "?"
            rule = display_rule_id(r.get("rule_id") or r.get("rule"))
            fid = r.get("finding_id") or ""
            tag = f"[{fid}] " if fid else ""
            print(f"      {tag}{fp}:{line} — {rule}")
        if len(inconsistent_findings) > 10:
            print(f"      ... and {len(inconsistent_findings) - 10} more")
        print("      → re-run with --judge <model> to break ties, or inspect manually")
    if exploits_count > 0:
        print(f"   Exploits generated: {exploits_count}")
    if patches_count > 0:
        print(f"   Patches generated: {patches_count}")
    # IRIS Tier 1 / 2 / 3 / 4 + path_conditions telemetry surfacing.
    # Helper lives in core/reporting/dataflow_summary.py so /analyze
    # (packages/llm_analysis/agent.py) can render the same block —
    # operators running /analyze standalone after /scan would
    # otherwise miss whether IRIS validated findings, populated
    # path_conditions, or fired SMT.
    from core.reporting.dataflow_summary import render_dataflow_validation_lines
    dv = (orchestration_result or {}).get("dataflow_validation") or {}
    for line in render_dataflow_validation_lines(dv, indent="   "):
        print(line)
    aggregation = orchestration_result.get("aggregation", {}) if orchestration_result else {}
    if aggregation:
        # Free-text output of the aggregate model — the report leg
        # (_build_aggregation_report_section) sanitises the same
        # field; the terminal leg must too (escape + 120-char bound).
        summary = sanitise_for_terminal(
            str(aggregation.get("summary") or "").strip(), max_len=120)
        if summary:
            print(f"   Aggregate synthesis: {summary}")
    from core.reporting import (
        FINDINGS_COLUMNS,
        build_findings_rows,
        build_findings_spec,
        build_findings_summary,
        findings_summary_line,
        render_console_table,
    )
    from core.reporting.formatting import format_elapsed
    print(f"   Duration: {format_elapsed(workflow_duration)}")
    # Headline cost = orchestration spend + the opt-in pass
    # subprocesses' recorded spend (--understand / --validate /
    # --gap-audit each spend real money in their own run dirs; the
    # headline under-reported by their whole share when used).
    cost_summary = (orchestration_result or {}).get(
        "orchestration", {}).get("cost", {})
    cost = cost_summary.get("total_cost", 0) or 0
    child_costs = _collect_child_pass_costs(
        prepass_result, postpass_result, audit_postpass)
    child_total = sum(spend for _label, spend in child_costs)
    if cost + child_total > 0:
        thinking = cost_summary.get("thinking_tokens", 0)
        cost_str = f"   Cost: ${cost + child_total:.2f}"
        if thinking > 0 and not child_costs:
            cost_str += f" ({thinking:,} thinking tokens)"
        print(cost_str)
        if child_costs:
            line = f"     analysis: ${cost:.2f}"
            if thinking > 0:
                line += f" ({thinking:,} thinking tokens)"
            print(line)
            for label, spend in child_costs:
                print(f"     {label}: ${spend:.2f}")
        # Per-model breakdown if multiple models used
        by_model = cost_summary.get("cost_by_model", {})
        if len(by_model) > 1:
            for model, mcost in by_model.items():
                print(f"     {model}: ${mcost:.2f}")
    if orchestration_result:
        # Fast-tier scorecard savings — surface concrete behaviour
        # of the prefilter (full ANALYSE calls skipped on findings
        # the cheap tier confidently classified as FPs and the
        # scorecard trusted).
        short_circuits = orchestration_result.get("orchestration", {}).get(
            "fast_tier_short_circuits", 0
        )
        if short_circuits > 0:
            plural = "s" if short_circuits != 1 else ""
            print(f"   Fast-tier saved: {short_circuits} full ANALYSE call{plural}")

    print("\n📁 Outputs:")
    print(f"   Main report: {report_file}")
    if mitigation_result:
        print(f"   Exploit feasibility: {out_dir / 'exploit_feasibility.txt'}")
    # Dedup results are intermediate — don't list in user-facing outputs
    if analysis_report and analysis_report.exists():
        print(f"   Analysis: {analysis_report}")
    if exploits_count > 0 and autonomous_out:
        print(f"   Exploits: {autonomous_out / 'exploits'}/")
    if patches_count > 0 and autonomous_out:
        print(f"   Patches: {autonomous_out / 'patches'}/")

    # Results at a Glance: every finding, those without an answer included.
    if all_findings:
        shown = all_findings[:max(_CONSOLE_FINDINGS, analysed_count + outcome.counts["failed"])]
        footer = findings_summary_line(build_findings_summary(all_findings))
        if len(shown) < len(all_findings):
            footer += f"\n  {len(all_findings) - len(shown)} more findings are in the report."
        if analysed_count:
            footer += "\n\n  CVSS scores reflect inherent vulnerability impact — not binary mitigations."
        print(render_console_table(FINDINGS_COLUMNS, build_findings_rows(shown, filename_only=True),
                                   max_widths={3: 28, 4: 25}, footer=footer))

    print("\n" + "=" * 70)
    print("RAPTOR has autonomously:")
    if threat_model_phase.get("completed"):
        print(
            f"   ✓ Built threat model "
            f"({threat_model_phase.get('unchecked_flows', 0)} unchecked flows, "
            # Same CodeQL FP + suppression rationale as the
            # hardcoded_secrets summary print above.
            f"{threat_model_phase.get('hardcoded_literal_count', 0)} hardcoded secrets)"  # lgtm[py/clear-text-logging-sensitive-data]
        )
    # A completed subprocess can still have failed packs or partial output.
    # Consult saved execution failures before displaying a success indicator.
    from core.reporting.scan_coverage import scan_execution_status
    if (not args.codeql_only and semgrep_metrics
            and scan_execution_status(semgrep_metrics) == "ok"):
        print("   ✓ Scanned with Semgrep")
    elif semgrep_problem:
        print(f"   ✗ {semgrep_problem}")
    elif not args.codeql_only and nothing_scanned(semgrep_metrics):
        print("   ✗ Semgrep scanned no file")
    elif not args.codeql_only and semgrep_metrics:
        print("   ⚠ Semgrep scan incomplete; inspect scan errors and coverage")
    _print_codeql_tick(run_codeql, codeql_metrics, codeql_reason)
    _print_joern_tick(joern_scan_metrics)
    if codeql_metrics.get('total_findings', 0) > 0:
        print("   ✓ Validated dataflow paths")
    if sca_phase["completed"]:
        print(f"   ✓ Analysed {sca_phase['deps_analysed']} dependencies (SCA)")
    elif sca_problem:
        print("   ⚠ Dependencies were not analysed; the dependency scan failed")
    if validation_result:
        print("   ✓ Deduplicated findings")
    print("   ⚠ Nothing was analysed: --exclude-dir left out every finding" if nothing_left else
          sanitise_for_terminal(_analysis_tick(analysis, orchestration_result, outcome.state), max_len=300))
    if exploits_count > 0:
        print(f"   ✓ Generated {exploits_count} exploit{'s' if exploits_count != 1 else ''}")
    if patches_count > 0:
        print(f"   ✓ Created {patches_count} patch{'es' if patches_count != 1 else ''}")
    if orchestration_result:
        orch = orchestration_result.get("orchestration", {})
        mode = orch.get("mode", "unknown")
        if mode == "cc_dispatch":
            via: str | None = "Claude Code"
        elif mode == "external_llm":
            via = orch.get("analysis_model") or "external LLM"
        elif mode == "cc_fallback":
            via = "Claude Code (fallback)"
        else:
            via = mode
        n = analysed_count
        if n:
            print(f"   ✓ Analysed {n} finding{'s' if n != 1 else ''} via {via}")
        if orch.get("aggregated"):
            print("   ✓ Aggregated multi-model findings")
    if patches_count > 0:
        print("\nReview the outputs and apply patches as needed.")

    # Generate markdown report

    phases = final_report.get("phases", {})
    scanning = phases.get("scanning", {})
    validation = phases.get("exploitability_validation", {})
    orch_phase = phases.get("orchestration", {})
    duration = final_report.get("duration_seconds", 0)

    # Determine model
    mode = orch_phase.get("mode", "none")
    if mode == "cc_dispatch":
        via = "Claude Code"
    elif mode == "external_llm":
        via = orch_phase.get("analysis_model") or "external LLM"
    elif mode == "cc_fallback":
        via = "Claude Code (fallback)"
    else:
        via = None

    pipeline_parts = ["Threat Model"] if threat_model_phase.get("completed") else []
    pipeline_parts.append("Scan")
    if sca_phase["completed"]:
        pipeline_parts.append("SCA")
    if validation.get("completed"):
        pipeline_parts.append("Dedup")
    if analysed_count > 0:
        pipeline_parts.append("Analyse")
    if exploits_count > 0:
        pipeline_parts.append("Exploit")
    if patches_count > 0:
        pipeline_parts.append("Patch")

    metadata = {
        "Outcome": "Complete" if outcome.state == "ok" else
                   ("Not complete. " if outcome.state == "partial" else "Complete. ")
                   + " ".join(f"{gap.what} {gap.next_step}".strip() for gap in outcome.gaps),
        "Target": f"`{final_report.get('repository', 'unknown')}`",
        "Date": final_report.get("timestamp", "unknown")[:10],
        "Pipeline": f"{' → '.join(pipeline_parts)} ({format_elapsed(duration)})",
    }
    if via:
        metadata["Model"] = via

    # Build extra summary (scanning/dedup metrics go before findings counts)
    extra_summary: dict[str, int | str] = {}
    if threat_model_phase.get("completed"):
        extra_summary["Threat model candidates"] = threat_model_phase.get("generated_candidates", 0)
        extra_summary["Unchecked flows"] = threat_model_phase.get("unchecked_flows", 0)
    extra_summary["Total findings"] = scanning.get("total_findings", 0)
    extra_summary.update(scanner_counts)
    if sca_findings_count:
        extra_summary["SCA"] = sca_findings_count
    if validation.get("completed"):
        extra_summary["After deduplication"] = validation.get("validated_findings", 0)
    extra_summary["Analysed"] = analysed_count
    if outcome.counts["settled"]:
        extra_summary["Settled without a model"] = outcome.counts["settled"]
    if outcome.counts["left_out"]:
        extra_summary["Left out by --exclude-dir"] = outcome.counts["left_out"]
    if outcome.counts["not_analysed"]:
        extra_summary["Not analysed"] = outcome.counts["not_analysed"]
    if failed_count > 0:
        extra_summary["Failed"] = failed_count
    if blocked_count > 0:
        extra_summary["Blocked (content filter)"] = blocked_count
    if exploits_count > 0:
        extra_summary["Exploits generated"] = exploits_count
    if patches_count > 0:
        extra_summary["Patches generated"] = patches_count
    # Same aggregation as the console headline: pass-subprocess spend
    # joins the report cost, with the split stated when present.
    report_cost = (orch_phase.get("cost", {}).get("total_cost", 0) or 0)
    if report_cost + child_total > 0:
        if child_costs:
            breakdown = " + ".join(
                [f"${report_cost:.2f} analysis"]
                + [f"${spend:.2f} {label}"
                   for label, spend in child_costs])
            extra_summary["Cost"] = (
                f"${report_cost + child_total:.2f} ({breakdown})")
        else:
            extra_summary["Cost"] = f"${report_cost:.2f}"
    if aggregation:
        aggregate_model = aggregation.get("analysed_by")
        extra_summary["Aggregate synthesis"] = aggregate_model or "completed"

    # Warnings
    warnings = []
    if severity_mismatches:
        warnings.append(f"{len(severity_mismatches)} high-severity finding(s) ruled as false positive — review recommended")
    if contradictions > 0:
        warnings.append(f"{contradictions} self-contradictory verdict(s) — reasoning conflicts with conclusion")
    from core.run.gaps import gap_summary as _report_gap_summary
    _report_gaps = _report_gap_summary(out_dir)
    if _report_gaps:
        _rg_total = sum(_report_gaps.values())
        _rg_desc = ", ".join(
            f"{n} {reason}"
            for reason, n in sorted(_report_gaps.items())
        )
        warnings.append(
            f"{_rg_total} analysis-gap record(s) — files NOT analysed "
            f"({_rg_desc}); see analysis-gaps.jsonl"
        )
    if orch_phase.get("weakened_defenses"):
        warnings.append(
            "Model-dependent defenses disabled (--accept-weakened-defenses). "
            "Envelope tags, datamarking, and base64 wrapping were not applied. "
            "Findings may be influenced by adversarial content in the target."
        )

    # Output files — significant outputs only, not per-category SARIF
    outputs = final_report.get("outputs", {})
    output_files = []
    if outputs.get("orchestrated_report"):
        output_files.append(outputs["orchestrated_report"])
    if outputs.get("aggregation_report"):
        output_files.append(outputs["aggregation_report"])
    if outputs.get("autonomous_report"):
        output_files.append(outputs["autonomous_report"])
    if outputs.get("audit_report"):
        output_files.append(outputs["audit_report"])
    if outputs.get("audit_findings"):
        output_files.append(outputs["audit_findings"])
    if outputs.get("threat_model_json"):
        output_files.append(outputs["threat_model_json"])
    if outputs.get("threat_model_markdown"):
        output_files.append(outputs["threat_model_markdown"])
    if outputs.get("threat_model_report"):
        output_files.append(outputs["threat_model_report"])
    if outputs.get("threat_model_lint"):
        output_files.append(outputs["threat_model_lint"])
    if outputs.get("threat_model_drift"):
        output_files.append(outputs["threat_model_drift"])
    if outputs.get("threats"):
        output_files.append(outputs["threats"])
    sarif_files = outputs.get("sarif_files", [])
    combined = [sf for sf in sarif_files if "combined" in sf]
    if combined:
        output_files.append(combined[0])
    elif len(sarif_files) == 1:
        output_files.append(sarif_files[0])
    output_files.append("agentic-report.md")

    extra_sections = []
    if audit_postpass.get("enabled"):
        extra_sections.append(_build_audit_report_section(
            audit_postpass,
            validate_dir=(
                postpass_result.validate_dir
                if postpass_result and postpass_result.ran else None
            ),
        ))
    if threat_model_phase.get("completed"):
        extra_sections.append(_build_threat_model_report_section(threat_model_phase))
    if aggregation:
        extra_sections.append(_build_aggregation_report_section(aggregation))
    dv = (orchestration_result or {}).get("dataflow_validation") or {}
    if dv and (dv.get("n_validated") or dv.get("n_cache_hits") or dv.get("skipped_reason")):
        extra_sections.append(_build_dataflow_validation_report_section(dv))

    from core.reporting.results import result_blocks
    section_sources = [
        (audit_postpass.get("enabled"), audit_postpass),
        (threat_model_phase.get("completed"), threat_model_phase),
        (bool(aggregation), aggregation),
        (bool(dv and (dv.get("n_validated") or dv.get("n_cache_hits") or dv.get("skipped_reason"))), dv),
    ]
    for section, source in zip(extra_sections, [value for enabled, value in section_sources if enabled]):
        if section.blocks is None:
            section.blocks = result_blocks(source, title="Recorded phase results")
        if section.source_data is None:
            section.source_data = source

    spec = build_findings_spec(
        all_findings,
        title="RAPTOR Agentic Security Report",
        metadata=metadata,
        extra_summary=extra_summary,
        warnings=warnings,
        extra_sections=extra_sections,
        output_files=output_files,
        include_details=False,
    )

    from core.reporting.adapters import native_findings, stages_from_phases
    from core.reporting.builders import document_from_spec
    from core.reporting.document import ReportContext
    from core.reporting.service import complete_reporting
    report_context = ReportContext(
        "agentic", out_dir.name, target=str(repo_path), state="unknown",
        findings=native_findings(all_findings, run_id=out_dir.name, producer="agentic", legacy_occurrence_refs=True),
        diagnostics=list(warnings), extensions={"raptor.metadata": metadata, "raptor.metrics": extra_summary,
                                               "raptor.outcome": outcome.to_dict(),
                                               "raptor.agentic": final_report,
                                               "raptor.phase_enrichment": [s.source_data for s in extra_sections]},
        artifacts=[{"uri": str(out_dir / "raptor_agentic_report.json")},
                   *({"uri": str(path)} for path in sarif_files)],
    )
    report_context.stages = stages_from_phases(final_report.get("phases", {}), producer="agentic", run_id=out_dir.name)
    report_context.expected_stages = list(final_report.get("phases", {}))
    from core.reporting.lifecycle import apply_lifecycle, apply_input_selection
    apply_lifecycle(report_context, out_dir, scope={"mode": "agentic-invocation", "target": str(repo_path)})
    apply_input_selection(report_context, out_dir)
    if report_context.stages:
        report_context.state = "completed" if all(s.state in {"completed", "skipped"} for s in report_context.stages) else "partial"
    if outcome.state == "partial":
        report_context.state = "partial"
    from packages.diagram.reporting import build_report_blocks, capture_directory_blocks
    captured_diagrams = capture_directory_blocks(out_dir)
    from dataclasses import asdict
    report_context.extensions["raptor.captured_diagrams"] = [asdict(b) for b in captured_diagrams]
    def report_document_factory(context):
        document = document_from_spec(spec, context)
        document.blocks.extend(build_report_blocks({"findings": all_findings}, snapshot_id=context.snapshot_id))
        document.blocks.extend(captured_diagrams)
        return document
    reporting = complete_reporting(report_context, out_dir, stem="agentic-report", options=report_options,
                                   document_factory=report_document_factory)
    if reporting.publication:
        for format_name, report_path in reporting.publication.outputs.items():
            print(f"   Report ({sanitise_for_terminal(format_name, max_len=30)}): {sanitise_for_terminal(report_path, max_len=500)}")
    for diagnostic in reporting.diagnostics:
        logger.warning("%s", diagnostic)

    # diagrams.md is derived from the same captured document by the writer.

    if steps.final is not None:
        # The report is written; the run still ends as it would have without one.
        print(f"\n  The run stopped early. What it found is in {report_file}", file=sys.stderr)
        if not isinstance(steps.final, SandboxSetupError):
            _fail_run_and_exit(out_dir, str(steps.final))
        raise steps.final

    # Mark run as completed
    try:
        from core.run import complete_run
        orch_meta = (orchestration_result or {}).get("orchestration", {})
        completion_extra = {
            "findings_count": outcome.counts["total"],
            "analysed_count": outcome.counts["analysed"],
            "not_analysed_count": outcome.counts["not_analysed"],
            "failed_count": outcome.counts["failed"],
            **outcome.run_record(),
            "exploitable_count": exploitable_count,
            "duration_seconds": round(workflow_duration, 1),
            "analysis_model": orch_meta.get("analysis_model"),
            "analysis_models": orch_meta.get("analysis_models", []),
            "aggregate_models": orch_meta.get("aggregate_models", []),
            "aggregated": orch_meta.get("aggregated", False),
        }
        completion_extra.update(semgrep_marks)
        if "semgrep_failed" in semgrep_marks:
            # A Semgrep crash in a mixed run keeps the pipeline going
            # on CodeQL alone; it is re-surfaced HERE — next to the
            # completion output the operator actually reads.
            print(
                "⚠ Semgrep scan failed during this run — the results "
                "above exclude Semgrep findings (see .semgrep_failed "
                "in the run directory)",
                file=sys.stderr,
            )
        complete_run(out_dir, extra=completion_extra,
                     manifest=_build_completion_manifest(
            orch_meta, import_result, import_sarif_files,
            reanalyze_dir=getattr(args, "reanalyze", None),
        ))
    except Exception as e:  # noqa: BLE001
        logger.debug("Run metadata: %s", e)  # Optional — don't fail the pipeline

    # SAGE store: bounded confirmed-findings summary per repo key — the
    # producer for the raptor-findings-* domain the CodeQL build recall
    # queries (mirrors the best-effort store_sca_outcomes pattern).
    try:
        if orchestration_result:
            from core.sage.hooks import store_agentic_findings_summary
            store_agentic_findings_summary(
                str(repo_path), orchestration_result.get("results", []),
            )
    except Exception:  # noqa: BLE001 — SAGE is best-effort; a hook failure must never break the pipeline
        logger.debug("SAGE findings-summary store failed", exc_info=True)

    # End-of-run digest — the ranked "what matters" view over the
    # completed run's artifacts (verified first, then
    # exploitable-unverified, suppressions, coverage, next steps).
    # One call site; the reader/renderer live in core/run/digest.py
    # (shared with raptor-run-status and `raptor-review digest`).
    # Renderer output is already escaped at render.
    try:
        from core.run.digest import read_run_digest, render_run_digest
        print()
        print(render_run_digest(read_run_digest(out_dir)))
    except Exception:  # noqa: BLE001 — a digest failure must not fail the pipeline
        logger.debug("end-of-run digest failed", exc_info=True)

    # Clean up temporary git copy (if we created one for a non-git target)
    if _git_temp_dir and _git_temp_dir.exists():
        import shutil
        try:
            shutil.rmtree(str(_git_temp_dir))
            logger.debug("Cleaned up temp git dir: %s", _git_temp_dir)
        except Exception as e:  # noqa: BLE001
            logger.debug("Failed to clean temp git dir: %s", e)

    # Successful end of the full pipeline: the run was marked complete
    # above, in-band hard failures already called sys.exit(1)/return 2.
    # ``main`` feeds ``sys.exit(main())`` — the exit code must be an
    # explicit int, not an implicit-None fallthrough.
    if outcome.state == "partial":
        print("\n⚠️  This run is not complete. What was left out, and what to do about it:")
        for text in _outcome_lines(outcome):
            print(sanitise_for_terminal(text, max_len=1000))
        return EXIT_CODE_INCOMPLETE
    return 0


#: Cap on gap-audit finding rows inlined into the agentic report —
#: the full list stays in the audit run's findings.json.
_AUDIT_REPORT_FINDINGS_CAP = 10


def _load_validate_outcomes(validate_dir) -> dict:
    """``finding id → Title Case outcome`` from a validate run's
    findings.json. Best-effort; empty when absent or unreadable."""
    if not validate_dir:
        return {}
    data = load_json(Path(validate_dir) / "findings.json")
    if isinstance(data, dict):
        data = data.get("findings")
    outcomes: dict = {}
    for f in data if isinstance(data, list) else []:
        if not isinstance(f, dict) or not f.get("id"):
            continue
        status = f.get("final_status") or f.get("status")
        if not status:
            ruling = f.get("ruling")
            status = ruling.get("status") if isinstance(ruling, dict) else ruling
        if status:
            outcomes[str(f["id"])] = str(status).replace("_", " ").title()
    return outcomes


def _build_audit_report_section(audit_phase, validate_dir=None):
    """Render the --gap-audit post-pass outcome for the final report.

    The audit's findings live in a sibling run dir; without inlining
    them here the main report reduces the whole pass to counts and a
    pointer, and the operator has to open a second report to learn
    WHAT was found. Rows come from the sibling's audit-report.json
    (journal-verdict-corrected findings), joined with the merged
    validate pass's per-finding outcome when one ran.
    """
    from core.reporting import ReportSection
    from core.security.prompt_output_sanitise import sanitise_string

    if not audit_phase.get("completed"):
        content = (
            f"- Status: **Skipped** — "
            f"{audit_phase.get('skipped_reason', 'unknown')}"
        )
        return ReportSection(title="Gap Audit Post-Pass", content=content)

    lines = [
        f"- Functions reviewed: **{audit_phase.get('reviewed', 0)}**",
        f"- Findings: **{audit_phase.get('findings_count', 0)}**",
        f"- Suspicious: **{audit_phase.get('suspicious', 0)}**",
        f"- Clean: **{audit_phase.get('clean', 0)}**",
        f"- Dormant: **{audit_phase.get('dormant', 0)}**",
        f"- Gaps remaining: **{audit_phase.get('gaps_remaining', 0)}**",
    ]
    if audit_phase.get("resume_command"):
        lines.append("- Status: **Not finished**, stopped by its cost or time limit. "
                     f"Continue with: `{audit_phase['resume_command']}`")
    if audit_phase.get("audit_dir"):
        lines.append(f"- Run directory: `{audit_phase['audit_dir']}`")

    findings = []
    outcomes = {}
    if audit_phase.get("audit_dir"):
        report = load_json(
            Path(audit_phase["audit_dir"]) / "audit-report.json")
        if isinstance(report, dict) and isinstance(
                report.get("findings"), list):
            findings = [f for f in report["findings"] if isinstance(f, dict)]

    if findings:
        severities = {}
        for f in findings:
            sev = str(f.get("severity") or "medium").lower()
            severities[sev] = severities.get(sev, 0) + 1
        roll_up = ", ".join(
            f"{severities[s]} {s}"
            for s in ("critical", "high", "medium", "low")
            if s in severities
        )
        if roll_up:
            lines.append(f"- Severity: {roll_up}")

        outcomes = _load_validate_outcomes(validate_dir)
        header = "| Finding | Location | Severity | Evidence |"
        divider = "|---|---|---|---|"
        if outcomes:
            header += " Validation |"
            divider += "---|"
        lines.append("")
        lines.append(header)
        lines.append(divider)

        def _cell(value, cap: int=120):
            return sanitise_string(
                str(value or "").strip(), max_chars=cap,
            ).replace("|", "\\|").replace("\n", " ")

        for f in findings[:_AUDIT_REPORT_FINDINGS_CAP]:
            location = f"{f.get('file', '?')}:{f.get('function', '?')}"
            evidence = ", ".join(
                str(t.get("tool") or t)
                for t in (f.get("tool_evidence") or [])[:2]
                if t
            ) or f.get("cwe") or f.get("vuln_type") or ""
            row = (
                f"| {_cell(f.get('title') or f.get('id'))} "
                f"| `{_cell(location, cap=100)}` "
                f"| {_cell(f.get('severity') or 'medium', cap=20)} "
                f"| {_cell(evidence, cap=60)} |"
            )
            if outcomes:
                row += f" {_cell(outcomes.get(str(f.get('id'))) or '—', cap=30)} |"
            lines.append(row)
        if len(findings) > _AUDIT_REPORT_FINDINGS_CAP:
            lines.append(
                f"\n{len(findings) - _AUDIT_REPORT_FINDINGS_CAP} more in "
                f"`{audit_phase.get('audit_dir')}/findings.json`."
            )

    from core.reporting.results import result_blocks
    source_data = {"phase": audit_phase, "findings": findings, "validation_outcomes": outcomes}
    return ReportSection(
        title="Gap Audit Post-Pass",
        content="\n".join(lines),
        blocks=result_blocks(source_data, title="Recorded audit and validation results"),
        source_data=source_data,
    )


def _estimate_review_residual(out_dir: Path) -> tuple | None:
    """Rough (unreviewed, total) function count for the end-of-run
    coverage nudge.

    Total = reviewable checklist items; reviewed = distinct
    ``file:function`` keys journaled by this run (root + one-level tool
    subdirs). An estimate, not the audit's gap computation — good
    enough to say "most of the inventory was never reviewed".
    """
    from core.inventory import read_checklist
    checklist = read_checklist(out_dir)
    if not checklist:
        return None
    total = 0
    for file_info in checklist.get("files", []) or []:
        if not isinstance(file_info, dict):
            continue
        items = file_info.get("items", file_info.get("functions", []))
        for item in items or []:
            if isinstance(item, dict) and item.get("kind", "") in (
                "function", "method", "",
            ):
                total += 1
    if total == 0:
        return None
    try:
        from core.coverage.journal import load_entries
        reviewed: set = set()
        candidates = [out_dir]
        candidates += [d for d in out_dir.iterdir() if d.is_dir()]
        for d in candidates:
            reviewed.update(
                e.key for e in load_entries(d) if e.verdict != "error"
            )
    except Exception:  # noqa: BLE001 — nudge is best-effort
        logger.debug("residual estimate failed", exc_info=True)
        return None
    return (max(total - len(reviewed), 0), total)


def _build_threat_model_report_section(summary):
    from core.reporting import ReportSection

    lines = [
        f"- Entry points: **{summary.get('entry_points', 0)}**",
        f"- Trust boundaries: **{summary.get('trust_boundaries', 0)}**",
        f"- Sinks: **{summary.get('sinks', 0)}**",
        f"- Unchecked flows: **{summary.get('unchecked_flows', 0)}**",
        # Same CodeQL FP + suppression rationale as the summary
        # print of hardcoded_secrets above.
        f"- Hardcoded secrets: **{summary.get('hardcoded_literal_count', 0)}**",  # lgtm[py/clear-text-logging-sensitive-data]
        f"- Generated candidates: **{summary.get('generated_candidates', 0)}**",
        f"- Threats: **{summary.get('threats_count', 0)}**",
        f"- Controls: **{summary.get('controls_count', 0)}**",
        f"- Evidence records: **{summary.get('evidence_count', 0)}**",
        f"- Lint issues: **{summary.get('lint_issues', 0)}**",
        f"- Drifted: **{'yes' if summary.get('drifted') else 'no'}**",
    ]
    if summary.get("threat_model_json"):
        lines.append(f"- Model: `{summary['threat_model_json']}`")
    if summary.get("threat_model_markdown"):
        lines.append(f"- Markdown: `{summary['threat_model_markdown']}`")
    if summary.get("threat_model_report"):
        lines.append(f"- Report: `{summary['threat_model_report']}`")
    if summary.get("threat_model_lint"):
        lines.append(f"- Lint: `{summary['threat_model_lint']}`")
    if summary.get("threat_model_drift"):
        lines.append(f"- Drift: `{summary['threat_model_drift']}`")
    if summary.get("candidate_sarif"):
        lines.append(f"- Validation handoff: `{summary['candidate_sarif']}`")
    if summary.get("reused_context_map"):
        lines.append(f"- Reused context map: `{summary.get('context_map')}`")
    if summary.get("stale_files"):
        lines.append(f"- Stale files: **{len(summary.get('stale_files') or [])}**")
        if summary.get("allow_stale"):
            lines.append("- Stale context reuse was explicitly allowed.")

    return ReportSection(
        title="Threat Model Phase",
        content="\n".join(lines),
    )


def _build_aggregation_report_section(aggregation):
    """Render aggregate-model synthesis for the final agentic report."""
    from core.reporting import ReportSection
    from core.security.prompt_output_sanitise import sanitise_string

    def _text(value, max_chars: int=1500):
        return sanitise_string(str(value or "").strip(), max_chars=max_chars)

    lines = []
    analysed_by = aggregation.get("analysed_by")
    if analysed_by:
        lines.append(f"**Model:** `{_text(analysed_by, max_chars=200)}`")

    summary = _text(aggregation.get("summary"), max_chars=2000)
    if summary:
        lines.append(f"\n**Summary:**\n{summary}")

    model_agreement = _text(aggregation.get("model_agreement"), max_chars=1500)
    if model_agreement:
        lines.append(f"\n**Model Agreement:**\n{model_agreement}")

    high_confidence = aggregation.get("highest_confidence_findings") or []
    if isinstance(high_confidence, list) and high_confidence:
        lines.append("\n**Highest Confidence Findings:**")
        for item in high_confidence[:10]:
            if not isinstance(item, dict):
                continue
            fid = _text(item.get("finding_id"), max_chars=120)
            verdict = _text(item.get("verdict"), max_chars=120)
            confidence = _text(item.get("confidence"), max_chars=120)
            reason = _text(item.get("reason"), max_chars=300)
            lines.append(f"- `{fid}`: {verdict} ({confidence}) — {reason}")

    disputed = aggregation.get("disputed_findings") or []
    if isinstance(disputed, list) and disputed:
        lines.append("\n**Disputed Findings:**")
        for item in disputed[:10]:
            if not isinstance(item, dict):
                continue
            fid = _text(item.get("finding_id"), max_chars=120)
            disagreement = _text(item.get("disagreement"), max_chars=300)
            needed = _text(item.get("resolution_needed"), max_chars=300)
            lines.append(f"- `{fid}`: {disagreement}. Resolution needed: {needed}")

    actions = aggregation.get("recommended_next_actions") or []
    if isinstance(actions, list) and actions:
        lines.append("\n**Recommended Next Actions:**")
        lines.extend(f"- {_text(action, max_chars=300)}" for action in actions[:10])

    risk_notes = aggregation.get("risk_notes") or []
    if isinstance(risk_notes, list) and risk_notes:
        lines.append("\n**Risk Notes:**")
        lines.extend(f"- {_text(note, max_chars=300)}" for note in risk_notes[:10])

    return ReportSection(
        title="Aggregate Synthesis",
        content="\n".join(lines) if lines else "Aggregate synthesis was requested, but the model returned no reportable fields.",
    )


def _build_dataflow_validation_report_section(dv):
    """Render IRIS dataflow-validation metrics for the agentic report.

    Surfaces the same Tier 1 / Tier 2 / 3 + downgrade breakdown that
    the console summary shows, plus a couple of fields useful for
    post-hoc review (skipped reasons, stale-DB warnings) that aren't
    worth taking up a console line for.
    """
    from core.reporting import ReportSection

    skipped = dv.get("skipped_reason") or ""
    if skipped:
        return ReportSection(
            title="IRIS Dataflow Validation",
            content=f"Validation was attempted but skipped: `{skipped}`.",
        )

    n_eligible = dv.get("n_eligible", 0)
    n_validated = dv.get("n_validated", 0)
    n_cache_hits = dv.get("n_cache_hits", 0)
    n_errors = dv.get("n_errors", 0)
    n_skip_no_db = dv.get("n_skipped_no_db_for_language", 0)
    n_stale_warnings = dv.get("n_stale_db_warnings", 0)
    n_tier1 = dv.get("n_tier1_prebuilt", 0)
    n_tier2 = dv.get("n_tier2_template", 0)
    n_tier3 = dv.get("n_tier3_retry", 0)
    n_smt_refuted = dv.get("n_tier4_smt_refuted", 0)
    n_smt_witness = dv.get("n_tier4_smt_witness", 0)
    n_smt_disagree = dv.get("n_tier4_smt_disagree", 0)
    n_recommended = dv.get("n_recommended_downgrades", 0)
    n_hard = dv.get("n_applied_downgrades", 0)
    n_soft = dv.get("n_soft_downgrades", 0)

    lines = []
    lines.append(
        f"Eligible findings: **{n_eligible}** · "
        f"validated: **{n_validated}**"
        + (f" (+{n_cache_hits} cache hit{'s' if n_cache_hits != 1 else ''})"
           if n_cache_hits else "")
    )
    if n_tier1 or n_tier2 or n_tier3:
        lines.append("")
        lines.append("**By tier:**")
        # Tier 1 is mechanical / free (CodeQL only — pre-built or
        # in-repo LocalFlowSource queries). Tier 2 and 3 burn LLM
        # tokens; only run when `--deep-validate` is set.
        if n_tier1:
            lines.append(f"- Tier 1 (free, prebuilt query): {n_tier1}")
        if n_tier2:
            lines.append(f"- Tier 2 (LLM-customised predicates): {n_tier2}")
        if n_tier3:
            lines.append(f"- Tier 3 (LLM compile-error retry): {n_tier3}")
    if n_smt_refuted or n_smt_witness or n_smt_disagree:
        lines.append("")
        lines.append("**Tier 4 SMT path-feasibility refinement:**")
        # Tier 4 outcomes are additive on top of the Tier 1/2/3
        # verdict. Listed separately because a single finding can
        # have a confirmed-by-Tier-1 verdict AND a witness-attached-
        # by-Tier-4 outcome — they aren't exclusive.
        if n_smt_refuted:
            lines.append(
                f"- Refuted (inconclusive → refuted on unsat conditions): "
                f"{n_smt_refuted}"
            )
        if n_smt_witness:
            lines.append(
                f"- Witness attached to confirmed (concrete attacker-input "
                f"values, usable as PoC seed): {n_smt_witness}"
            )
        if n_smt_disagree:
            lines.append(
                f"- SMT-CodeQL disagreement (kept CodeQL signal — see "
                f"warning logs): {n_smt_disagree}"
            )
    # path_conditions population telemetry — answers "is the LLM
    # actually emitting the SMT-checkable conditions the schema
    # asks for?" Without this, all-zero Tier 4 counts are ambiguous
    # between "LLM never populates" and "LLM populates but every
    # case resolves to no_check" — different remediations.
    n_pc_pop = dv.get("n_path_conditions_populated", 0)
    if n_pc_pop:
        lines.append("")
        lines.append("**Schema population — `path_conditions`:**")
        lines.append(
            f"- Findings with non-empty `path_conditions`: {n_pc_pop} "
            f"of {n_validated} validated"
        )
        cwe_breakdown = dv.get("path_conditions_by_cwe") or {}
        if cwe_breakdown:
            lines.append("- By CWE:")
            for cwe, count in sorted(cwe_breakdown.items(), key=lambda kv: -kv[1]):
                lines.append(f"  - {cwe}: {count}")
    if n_recommended:
        lines.append("")
        lines.append("**Downgrades:**")
        lines.append(f"- Recommended (validation refuted claim): {n_recommended}")
        if n_hard:
            lines.append(f"- Applied hard (no consensus override): {n_hard}")
        if n_soft:
            lines.append(
                f"- Applied soft (kept exploitable, lowered confidence — "
                f"consensus or judge agreed with original analysis): {n_soft}"
            )
        if not (n_hard or n_soft):
            lines.append(
                "- *Note:* recommendations were not applied — "
                "reconciliation may have been skipped or all overruled."
            )
    if n_errors:
        lines.append("")
        lines.append(f"**Errors:** {n_errors} validation(s) failed (loop did not crash).")
    if n_skip_no_db:
        lines.append(
            f"**Skipped (no CodeQL DB for finding's language):** {n_skip_no_db}"
        )
    if n_stale_warnings:
        lines.append(
            f"**Stale-DB warnings:** {n_stale_warnings} — DB mtime predates "
            "recent source changes; results may not reflect current code."
        )

    return ReportSection(
        title="IRIS Dataflow Validation",
        content="\n".join(lines),
    )


def _postprocess_findings(results) -> None:
    """Post-process LLM results: compute CVSS scores, infer CWE, check consistency."""
    from packages.cvss import score_finding
    from packages.llm_analysis.validation import check_self_contradiction

    for r in results:
        if "error" in r:
            continue

        score_finding(r)

        # Infer CWE from vuln_type if LLM didn't provide one
        if not r.get("cwe_id"):
            vuln_type = r.get("vuln_type", "")
            cwe = _CWE_FROM_VULN_TYPE.get(vuln_type)
            if cwe:
                r["cwe_id"] = cwe

    # Flag self-contradictory findings (reasoning vs verdict mismatch)
    by_id = {r.get("finding_id", f"idx-{i}"): r for i, r in enumerate(results) if "error" not in r}
    check_self_contradiction(by_id)


def _safe_exc_detail(e: BaseException) -> str:
    """Reason string for the backstop.

    A raising ``__str__`` on the escaping exception must not defeat
    the marker write — fall back to the bare type name.
    """
    try:
        return f"uncaught {type(e).__name__}: {e}"
    except Exception:  # noqa: BLE001 — hostile/broken __str__
        return f"uncaught {type(e).__name__}"


def _backstop_lifecycle(kind: str, detail: str) -> None:
    """Close this process's lifecycle marker from the entry point.

    Only fires when ``main`` armed ``_LIFECYCLE_OUT_DIR`` (start_run
    succeeded) AND the marker still reads "running" — a phase that
    already closed the run with a specific reason (e.g.
    ``_fail_run_and_exit`` before its ``sys.exit(1)``) must not have
    it clobbered by the generic backstop text. Best-effort — a marker
    failure must never mask the original exception.
    """
    if _LIFECYCLE_OUT_DIR is None:
        return
    with contextlib.suppress(Exception):
        from core.run.metadata import STATUS_RUNNING, load_run_metadata
        meta = load_run_metadata(Path(_LIFECYCLE_OUT_DIR))
        if (isinstance(meta, dict)
                and meta.get("status") not in (None, STATUS_RUNNING)):
            return
        if kind == "cancelled":
            from core.run import cancel_run
            cancel_run(_LIFECYCLE_OUT_DIR)
        else:
            from core.run import fail_run
            fail_run(_LIFECYCLE_OUT_DIR, detail)


def _cli_entry() -> NoReturn:
    """Entry point with the lifecycle backstop.

    Pre-fix only SandboxSetupError was handled: any other uncaught
    exception (a phase raising), a bare ``sys.exit(N)``, a
    non-Exception ``BaseException``, or a Ctrl-C propagated out with
    the run marker still at "running" — /project status, the live-run
    contention gate, and stale-run tooling then treated the dir as a
    live run forever. Mirror raptor.py's wrapper: fail_run on crash
    or nonzero exit, cancel_run on interrupt (the lifecycle vocabulary
    for an operator-stopped run), keeping the established exit codes.
    """
    try:
        sys.exit(main())
    except SandboxSetupError as e:
        # Fail loud with the actionable message, not a traceback, and never
        # let it look like a clean pass. A step after the scan does not get
        # here before the report is written (see RunSteps).
        print(
            f"\nRAPTOR: run aborted — sandbox isolation could not engage.\n{e}",
            file=sys.stderr,
        )
        # Reap scan lanes before stamping: the collection region joins
        # them before raising this itself (then the reap is a no-op),
        # but the error can also surface elsewhere mid-pipeline.
        _reap_scan_lanes_on_abort()
        _backstop_lifecycle(
            "failed", "sandbox isolation could not engage")
        sys.exit(SANDBOX_ENGAGE_EXIT_CODE)
    except KeyboardInterrupt:
        print("\n\nInterrupted by user", file=sys.stderr)
        # Reap concurrent scan lanes FIRST: the interrupt may have
        # unwound past the collection region's own join calls, leaving
        # lane subprocesses running. Bounded by the lanes' timeouts; a
        # second Ctrl-C cuts short only the join it lands in (loud
        # notice, exit still 130) — the rest are joined regardless.
        _reap_scan_lanes_on_abort()
        _backstop_lifecycle("cancelled", "")
        sys.exit(130)
    except SystemExit as e:
        # A bare sys.exit(N) deep in a phase (ours or a library's)
        # otherwise sailed through this handler chain with the marker
        # still "running". SystemExit(0)/None is the success path —
        # untouched; the running-only guard in the backstop keeps
        # already-stamped specific reasons (e.g. _fail_run_and_exit)
        # from being overwritten by this generic one.
        if e.code is not None and e.code != 0:
            # Join live lanes BEFORE the marker closes — stamping the
            # run failed while non-daemon lane threads still write
            # into the run dir leaves the closed marker describing a
            # dir that is still mutating.
            _reap_scan_lanes_on_abort()
            _backstop_lifecycle("failed", f"exited with code {e.code!r}")
        raise
    except BaseException as e:
        # Exception AND the non-Exception BaseExceptions (GeneratorExit,
        # BaseExceptionGroup, ...) — anything escaping closes the marker.
        _reap_scan_lanes_on_abort()
        _backstop_lifecycle("failed", _safe_exc_detail(e))
        raise


if __name__ == "__main__":
    _cli_entry()
