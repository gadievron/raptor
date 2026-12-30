#!/usr/bin/env python3
"""
RAPTOR CodeQL - Complete Autonomous Workflow

Combines Phase 1 (scanning) and Phase 2 (autonomous analysis) into a
single fully autonomous security testing workflow.

Workflow:
1. Language detection
2. Build system detection
3. CodeQL database creation
4. Security suite execution → SARIF
5. LLM-powered autonomous analysis
6. Dataflow validation
7. PoC exploit generation
8. Exploit validation & refinement
"""

import argparse
import os
import sys
from pathlib import Path

# Add the repo root to sys.path. resolve() first: invoked through a
# symlink (or relatively on interpreters that don't absolutise
# __file__), the unresolved parent points at the wrong tree and
# core/packages imports resolve against it.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.config import RaptorConfig
from core.json import save_json
from core.logging import get_logger
from core.sage.hooks import (
    store_codeql_build_reliability,
)
from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError
from core.reporting.outcome import EXIT_CODE_INCOMPLETE
from core.sarif.parser import get_result_rule
from packages.codeql.agent import CodeQLAgent
from packages.codeql.autonomous_analyzer import AutonomousCodeQLAnalyzer
from packages.codeql.finding_selection import (
    all_run_results as _all_run_results,  # noqa: F401 — retain the entry-point helper
    select_findings_for_analysis,
)

logger = get_logger()

NO_MODEL = ("No language model is available. Add one to ~/.config/raptor/models.json, or set an API key "
            "such as ANTHROPIC_API_KEY or OPENAI_API_KEY")
#: So many findings without an analysis are listed on screen; the summary file has all.
MAX_LISTED = 10


def get_llm_client(on_error=None):
    """Initialize LLM client from existing RAPTOR system."""
    from core.llm.factory import get_client
    return get_client(on_error=on_error)


def _will_call_a_model(args: argparse.Namespace) -> bool:
    """Whether findings of the scan, if there are any, go to a model."""
    if args.scan_only or args.max_findings <= 0:
        return False
    from core.llm.detection import detect_llm_availability
    try:
        return detect_llm_availability().llm_available
    except Exception:  # noqa: BLE001 — get_llm_client reports it after the scan
        logger.debug("no model foreseen", exc_info=True)
        return False


def get_exploit_validator(work_dir: Path):
    """Initialize exploit validator from existing RAPTOR system."""
    try:
        from packages.autonomous.exploit_validator import ExploitValidator
        return ExploitValidator(work_dir)
    except Exception as e:  # noqa: BLE001 — optional component, degrade
        logger.warning("Exploit validator not available: %s", e)
        return None


def get_multi_turn_analyzer(llm_client):
    """Initialize multi-turn analyzer from existing RAPTOR system."""
    try:
        from packages.autonomous.dialogue import MultiTurnAnalyser
        return MultiTurnAnalyser(llm_client)
    except Exception as e:  # noqa: BLE001 — optional component, degrade
        logger.warning("Multi-turn analyzer not available: %s", e)
        return None


def _rule_id(candidate) -> str:
    rule_id = candidate.result.get("ruleId")
    if not isinstance(rule_id, str):
        rule_id = get_result_rule(candidate.run, candidate.result).get("id")
    return rule_id if isinstance(rule_id, str) else "unknown"


def _not_analysed(candidate, reason: str) -> dict:
    """The record of a selected finding on which there is no verdict.

    Names and reasons can quote the scanned project, and a reason can quote the
    model service, so they are cleaned here.
    """
    from core.security.log_sanitisation import sanitise_excerpt
    from core.security.redaction import redact_secrets
    try:
        place = candidate.result["locations"][0]["physicalLocation"]
        file, line = place["artifactLocation"]["uri"], (place.get("region") or {}).get("startLine")
    except (KeyError, IndexError, TypeError, AttributeError):
        file, line = "unknown file", None
    return {
        "rule_id": sanitise_excerpt(_rule_id(candidate), max_len=200),
        "file": sanitise_excerpt(str(file), max_len=400),
        "line": line if type(line) is int else 0,
        "reason": sanitise_excerpt(redact_secrets(" ".join(reason.split())) or "unknown error", max_len=400),
    }


def _why_no_model(errors: list[Exception]) -> str:
    """Why there is no model client, with what to do about it."""
    if not errors:
        return NO_MODEL
    from core.llm.egress import LLMEgressBringupError
    from core.llm.models_config_perm import WorldReadableModelsConfigError
    error = errors[0]
    cause = str(error) or type(error).__name__
    # These refusals say themselves what to do, for models.json also in a short form.
    if isinstance(error, (SystemExit, LLMEgressBringupError, WorldReadableModelsConfigError)):
        return str(getattr(error, "brief", cause))
    return f"The language model could not be set up: {cause.rstrip('.')}. Check models.json."


def _missing_analysis(not_analysed: list[dict], selected: int) -> str:
    """What the analysis does not cover, as sentences for a user, or ``""``."""
    if not not_analysed:
        return ""
    reasons = list(dict.fromkeys(entry["reason"].rstrip(".") for entry in not_analysed))
    more = " Other reasons are in autonomous_summary.json." if len(reasons) > 1 else ""
    return (f"Not analysed: {len(not_analysed)} of {selected} selected findings. They have no verdict and may "
            f"still be exploitable. Reason: {reasons[0]}.{more}")


def _unsaved_exploits(reasons: list[str]) -> str:
    """Which exploits are missing in the output folder, as sentences for a user, or ``""``."""
    if not reasons:
        return ""
    from core.security.log_sanitisation import sanitise_excerpt
    return (f"Not saved: {len(reasons)} generated exploit{'s' if len(reasons) != 1 else ''}. "
            f"Reason: {sanitise_excerpt(reasons[0], max_len=200).rstrip('.')}.")


def _lost_results(unreadable: list[Path], any_selected: bool) -> str:
    """Which results of the scan could not be read for the analysis, or ``""``."""
    if unreadable:
        from core.security.log_sanitisation import sanitise_excerpt
        names = ", ".join(sanitise_excerpt(path.name, max_len=100) for path in unreadable[:3])
        more = f" and {len(unreadable) - 3} more" if len(unreadable) > 3 else ""
        return f"Not analysed: the findings in {names}{more}, because the file cannot be read. Run the scan again."
    if not any_selected:
        return "Not analysed: the scan has findings, but its result files contain none that can be read."
    return ""


def run_autonomous_workflow(args: argparse.Namespace) -> None:
    """
    Run complete autonomous CodeQL workflow.

    Args:
        args: Parsed command-line arguments
    """
    logger.info("%s", "=" * 70)
    logger.info("RAPTOR CODEQL - AUTONOMOUS SECURITY ANALYSIS")
    logger.info("%s", "=" * 70)

    # Flip the IRIS Tier 1 master switch for this invocation. The
    # config is process-scoped, so this run's QueryRunner pack
    # analysis and any in-process dataflow validation see it without
    # bleeding into other consumers. Reset is implicit (process exit).
    if getattr(args, "no_iris_tier1", False):
        RaptorConfig.IRIS_TIER1_ENABLED = False

    # Same process-scoped pattern for the curated in-repo query pass.
    if getattr(args, "no_curated_queries", False):
        RaptorConfig.CODEQL_CURATED_ENABLED = False

    # Same process-scoped pattern for the learned-models pass.
    if getattr(args, "no_learned_models", False):
        RaptorConfig.CODEQL_LEARNED_MODELS_ENABLED = False

    # Positive opt-in (default-off direction) for the taint-pack
    # models-as-data augmentation; the tolerant read of the wider
    # flag-family member composes with entry points that only carry
    # --taint-crossfile.
    if (getattr(args, "taint_crossfile_mad", False)
            or getattr(args, "taint_crossfile", False)):
        RaptorConfig.CODEQL_TAINT_MAD_ENABLED = True

    # Same process-scoped pattern for threat models. Explicit negative
    # beats positive when both are passed.
    if getattr(args, "threat_models", None):
        RaptorConfig.CODEQL_THREAT_MODELS = tuple(
            m.strip() for m in args.threat_models.split(",") if m.strip()
        )
    if getattr(args, "no_threat_models", False):
        RaptorConfig.CODEQL_THREAT_MODELS_ENABLED = False

    # Parse languages — filter out empty entries from leading /
    # trailing / consecutive commas. Pre-fix `--languages
    # ",python,"` produced `["", "python", ""]`; the empty
    # strings then propagated to codeql command lines as
    # `--language ""` which codeql rejected with an
    # unhelpful "language not recognised" error. Reject the
    # whole arg-set with a clear error if filtering leaves
    # an empty list (operator clearly intended to specify
    # languages but mistyped).
    languages = None
    if args.languages:
        languages = [lang.strip() for lang in args.languages.split(",") if lang.strip()]
        if not languages:
            logger.error(
                "--languages was supplied but contains no non-empty entries: %r",
                args.languages,
            )
            sys.exit(1)

    # Parse build commands
    build_commands = None
    if args.build_command:
        if not languages or len(languages) != 1:
            logger.error(
                "--build-command requires exactly one language — pass "
                "--languages <lang> to pin the traced language"
            )
            sys.exit(1)
        build_commands = {languages[0]: args.build_command}
    # PHASE 1: CodeQL Scanning
    logger.info("\n%s", "=" * 70)
    logger.info("PHASE 1: CODEQL SCANNING")
    logger.info("=" * 70)

    agent = CodeQLAgent(
        repo_path=Path(args.repo),
        out_dir=Path(args.out) if args.out else None,
        codeql_cli=args.codeql_cli
    )
    from core.reporting.options import options_from_args
    agent.report_options = options_from_args(args)
    # Pin bootstrap: freeze this process's ambient project resolution
    # to the run's recorded pin (no-op when --project already set the
    # override) — a mid-session /project switch must not move trust
    # markers or persisted binaries under an in-flight run.
    from core.run.pin import bootstrap_process_pin
    bootstrap_process_pin(agent.out_dir)

    if _will_call_a_model(args):
        # The builds of several languages overlap; a key that is first used
        # after them is refused, and that ends every later sandboxed command.
        from core.run.agentic_keys import prepare_models
        prepare_models()

    scan_result = agent.run_autonomous_analysis(
        languages=languages,
        build_commands=build_commands,
        force_db_creation=args.force,
        use_extended=args.extended,
        min_files=args.min_files,
        traced_build=args.traced_build,
    )

    if not scan_result.success:
        logger.error("Scanning failed - cannot proceed to autonomous analysis")
        agent.print_summary(scan_result)
        sys.exit(1)

    if scan_result.missing_coverage:
        logger.warning("\n⚠ Phase 1 incomplete: %d findings. %s",
                       scan_result.total_findings, scan_result.missing_coverage)
    else:
        logger.info("\n✓ Phase 1 complete: %d findings", scan_result.total_findings)
    # A lost language is not a build that worked, so never recall it as one.
    partial = bool(scan_result.lost_languages)

    # Check if we should do autonomous analysis
    if args.scan_only:
        logger.info("Scan-only mode - skipping autonomous analysis")
        agent.print_summary(scan_result)
        # Scan-only is the DEFAULT dispatch mode (`raptor.py codeql`
        # injects --scan-only), and Phase 1 — language detection,
        # build, DB creation, query execution — really ran. Record
        # the build outcome so cross-run reliability memory learns
        # from the common invocation, not only from --analyze runs.
        store_codeql_build_reliability(
            repo_path=args.repo,
            languages=languages or [],
            build_command=args.build_command or "auto",
            auto_detect_outcome=(
                "partial" if partial
                else "success" if scan_result.total_findings > 0
                else "no_findings"
            ),
            analyses_completed=0,
        )
        return

    if scan_result.total_findings == 0:
        logger.info("No findings - skipping autonomous analysis")
        agent.print_summary(scan_result)
        # Record the build outcome for cross-run reliability memory —
        # a build that completed but produced zero findings is a
        # distinct (and useful) signal from "success with findings".
        # Pre-fix this early return skipped the store entirely, so
        # "no_findings" was never recorded.
        store_codeql_build_reliability(
            repo_path=args.repo,
            languages=languages or [],
            build_command=args.build_command or "auto",
            auto_detect_outcome="partial" if partial else "no_findings",
            analyses_completed=0,
        )
        return

    # PHASE 2: Autonomous Analysis
    logger.info("\n%s", "=" * 70)
    logger.info("PHASE 2: AUTONOMOUS VULNERABILITY ANALYSIS")
    logger.info("=" * 70)

    unreadable: list[Path] = []
    candidates, candidate_count, duplicate_count = select_findings_for_analysis(
        scan_result.sarif_files, args.max_findings, unreadable=unreadable,
    )
    lost_results = _lost_results(unreadable, bool(candidates)) if args.max_findings > 0 else ""
    if lost_results:
        logger.error("⊘ %s", lost_results)

    # A zero budget still produces a selection summary without initializing
    # LLM or exploit components. Selection finishes before any analysis starts.
    llm_client = None
    autonomous_analyzer: AutonomousCodeQLAnalyzer | None = None
    not_analysed: list[dict] = []
    if candidates:
        errors: list[Exception] = []
        llm_client = get_llm_client(on_error=errors.append)
        if not llm_client:
            logger.error("LLM client not available - cannot perform autonomous analysis")
            reason = _why_no_model(errors)
            not_analysed = [_not_analysed(candidate, reason) for candidate in candidates]
        else:
            exploit_validator = get_exploit_validator(agent.out_dir / "exploits")
            multi_turn = get_multi_turn_analyzer(llm_client)
            autonomous_analyzer = AutonomousCodeQLAnalyzer(
                llm_client=llm_client,
                exploit_validator=exploit_validator,
                multi_turn_analyzer=multi_turn,
                enable_visualization=not args.no_visualizations,
                allow_unreachable=getattr(args, "allow_unreachable", False),
            )

    autonomous_results = []
    total_analyzed = 0
    total_attempted = 0
    total_failed = 0
    total_undecided = 0
    total_exploitable = 0
    total_exploits_generated = 0
    total_exploits_compiled = 0
    unsaved_exploits: list[str] = []
    no_sandbox: SandboxSetupError | None = None

    from core.reporting.formatting import display_rule_id
    for i, candidate in enumerate(candidates if autonomous_analyzer else (), 1):
        logger.info("\n[%d/%d] %s (%s)", i, len(candidates),
                    display_rule_id(_rule_id(candidate)), candidate.sarif_file)
        total_attempted += 1
        try:
            analysis = autonomous_analyzer.analyze_finding_autonomous(
                sarif_result=candidate.result,
                sarif_run=candidate.run,
                repo_path=Path(args.repo),
                out_dir=agent.out_dir / "autonomous",
            )
        except SandboxSetupError as e:
            # No tool can start any more. Keep what is known, then stop below.
            no_sandbox = e
            total_failed += 1
            not_analysed += [_not_analysed(rest, f"The sandbox could not start: {e}")
                             for rest in candidates[i - 1:]]
            break
        except Exception as e:  # noqa: BLE001 — one finding must not end the others
            # Failed attempts consume their selected slot too: failures must
            # not expand the operator's budget by pulling in more candidates.
            total_failed += 1
            not_analysed.append(_not_analysed(candidate, str(e) or type(e).__name__))
            logger.error("⊘ Not analysed: %s", not_analysed[-1]["reason"])
            logger.debug("Analysis traceback", exc_info=True)
            continue

        autonomous_results.append(analysis)
        if analysis.failure:
            # Its exploitable=False is a default, never a verdict.
            total_failed += 1
            not_analysed.append(_not_analysed(candidate, analysis.failure))
            logger.error("⊘ Not analysed: %s", not_analysed[-1]["reason"])
            continue
        total_analyzed += 1
        if analysis.undecided:
            total_undecided += 1
            logger.warning("⊘ No verdict: the model did not say whether this is exploitable")
            continue
        if analysis.exploit_code and analysis.save_failure is not None:
            unsaved_exploits.append(analysis.save_failure)
        elif analysis.exploit_code:
            total_exploits_generated += 1
            total_exploits_compiled += bool(analysis.exploit_compiled)

        if analysis.exploitable:
            total_exploitable += 1
            logger.info("✓ Exploitable (score: %.2f)", analysis.analysis.exploitability_score)
            if analysis.exploit_code:
                logger.info("  Exploit generated: %d bytes", len(analysis.exploit_code))
                if analysis.exploit_compiled:
                    logger.info("  ✓ Exploit compiled successfully")
                else:
                    logger.info("  ⚠ Exploit failed to compile")
            if analysis.sandbox_failure is not None:
                no_sandbox = analysis.sandbox_failure
                not_analysed += [_not_analysed(rest, f"The sandbox could not start: {no_sandbox}")
                                 for rest in candidates[i:]]
                break
        else:
            logger.info("✗ Not exploitable")

    missing_analysis = " ".join(filter(None, (
        _missing_analysis(not_analysed, len(candidates)), lost_results, _unsaved_exploits(unsaved_exploits))))

    # Save autonomous analysis summary
    short_circuits = getattr(llm_client, "short_circuits", 0)
    summary = {
        "total_findings": scan_result.total_findings,
        "analyzed": total_analyzed,
        "analysis_selection": {
            "candidates": candidate_count,
            "selected": len(candidates),
            "duplicates": duplicate_count,
            "unique": candidate_count - duplicate_count,
            "deferred": candidate_count - duplicate_count - len(candidates),
            "attempted": total_attempted,
            "failed": total_failed,
        },
        "not_analysed": not_analysed,
        "missing_analysis": missing_analysis,
        "undecided": total_undecided,
        "exploitable": total_exploitable,
        "exploits_generated": total_exploits_generated,
        "exploits_compiled": total_exploits_compiled,
        "fast_tier_short_circuits": short_circuits,
        # Refinement/duration provenance: distinguishes "compiled first
        # try" from "compiled after N LLM repairs" and shows where the
        # wall-clock went.
        "findings_needing_refinement": sum(
            1 for r in autonomous_results if r.refinement_iterations
        ),
        "total_refinement_iterations": sum(
            r.refinement_iterations for r in autonomous_results
        ),
        "total_analysis_seconds": round(
            sum(r.total_duration_seconds for r in autonomous_results), 2
        ),
        "scan_result": scan_result.to_dict(),
    }

    summary_file = agent.out_dir / "autonomous_summary.json"
    save_json(summary_file, summary)
    # Future-agent note: post-run reliability memory is additive only; failures
    # inside SAGE hooks must not fail the CodeQL workflow.
    # total_findings > 0 is guaranteed here — the zero-findings path
    # early-returned above (recording "no_findings").
    store_codeql_build_reliability(
        repo_path=args.repo,
        languages=languages or [],
        build_command=args.build_command or "auto",
        auto_detect_outcome="partial" if partial else "success",
        analyses_completed=total_analyzed,
    )

    logger.info("\n✓ Autonomous analysis summary saved: %s", summary_file)

    # Print final summary
    print(f"\n{'=' * 70}")
    print("AUTONOMOUS ANALYSIS SUMMARY")
    print(f"{'=' * 70}")
    print(f"Total findings: {scan_result.total_findings}")
    print(f"Analysed: {total_analyzed}")
    if not_analysed:
        from core.security.log_sanitisation import sanitise_for_terminal
        print(f"Not analysed: {len(not_analysed)} (no verdict on these)")
        # A reason that all share is in the closing sentence only.
        one_reason = len({entry["reason"] for entry in not_analysed}) == 1
        for entry in not_analysed[:MAX_LISTED]:
            line = f"  ⊘ {entry['rule_id']} {entry['file']}:{entry['line']}"
            if not one_reason:
                line += f": {entry['reason']}"
            print(sanitise_for_terminal(line, max_len=1200))
        if len(not_analysed) > MAX_LISTED:
            print(f"  … and {len(not_analysed) - MAX_LISTED} more in autonomous_summary.json")
    if total_undecided:
        print(f"Without a verdict from the model: {total_undecided}")
    print(f"Exploitable: {total_exploitable}")
    print(f"Exploits generated: {total_exploits_generated}")
    print(f"Exploits compiled: {total_exploits_compiled}")
    if short_circuits > 0:
        print(f"Fast-tier saved: {short_circuits} full ANALYSE call{'s' if short_circuits != 1 else ''}")
    print(f"\nOutput: {agent.out_dir}")
    print(f"  Scan results: {len(scan_result.sarif_files)} SARIF files")
    print("  Autonomous analysis: autonomous/")
    if total_exploits_generated:
        print("  Exploits: autonomous/")
    if not args.no_visualizations:
        print("  Visualizations: autonomous/visualizations/")
    if scan_result.missing_coverage:
        print(f"⚠ Partial scan. {scan_result.missing_coverage}")
    for sentence in scan_result.without_build:
        print(f"⚠ {sentence}")
    if missing_analysis:
        print(f"⚠ {missing_analysis}")
    print(f"{'=' * 70}\n")
    if no_sandbox is not None:
        raise no_sandbox
    if missing_analysis:
        # Without a single verdict the analysis has failed; otherwise it only has gaps.
        status = EXIT_CODE_INCOMPLETE if total_analyzed else 1
        if status:
            sys.exit(status)


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="raptor codeql",
        description="RAPTOR CodeQL - Fully Autonomous Security Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Fully autonomous (auto-detect + analyze + exploit)
  python3 raptor_codeql.py --repo /path/to/code

  # Scan only (no autonomous analysis)
  python3 raptor_codeql.py --repo /path/to/code --scan-only

  # With custom build command
  python3 raptor_codeql.py --repo /path/to/code --languages java \\
    --build-command "mvn clean compile -DskipTests"

  # Analyze up to 20 findings
  python3 raptor_codeql.py --repo /path/to/code --max-findings 20
        """
    )

    parser.add_argument("--repo", required=True, help="Repository path")
    parser.add_argument("--languages", help="Comma-separated languages")
    parser.add_argument("--build-command", help="Custom build command (implies a traced build for that language)")
    parser.add_argument(
        "--traced-build", action="store_true",
        help="Opt into traced-build C/C++ extraction. Default is buildless "
             "(--build-mode=none, CodeQL >= 2.16): the repo's build scripts "
             "never execute. Traced builds run repo-controlled code under "
             "the sandbox — only use on repos you trust.",
    )
    parser.add_argument(
        "--no-traced-build", action="store_true",
        help="Force buildless extraction for this run, overriding both "
             "--traced-build and the active project's 'build' trust "
             "marker (raptor project trust build).",
    )
    parser.add_argument("--out", help="Output directory")
    parser.add_argument(
        "--project", default=None, metavar="NAME",
        help="Pin this run to the named project (precedence over the "
             "session binding and the last-activated default). '-' = "
             "explicitly projectless. Invalid values are a hard error, "
             "never a fallback.",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Make the CodeQL database again even if a saved one fits. Slow: "
             "5 to 30 minutes for a large project. Without it, a saved "
             "database is used only if every file of the project has the same "
             "content, so an edit never needs this. Use it when something "
             "outside the project changed, such as system headers.",
    )
    parser.add_argument("--extended", action="store_true", help="Use extended security suites")
    parser.add_argument("--min-files", type=int, default=3, help="Min files to detect language")
    parser.add_argument("--codeql-cli", help="Path to CodeQL CLI")
    parser.add_argument(
        "--no-iris-tier1", action="store_true",
        help="Skip the IRIS Tier 1 in-repo LocalFlowSource pack analysis "
             "for this run (flips RaptorConfig.IRIS_TIER1_ENABLED). Use "
             "when the in-repo packs produce noise on a specific target "
             "or when comparing stdlib-only vs LocalFlowSource verdicts.",
    )
    parser.add_argument(
        "--no-curated-queries", action="store_true",
        help="Skip the curated in-repo query pass "
             "(engine/codeql/queries/<lang>/) for this run (flips "
             "RaptorConfig.CODEQL_CURATED_ENABLED). Use when a curated "
             "query produces noise on a specific target or when "
             "comparing standard-suite-only verdicts.",
    )
    parser.add_argument(
        "--no-learned-models", action="store_true",
        help="Skip the learned-models measurement pass (IRIS taint "
             "specs emitted as a models-as-data pack, baseline vs "
             "augmented diff; flips "
             "RaptorConfig.CODEQL_LEARNED_MODELS_ENABLED).",
    )
    parser.add_argument(
        "--taint-crossfile-mad", action="store_true",
        help="Stage the taint seed packs (plus the project's "
             "operator-grade IRIS taint specs) as models-as-data "
             "extension packs on the standard python/javascript "
             "suites, and write taint-mad-augmentation.json naming "
             "the augmented sink surfaces (flips "
             "RaptorConfig.CODEQL_TAINT_MAD_ENABLED). Additive "
             "detection only; default off.",
    )
    parser.add_argument(
        "--threat-models",
        help="Comma-separated CodeQL threat models to enable on the "
             "standard suite for this run (default: local — enables "
             "environment/commandargs/stdin/file/database source kinds "
             "on stock queries). Skipped automatically on CLIs older "
             "than 2.15.3.",
    )
    parser.add_argument(
        "--no-threat-models", action="store_true",
        help="Do not pass any --threat-model flag to codeql database "
             "analyze for this run (stock remote-only source models).",
    )
    parser.add_argument("--scan-only", action="store_true", help="Scan only (skip autonomous analysis)")
    parser.add_argument(
        "--allow-unreachable",
        action="store_true",
        help=(
            "Disable the reachability prefilter's NOT_CALLED short-"
            "circuit. Full LLM analysis runs on dead-code findings "
            "instead of being skipped. Use for in-isolation review "
            "(CTF / vendor snippet / exploit research / intentional "
            "dead-code audit). UNCERTAIN cases always flow through "
            "regardless of this flag."
        ),
    )
    parser.add_argument(
        "--target-kind",
        choices=("auto", "library", "hybrid", "application"),
        default="auto",
        help=(
            "Classify the target: 'library'/'hybrid' treat exported/public "
            "symbols as reachable entry points (a library's API is reachable "
            "by external consumers), 'application' does not. 'auto' (default) "
            "classifies from package manifests. Sets RAPTOR_TARGET_KIND. See "
            "raptor_agentic.py for detail."
        ),
    )
    from core.analysis.binary_oracle_cli import add_binary_args
    add_binary_args(parser)
    # Sanitizer-cut value-bound suppression mode (review #4, PR #794).
    from core.dataflow import sanitizer_cut_config
    sanitizer_cut_config.add_cli_arguments(parser)
    # ``--max-findings`` default 20 is intentionally HIGHER than
    # ``raptor_agentic.py``'s default 10: codeql-only mode does one
    # pass per finding (filter + summarise), while agentic does the
    # full multi-pass LLM analysis chain — which costs ~3-5x more
    # per finding. Keep the two defaults aligned with their cost
    # envelopes; operators who want the same ceiling pass
    # ``--max-findings 20`` to agentic explicitly.
    parser.add_argument("--max-findings", type=int, default=20, help="Max findings to analyze (default: 20; agentic default is 10 due to higher per-finding LLM cost)")
    parser.add_argument("--no-visualizations", action="store_true", help="Disable dataflow visualizations")
    parser.add_argument("--trust-repo", action="store_true",
                        help="Trust the target repo's config and skip safety checks "
                             "(.claude/settings*.json, .mcp.json, codeql-pack.yml, "
                             "qlpack.yml, .github/codeql/codeql-config.yml).")
    parser.add_argument("--no-trust-repo", action="store_true",
                        help="Keep the strict trust checks for this run, "
                             "overriding both --trust-repo and the active "
                             "project's 'config' trust marker "
                             "(raptor project trust config).")
    parser.add_argument(
        "--phase-timeout", type=int,
        default=RaptorConfig.CODEQL_TIMEOUT, metavar="SECONDS",
        help=(
            "Wall-clock timeout in seconds for the CodeQL database "
            "creation phase. Default: %(default)s (sourced from "
            "RaptorConfig.CODEQL_TIMEOUT). Set to 0 to disable the "
            "timeout entirely — useful for kernel-scale targets where "
            "DB extraction can take hours; the sandbox's CPU limit (about "
            "an hour per process) then still applies, unless cpu_seconds in "
            "~/.config/raptor/sandbox.json is raised or 0. "
            "The query-execution phase "
            "uses RaptorConfig.CODEQL_ANALYZE_TIMEOUT separately."
        ),
    )

    from core.sandbox import add_cli_args, apply_cli_args
    add_cli_args(parser)
    from core.reporting.options import add_report_arguments, options_from_args
    add_report_arguments(parser)
    args = parser.parse_args()
    options_from_args(args, parser)
    if args.project is not None:
        from core.run.pin import set_process_project
        set_process_project(args.project)
    # Apply --phase-timeout to the framework-wide RaptorConfig.CODEQL_TIMEOUT
    # so package-internal subprocess calls in
    # ``packages/codeql/database_manager.py`` pick up the override
    # without per-call plumbing. Same pattern intended for
    # /agentic + /fuzz: entry-point CLI flag mutates the named
    # RaptorConfig constant once at startup.
    if args.phase_timeout != RaptorConfig.CODEQL_TIMEOUT:
        RaptorConfig.CODEQL_TIMEOUT = args.phase_timeout if args.phase_timeout > 0 else None
    # --target-kind → RAPTOR_TARGET_KIND (inventory's library-mode override).
    # 'auto' leaves it unset (per-target detection). See raptor_agentic.py.
    if getattr(args, "target_kind", "auto") != "auto":
        os.environ[RaptorConfig.ENV_TARGET_KIND] = args.target_kind
    else:
        # No per-run flag: the active project's persisted target-kind
        # setting fills in (env > flag > setting > auto; one-target
        # rule applies). See core.project.trust.apply_project_target_kind.
        from core.project.trust import apply_project_target_kind
        apply_project_target_kind(args)
    # --sanitizer-cut → resolve + export so the dataflow gate (in-proc
    # and any analysis subprocess) sees a consistent mode (review #4).
    _sc = sanitizer_cut_config.configure_from_args(
        args, run_dir=args.out, export_env=True,
    )
    if _sc is not None:
        logger.info("Sanitizer-cut mode: %s", _sc.mode)
    # All ``--binary`` / ``--binary-auto`` / ``--binary-edges`` plumbing
    # lives in the shared CLI helper — explicit path validation,
    # auto-detect walk, active-project binary layering, RaptorConfig
    # mutation, and the no-leak-across-runs guarantee. raptor_agentic.py
    # uses the same call site to keep behaviour aligned.
    from core.analysis.binary_oracle_cli import apply_to_config, missing_edges_notice
    apply_to_config(args, Path(args.repo), parser=parser)
    no_edges = missing_edges_notice(args)
    if no_edges:
        print(f"⚠️  {no_edges}", file=sys.stderr)
    # Project trust markers (schema v4): resolve the active project's
    # 'config' / 'build' markers into args.trust_repo / args.traced_build.
    # Per-run flags always win (negative > positive > marker > off);
    # a banner line prints when a marker affects this run. Mirrors the
    # persisted-binaries loading path above.
    from core.project.trust import (
        apply_project_sandbox_floor,
        apply_project_trust_flags,
    )
    apply_project_trust_flags(args)
    # set_trust_override BEFORE apply_cli_args. apply_cli_args
    # may invoke trust-checks downstream (e.g. when validating
    # caller-supplied paths against project trust state). Pre-fix
    # the trust override was set AFTER apply_cli_args, so any
    # trust check fired during arg-application saw the default
    # (untrusted) state and could refuse the operation despite
    # the operator having explicitly passed --trust-repo. Move
    # the override setup before apply_cli_args.
    if getattr(args, "trust_repo", False):
        # Umbrella flag: every target-repo trust check honours the same
        # operator-set override. New checks added here must keep this
        # list in sync.
        from core.security.cc_trust import set_trust_override as _cc_set
        from core.security.codeql_trust import set_trust_override as _ql_set
        _cc_set(True)
        _ql_set(True)
    apply_cli_args(args, parser=parser)
    # Project sandbox-floor consent: consumed at run start like the
    # trust markers (one-target rule included); the per-run
    # --sandbox-floor flag wins in both directions at floor
    # resolution inside core.sandbox. AFTER apply_cli_args so an
    # operator-disabled sandbox skips the consent (and its banner)
    # instead of claiming a consent the disable moots.
    apply_project_sandbox_floor(args)

    try:
        try:
            run_autonomous_workflow(args)
        finally:
            # Below the summary, whichever way the run ends.
            if no_edges:
                print(f"⚠️  {no_edges}")
    except KeyboardInterrupt:
        print("\n\nWorkflow interrupted by user")
        sys.exit(130)
    except SandboxSetupError as e:
        # Fail loud with the actionable message — the analysis did NOT run,
        # so never let it look like a clean pass. The detail can quote
        # target-derived bytes (paths, tool output from preparing the
        # environment) — escape control/bidi bytes, keep the multi-line
        # guidance readable.
        from core.security.log_sanitisation import escape_nonprintable
        print(
            "\n✗ Run aborted — sandbox isolation could not engage.\n"
            f"{escape_nonprintable(str(e), preserve_newlines=True)}",
            file=sys.stderr,
        )
        sys.exit(SANDBOX_ENGAGE_EXIT_CODE)
    except Exception as e:
        # One-line error at ERROR; the full traceback only at DEBUG so the
        # console (INFO) shows the designed message, not a stack dump.
        logger.error("Fatal error: %s", e)
        logger.debug("Fatal error traceback", exc_info=True)
        # Exception text routinely quotes scanned-repo bytes — scrub
        # before the operator's terminal.
        from core.security.log_sanitisation import sanitise_for_terminal
        print(
            f"\n✗ Fatal error: {sanitise_for_terminal(str(e), max_len=500)}",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
