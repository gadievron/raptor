"""CLI entrypoint for ``raptor-sca``.

Commands:

    raptor-sca <target>                          Scan a project
    raptor-sca fix <target>                      Scan + fix CVEs + tighten pins
    raptor-sca fix <target> --cve-only           Fix CVEs only (no hygiene)
    raptor-sca fix <target> --harden             Upgrade to latest safe versions
    raptor-sca fix --findings <path>             Reuse existing scan (CVE-only)
    raptor-sca check <eco> <name> <version>      Pre-install safety verdict
    raptor-sca upgrade <eco> <name> <from> <to>  Upgrade impact comparison
    raptor-sca diff <baseline> <current>         Delta between two scan runs

Utilities:

    raptor-sca verify <target> --proposed <dir>  Confirm proposed fixes are safe
    raptor-sca health                            Registry reachability check
    raptor-sca purl <eco> <name> <version>       Print canonical Package URL
    raptor-sca render <findings.json>            Re-emit report.md / SARIF
    raptor-sca sbom <command>                    SBOM inventory, notices and upgrade workflows

The default (no subcommand) is ``scan`` — the full analyse pipeline.

Outputs (scan):

    <out>/findings.json    canonical schema, consumed by the rest of RAPTOR
    <out>/report.md        human-readable summary
    <out>/sbom.cdx.json    CycloneDX 1.5 SBOM with VEX block

Exit codes:
    0 — subcommand completed successfully.
    1 — scan: --fail-on-* CI-gate threshold breached; fix: major-version
        bumps blocked (review needed); upgrade: mixed/regression;
        check: review needed; diff: new findings.
    2 — invalid arguments; check: block.
    3 — unrecoverable internal error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError
from core.security.log_sanitisation import sanitise_for_terminal as _sft
from core.logging import configure_cli_logging

from .pipeline import run_sca
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

logger = logging.getLogger(__name__)

SUBCOMMANDS = ("fix", "check", "upgrade", "diff",
               "verify", "health", "purl", "render",
               "clean-cache", "dt-push", "suppress", "bump",
               "fingerprint", "triage", "fix-diff", "sbom")
_SUBCOMMANDS = SUBCOMMANDS  # backcompat alias for internal callers


def main(argv: Sequence[str] | None = None) -> int:
    """CLI main; returns process exit code (0 on success)."""
    raw = list(sys.argv[1:] if argv is None else argv)
    sub, rest = _split_subcommand(raw)
    return _dispatch(sub, rest)


# ---------------------------------------------------------------------------
# Subcommand dispatch
# ---------------------------------------------------------------------------

def _split_subcommand(argv: Sequence[str]) -> tuple[str, list[str]]:
    """Return (subcommand, remaining_args).

    If the first arg matches a known subcommand it's consumed; otherwise
    we default to ``scan`` and leave the args alone — that's how a
    bare ``raptor-sca <target>`` invocation routes to the scan path.
    """
    if argv and argv[0] in _SUBCOMMANDS:
        return argv[0], list(argv[1:])
    return "scan", list(argv)


def _dispatch(subcommand: str, argv: list[str]) -> int:
    if subcommand == "scan":
        return _run_analyse(argv)
    if subcommand == "fix":
        return _dispatch_fix(argv)
    if subcommand == "check":
        from . import review
        return review.main(argv)
    if subcommand == "upgrade":
        from . import whatif
        return whatif.main(argv)
    if subcommand == "diff":
        from . import diff
        return diff.main(argv)
    if subcommand == "verify":
        from . import verify
        return verify.main(argv)
    if subcommand == "health":
        from . import health
        return health.main(argv)
    if subcommand == "purl":
        from . import purl
        return purl.main(argv)
    if subcommand == "render":
        from . import render
        return render.main(argv)
    if subcommand == "clean-cache":
        from . import clean_cache
        return clean_cache.main(argv)
    if subcommand == "dt-push":
        from . import dependency_track
        return dependency_track.main(argv)
    if subcommand == "suppress":
        from . import suppress_cli
        return suppress_cli.main(argv)
    if subcommand == "bump":
        from .bump import cli as bump_cli
        return bump_cli.main(argv)
    if subcommand == "fingerprint":
        from . import fingerprint_cli
        return fingerprint_cli.main(argv)
    if subcommand == "triage":
        from .supply_chain import typosquat_audit
        return typosquat_audit.main(argv)
    if subcommand == "sbom":
        from .sbom_inventory import cli as sbom_cli
        return sbom_cli.main(argv)
    if subcommand == "fix-diff":
        from . import fix_diff
        return fix_diff.main(argv)
    print(f"raptor-sca: unknown subcommand {subcommand!r}", file=sys.stderr)
    return 2


def _dispatch_fix(argv: list[str]) -> int:
    """Route ``fix`` to the right backend based on flags.

    update.py (--cve-only) uses ``--target <path>`` instead of a positional
    arg, so we translate the positional target when routing there.
    ``--findings`` implies ``--cve-only`` since only update.py supports it.
    """
    has_cve_only = "--cve-only" in argv
    has_harden = "--harden" in argv
    has_findings = "--findings" in argv

    if (has_cve_only or has_findings) and has_harden:
        print("raptor-sca fix: --cve-only/--findings and --harden are mutually exclusive",
              file=sys.stderr)
        return 2

    if has_cve_only or has_findings:
        from . import update
        try:
            translated = _positional_to_target_flag([a for a in argv if a != "--cve-only"])
        except ValueError as error:
            print("raptor-sca fix: " + _sft(str(error)), file=sys.stderr)
            return 2
        return update.main(translated)
    if has_harden:
        from . import harden
        return harden.main([a for a in argv if a != "--harden"])
    from . import optimise
    return optimise.main(argv)


def _positional_to_target_flag(argv: list[str]) -> list[str]:
    """Convert a bare positional path to ``--target <path>`` for update.py.

    update.py uses a mutually-exclusive group (``--findings`` | ``--target``)
    instead of a positional argument, so ``fix /path --cve-only`` needs the
    positional translated.

    A positional target together with ``--findings`` is an input error.
    """
    if "--target" in argv:
        return argv
    has_findings = "--findings" in argv
    # Every update.py flag that consumes a value — a value missing here
    # gets mistaken for the positional target (``--format pr-comment``
    # would become ``--target pr-comment``) or silently swallowed.
    # Derived from update.py's own parser: the hand-typed copy this
    # replaces had already drifted (no ``--exclude``).
    from .update import value_flags
    _VALUE_FLAGS = value_flags()
    out: list[str] = []
    expect_value = False
    for arg in argv:
        if expect_value:
            out.append(arg)
            expect_value = False
            continue
        if arg in _VALUE_FLAGS:
            out.append(arg)
            expect_value = True
            continue
        if not arg.startswith("-") and "--target" not in out:
            if has_findings:
                raise ValueError("choose a positional target or --findings, not both")
            out.extend(["--target", arg])
        else:
            out.append(arg)
    return out


# ---------------------------------------------------------------------------
# analyse — the default mechanical pipeline
# ---------------------------------------------------------------------------

def _run_analyse(argv: list[str]) -> int:
    args = _parse_analyse_args(argv)
    _configure_logging(args.verbose)

    # --no-llm umbrella handled by apply_no_llm_umbrella() below —
    # the single owner of the per-stage switch mapping (a second inline
    # copy here drifted silently whenever a stage was added).

    target = Path(args.target).resolve()
    if not target.exists():
        logger.error("raptor-sca: target does not exist: %s", target)
        return 2
    if not target.is_dir():
        logger.error("raptor-sca: target is not a directory: %s", target)
        return 2

    from ._scan_args import effective_scan_plan
    try:
        plan = effective_scan_plan(args, target)
    except ValueError as error:
        logger.error("raptor-sca: %s", error)
        return 2
    if args.explain_plan:
        from core.json import dumps_artifact
        print(dumps_artifact(plan, ensure_ascii=True))
        return 0
    output_dir = _resolve_output_dir(args.out, prefix="sca")
    output_dir.mkdir(parents=True, exist_ok=True)
    _configure_logging(args.verbose, log_dir=output_dir)

    # ``options_from_args`` resolves the repo-trust umbrella
    # (``--no-trust-repo`` > ``--trust-repo`` > project ``config``
    # marker > off) and propagates the resolved value to the
    # process-wide ``cc_trust`` / ``codeql_trust`` overrides, so the
    # pipeline and the process-wide gates always agree. Do NOT set
    # the overrides from the raw flag here — the raw-flag path missed
    # marker-implied trust and mishandled ``--trust-repo
    # --no-trust-repo`` (pipeline untrusted, override trusted).
    from ._scan_args import apply_no_llm_umbrella, options_from_args
    apply_no_llm_umbrella(args)
    options = options_from_args(args)

    try:
        result = run_sca(target=target, output_dir=output_dir, options=options)
    except Exception:
        # Surface which pipeline phase died so operators don't have
        # to read the traceback to know whether it was an OSV lookup,
        # reachability scan, LLM review, etc. Phase descriptions
        # carry one-line operator-facing context.
        from core.progress import last_stage_name

        from .pipeline_phases import describe_phase
        stage = last_stage_name()
        if stage:
            ctx = describe_phase(stage)
            msg = (f"raptor-sca: unrecoverable error during {stage} "
                    f"({ctx})" if ctx
                    else f"raptor-sca: unrecoverable error during {stage}")
        else:
            msg = "raptor-sca: unrecoverable error during run"
        logger.exception(msg)
        return 3

    if args.baseline:
        try:
            _emit_baseline_delta(
                baseline_path=Path(args.baseline).resolve(),
                current_findings=output_dir / "findings.json",
                output_dir=output_dir,
                emit_pr_comment=args.pr_comment,
                pr_comment_label=args.pr_comment_label,
            )
        except Exception:
            logger.exception("raptor-sca: baseline delta computation failed")
            # Don't fail the run; the primary findings.json is fine.

    _print_summary(result)

    # CI-gate threshold evaluation — only fires when --fail-on-* set.
    from .thresholds import (
        cfg_from_args,
        print_result,
    )
    from .thresholds import (
        evaluate as eval_thresholds,
    )
    cfg = cfg_from_args(args)
    if cfg.is_active:
        from .finding_stream import FindingsFile
        from .kinds import MAX_SELF_FINDINGS_BYTES
        try:
            passed, fails = eval_thresholds(FindingsFile(output_dir / "findings.json", max_bytes=MAX_SELF_FINDINGS_BYTES), cfg)
        except (OSError, ValueError) as error:
            logger.error("raptor-sca: invalid findings for threshold evaluation: %s", error)
            return 3
        print_result(passed, fails)
        return 0 if passed else 1

    return 0


def _emit_baseline_delta(
    *,
    baseline_path: Path,
    current_findings: Path,
    output_dir: Path,
    emit_pr_comment: bool = False,
    pr_comment_label: str | None = None,
) -> None:
    """Write ``baseline-delta.json`` + ``baseline-delta.md`` showing the
    NEW/CLEARED/CHANGED set since ``baseline_path``.

    Reuses the existing ``diff.compute_delta`` machinery so the delta
    semantics are consistent with the standalone ``raptor-sca diff`` command.

    When ``emit_pr_comment`` is True, also writes ``pr-comment.md`` —
    a tight GitHub-flavoured comment intended to be piped to ``gh pr
    comment --body-file``. ``pr_comment_label`` overrides the header
    label (default: ``raptor-sca``).
    """

    from core.json import save_json

    from .diff import (
        _delta_to_dict,
        _render_markdown,
        compute_delta,
        render_pr_comment,
    )

    if not baseline_path.exists():
        logger.warning("raptor-sca: baseline %s not found; skipping delta",
                       baseline_path)
        return

    try:
        from .finding_stream import FindingsFile
        from .kinds import MAX_FINDINGS_BYTES, MAX_SELF_FINDINGS_BYTES
        # Keep distinct limits for operator input and this run's own output.
        # The comparison retains indexed rows, but not whole JSON text buffers.
        delta = compute_delta(FindingsFile(baseline_path, max_bytes=MAX_FINDINGS_BYTES),
                              FindingsFile(current_findings, max_bytes=MAX_SELF_FINDINGS_BYTES))
    except (ValueError, OSError) as exc:
        logger.warning("raptor-sca: cannot read baseline/findings: %s", exc)
        return
    save_json(output_dir / "baseline-delta.json", _delta_to_dict(delta), stream=True)
    (output_dir / "baseline-delta.md").write_text(
        _render_markdown(str(baseline_path), str(current_findings), delta),
        encoding="utf-8",
    )
    if emit_pr_comment:
        (output_dir / "pr-comment.md").write_text(
            render_pr_comment(delta, repo_label=pr_comment_label),
            encoding="utf-8",
        )
    logger.info(
        "raptor-sca: baseline delta — %d new, %d resolved, "
        "%d persistent, %d suppression-added, %d suppression-lifted",
        len(delta.new), len(delta.resolved), len(delta.persistent),
        len(delta.suppression_added), len(delta.suppression_lifted),
    )


def _parse_analyse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="raptor-sca",
        description="Scan a project for vulnerable dependencies, supply-chain "
                    "red flags, and hygiene issues.",
    )
    parser.add_argument("target", help="path to the project to analyse")
    # Every other scan-mode flag lives in ``_scan_args.add_scan_args``
    # so the libexec/raptor-sca-run entrypoint gets the same flag
    # surface without drift. Adding a new flag here is a bug — add
    # it to ``_scan_args`` instead.
    from ._scan_args import add_scan_args
    add_scan_args(parser)
    args = parser.parse_args(argv)
    from ._scan_args import resolve_report_options
    try:
        resolve_report_options(args)
    except ValueError as exc:
        parser.error(str(exc))
    return args



# ---------------------------------------------------------------------------
# Shared helpers — re-exported for libexec shim + sub-command modules
# ---------------------------------------------------------------------------

def _configure_logging(
    verbosity: int,
    *,
    log_dir: Path | None = None,
) -> None:
    if verbosity <= 0:
        level = logging.WARNING
    elif verbosity == 1:
        level = logging.INFO
    else:
        level = logging.DEBUG
    # configure_cli_logging (not bare basicConfig): the escaping
    # console formatter is the chokepoint that keeps logger-relayed
    # foreign text (resolver stderr, SBOM import errors quoting
    # scanned-repo content) control-byte-free on the operator TTY.
    configure_cli_logging(
        min(level, logging.DEBUG) if log_dir else level,
        fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if log_dir:
        root = logging.getLogger()
        root.setLevel(logging.DEBUG)
        fh = logging.FileHandler(log_dir / "debug.log", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s",
        ))
        root.addHandler(fh)
        for h in root.handlers:
            if isinstance(h, logging.StreamHandler) and h is not fh:
                h.setLevel(level)


def _resolve_output_dir(
    explicit: str | None, *, prefix: str,
) -> Path:
    if explicit:
        return Path(explicit).resolve()
    from core.run.output import unique_run_suffix
    return Path("out") / f"{prefix}-{unique_run_suffix('-')}"


def _print_summary(result) -> None:
    """Print a one-screen analyse-mode summary."""
    from core.security.log_sanitisation import sanitise_for_terminal
    outputs = getattr(result, "report_outputs", None)
    has_report = bool(outputs) if outputs is not None else result.report_path.exists()
    html_path = outputs.get("html") if outputs is not None else (
        result.report_path.with_suffix(".html") if result.report_path.with_suffix(".html").exists() else None)
    lines: list[str] = [
        "",
        f"raptor-sca: target            {result.target}",
        f"raptor-sca: output            {result.output_dir}",
        f"raptor-sca: dependencies      {result.deps_analysed}",
    ]
    from core.json import load_json
    summary = getattr(result, "scan_summary", None) or load_json(result.output_dir / "scan-summary.json", strict=True, max_bytes=1024 * 1024)
    if summary:
        queries = summary["advisory_queries"]
        lines.extend([f"raptor-sca: coverage          {sanitise_for_terminal(str(summary['status']))}",
                      f"raptor-sca: advisory queries  {queries['checked']} checked / {queries['unavailable']} unavailable / {queries['total']} total",
                      f"raptor-sca: parse failures    {summary['parse_failures']}",
                      f"raptor-sca: checked at        {summary['receipt_generated_at']}",
                      "raptor-sca: coverage details  " + str(result.output_dir / "scan-summary.json")])
    sbom_summary = getattr(result, "sbom_summary", None)
    if sbom_summary:
        lines.extend([f"raptor-sca: SBOM packages     {sbom_summary['packages']}",
                      f"raptor-sca: SBOM declarations {sbom_summary['unresolved_declarations']} unresolved",
                      f"raptor-sca: notice evidence   {sbom_summary['notice_verification']}"])
    transitive_line = _format_transitive_line(result)
    if transitive_line is not None:
        lines.append(transitive_line)
    lines.extend([
        f"raptor-sca: vuln findings     {result.vuln_findings}",
        f"raptor-sca: in-KEV            {result.in_kev}",
        f"raptor-sca: supply-chain      {result.supply_chain_findings}",
        f"raptor-sca: hygiene findings  {result.hygiene_findings}",
    ])
    if result.license_findings:
        lines.append(
            f"raptor-sca: license findings  {result.license_findings}"
        )
    if result.llm_reviews_run or result.llm_reviews_failed:
        lines.append(
            f"raptor-sca: LLM reviews       {result.llm_reviews_run} enriched"
            + (f", {result.llm_reviews_failed} failed"
               if result.llm_reviews_failed else ""),
        )
    if result.triage_run:
        lines.append("raptor-sca: LLM triage        done")
    if result.llm_cost > 0:
        lines.append(f"raptor-sca: LLM cost          ${result.llm_cost:.4f}")
    lines.extend([
        (f"raptor-sca: cache             {result.cache_hits} hits / "
         f"{result.cache_misses} misses"),
        f"raptor-sca: findings.json     {result.findings_path}",
        (f"raptor-sca: report            {result.report_path}" if has_report
         else "raptor-sca: full report       disabled or unavailable; see analysis artifacts"),
        *(
            [(f"raptor-sca: report.html       "
              f"{html_path}")]
            if html_path
            else []
        ),
        f"raptor-sca: sbom.cdx.json     {result.sbom_path}",
        f"raptor-sca: findings.sarif    {result.sarif_path}",
        "",
    ])
    sys.stdout.write("\n".join(sanitise_for_terminal(line, max_len=2000) for line in lines))
    sys.stdout.flush()


def _format_transitive_line(result) -> str | None:
    """Compact one-liner about transitive expansion. None when there's
    nothing meaningful to say (no manifests qualified, expansion off
    + no skip reasons worth surfacing).
    """
    statuses = list(result.transitive_statuses)
    if not statuses:
        return None
    if result.transitive_added > 0:
        # Highlight the win — operator can see we expanded coverage.
        n_eco = len({s.ecosystem for s in statuses
                     if s.method in ("cascade_resolver", "metadata_walk")})
        missing = sorted({s.ecosystem for s in statuses
                          if s.incomplete and s.method.startswith("skipped_")})
        gaps = sorted({s.ecosystem for s in statuses if s.incomplete} - set(missing))
        return (f"raptor-sca: transitive        +{result.transitive_added} dep(s) "
                f"across {n_eco} ecosystem(s)"
                + (f"; not resolved: {', '.join(missing)}" if missing else "")
                + (f"; incomplete: {', '.join(gaps)}" if gaps else ""))
    # Nothing was added — surface the most-informative skip reason so
    # operators see why coverage is incomplete. Prefer "toolchain
    # missing" over generic skip messages.
    interesting = [s for s in statuses if s.incomplete]
    if not interesting:
        return None
    by_reason: dict = {}
    for s in interesting:
        by_reason.setdefault(s.reason or "unknown", []).append(s.ecosystem)
    # Pick the reason hit by the most ecosystems for the headline.
    top_reason, top_ecos = max(by_reason.items(), key=lambda kv: len(kv[1]))
    eco_list = ", ".join(sorted(set(top_ecos)))
    others = sorted({s.ecosystem for s in interesting} - set(top_ecos))
    # Resolver error messages can carry embedded newlines (pip's
    # "externally-managed-environment" output is a multi-line block).
    # Collapse whitespace so the summary stays one line. Truncate
    # only at very long lengths — earlier 90-char cap silently hid
    # critical context (e.g., the full path the resolver couldn't
    # find a manifest in). The reason text quotes resolver stderr,
    # which echoes hostile-manifest bytes — escape control characters
    # before the summary reaches the operator terminal (str.split
    # collapses whitespace but passes ESC/C1 through).
    collapsed = _sft(" ".join(top_reason.split()), max_len=200)
    return (f"raptor-sca: transitive        skipped — {collapsed} "
            f"({eco_list})"
            + (f"; not resolved: {', '.join(others)}" if others else ""))


if __name__ == "__main__":               # pragma: no cover — entrypoint
    from core.startup.config_folder import at_process_start
    at_process_start()
    try:
        sys.exit(main())
    except SandboxSetupError as e:
        print(
            f"\nRAPTOR: SCA aborted — sandbox isolation could not engage.\n{e}",
            file=sys.stderr,
        )
        sys.exit(SANDBOX_ENGAGE_EXIT_CODE)
