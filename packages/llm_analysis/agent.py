#!/usr/bin/env python3
"""
RAPTOR Truly Autonomous Security Agent

This agent provides TRUE agentic behaviour with NO templates:
1. LLM-powered vulnerability analysis
2. Context-aware exploit generation
3. Intelligent patch creation
4. Multi-model support (Claude, GPT-4, Ollama/DeepSeek/Qwen)
5. Automatic fallback and cost optimisation

"""

import contextlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from collections import Counter
from collections.abc import Iterable

if __name__ == "__main__":
    # Standalone subprocess (python3 packages/llm_analysis/agent.py,
    # spawned by raptor.py which pins RAPTOR_DIR into the child env).
    # Hard lookup by policy — KeyError if unset; never a guessed
    # fallback path (see CLAUDE.md: Python path safety).
    sys.path.insert(0, os.environ["RAPTOR_DIR"])

# Explicit help needs only argparse; analysis imports stay on the run path.
if __name__ == "__main__" and any(arg in ("--help", "-h") for arg in sys.argv[1:]):
    from packages.llm_analysis.cli import build_parser as _build_cli_parser
    _build_cli_parser().parse_args()

if __name__ == "__main__":
    # Before the process loads a key or starts a child.
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.json import dumps_display
from core.config import RaptorConfig
from core.inventory.lookup import lookup_function as _lookup_function
from core.json import load_json, save_json
from core.llm.cc_adapter import no_claude
from core.llm.client import _is_auth_error
from core.llm.coerce import to_lower_token_safe
from core.llm.config import LLMConfig
from core.llm.context_window import (
    DATAFLOW_STEP_CONTEXT_LINES,
    FINDING_CONTEXT_LINES,
    NO_LINE_INFO_HEAD_LINES,
)
from core.llm.detection import detect_llm_availability
from core.llm.egress import LLMEgressBringupError
from core.llm.providers import ClaudeCodeProvider
from core.llm.task_types import TaskType
from core.llm.transcript import (
    build_llm_client,
    transcript_replay_active,
    transcript_subject,
)
from core.logging import get_logger
from core.paths import confine, strip_file_uri
from core.reporting.outcome import NO_MODEL_NEXT, Gap, mark_left_out
from core.run.finding_status import read_verdict
from core.run.verdict_mac import verified_manual_override
from core.source import read_contained_text_capped, split_lines
from core.source.windows import read_text_line_window_capped
from core.progress import HackerProgress
from core.run.output import unique_run_suffix
from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError
from core.sarif.parser import (
    deduplicate_findings,
    parse_sarif_findings_cached,
)
from packages.llm_analysis.cc_dispatch import _safe_id

logger = get_logger()


def _file_matches_globs(file_path: str, globs: list[str]) -> bool:
    """True if ``file_path`` matches any glob in ``globs`` (fnmatch OR)."""
    import fnmatch as _fnmatch
    return any(_fnmatch.fnmatch(file_path or "", g) for g in globs)


def _finding_rel_path(finding: dict[str, Any]) -> str:
    """Relative path of a finding across the key shapes in play.

    The SARIF parser and the validated-findings importer both emit
    ``file``; some upstream scanners / enrichment layers set
    ``file_path`` instead. Glob filters must accept both — matching on
    ``file_path`` alone silently no-ops every --prefer / --exclude-dir
    filter for SARIF-loaded findings."""
    return str(finding.get("file_path") or finding.get("file") or "")


def _finding_coords(finding: dict[str, Any]) -> tuple[str, str, int]:
    """Resolve ``(relative_path, function_name, line)`` for a finding
    across the key shapes in play.

    SARIF-parser and validated-import findings carry ``file`` +
    ``startLine``; some upstream producers set ``file_path`` /
    ``function`` / ``line`` / ``start_line`` directly; the inventory
    enrichment stores the resolved function name under
    ``metadata["name"]`` (the same binding order the guard-dominance
    and fail-open chokepoints use). The pre-flight chokepoints and the
    SAGE verdict loop must all read through this helper — reading only
    ``finding["function"]`` / ``finding["line"]`` makes them silent
    no-ops on pipeline findings.

    Missing pieces resolve to ``""`` / ``0`` — callers gate on
    truthiness.
    """
    meta = finding.get("metadata") or {}
    rel = _finding_rel_path(finding)
    fn = (
        finding.get("function")
        or meta.get("function_name")
        or meta.get("name")
        or ""
    )
    line_raw = finding.get("line")
    if line_raw is None:
        line_raw = finding.get("startLine")
    if line_raw is None:
        line_raw = finding.get("start_line")
    try:
        line = int(line_raw or 0)
    except (TypeError, ValueError):
        line = 0
    return rel, str(fn), line


def _suppressed_result_dict(
    vuln: "VulnerabilityContext", status: str, skip_reason: str,
) -> dict[str, Any]:
    """Report record for a chokepoint-suppressed finding.

    The pre-flight chokepoints are explicit disqualifiers, never
    silent drops: a suppressed finding must still land in the report's
    ``results`` list — carrying its synthesized analysis receipt
    (harness_evidence / reachability verdict / guard-dominance or
    fail-open receipt) plus an explicit skip status — so
    ``analyzed`` / ``prepped`` / ``results`` counters agree, prep-mode
    consumers see the per-finding disqualifier, and report readers
    can tell WHY the LLM never ran.
    """
    from core.run.finding_status import set_status
    record = vuln.to_dict()
    set_status(record, status, skip_reason=skip_reason)
    return record


def apply_prefer_globs(
    findings: list[dict[str, Any]],
    prefer_globs: list[str] | None,
) -> list[dict[str, Any]]:
    """Re-bucket findings: matches sort to the front, others keep their
    relative order. Stable within each bucket so existing ordering
    (dataflow-prioritised, then SARIF-order) survives — operator can
    tell from a diff which findings shifted positions on a re-run.

    No-op when ``prefer_globs`` is None/empty. Findings with no
    path key (``file`` / ``file_path``) are treated as non-matching
    and end up in the ``others`` bucket — the empty-string fnmatch
    against any non-empty glob returns False, so they stay where
    they were.
    """
    if not prefer_globs:
        return findings
    preferred: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for f in findings:
        if _file_matches_globs(_finding_rel_path(f), prefer_globs):
            preferred.append(f)
        else:
            others.append(f)
    return preferred + others


#: Producer identity of the cross-file taint engine — the ``tool``
#: field its scan-shaped findings and SARIF driver carry. Kept as a
#: local constant (rather than importing ``core.taint``) so the
#: analysis agent's import graph stays taint-free; a pinning test
#: asserts it matches ``core.taint.emission.PRODUCER``.
_TAINT_PRODUCER = "taint-crossfile"


def apply_producer_fair_share(
    findings: list[dict[str, Any]],
    max_findings: int,
) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    """Per-producer fair-share interleave for a binding findings cap.

    The prioritisation above this point fronts EVERY dataflow-carrying
    finding before the ``max_findings`` truncation, so a path-emitting
    producer (the cross-file taint engine, whose findings ALL carry
    dataflow) could displace every other producer's findings wholesale
    at a binding cap. This reorders the queue round-robin by producer
    (``tool`` field), each producer contributing in its OWN existing
    priority order (dataflow-first, prefer-glob-fronted) — so any
    cap-length prefix contains a fair share of every producer.

    Deliberately conservative — the input list is returned UNCHANGED
    (same object, no reorder, ``None`` counts) whenever there is no
    contention or no taint producer in play:

    * ``max_findings`` doesn't bind (cap <= 0 or fewer findings), or
    * fewer than two distinct producers are present, or
    * no finding carries the taint producer's ``tool`` — the interleave
      is scoped to runs where the path-flooding producer participates;
      scanner-only runs keep byte-identical prioritisation.

    Returns ``(findings, deferred_by_producer)`` where the dict counts,
    per producer, the findings the interleave leaves BEYOND the cap
    window (the ones a subsequent ``[:max_findings]`` truncation
    defers). ``None`` when the interleave did not fire.
    """
    if max_findings <= 0 or len(findings) <= max_findings:
        return findings, None
    producer_order: list[str] = []
    queues: dict[str, list[dict[str, Any]]] = {}
    has_taint = False
    for f in findings:
        producer = f.get("tool") or "unknown"
        if not isinstance(producer, str):
            producer = "unknown"
        if producer == _TAINT_PRODUCER:
            has_taint = True
        if producer not in queues:
            producer_order.append(producer)
            queues[producer] = []
        queues[producer].append(f)
    if not has_taint or len(producer_order) < 2:
        return findings, None

    interleaved: list[dict[str, Any]] = []
    cursors = {p: 0 for p in producer_order}
    while len(interleaved) < len(findings):
        for producer in producer_order:
            queue = queues[producer]
            cursor = cursors[producer]
            if cursor < len(queue):
                interleaved.append(queue[cursor])
                cursors[producer] = cursor + 1

    deferred: dict[str, int] = {}
    for f in interleaved[max_findings:]:
        producer = f.get("tool") or "unknown"
        if not isinstance(producer, str):
            producer = "unknown"
        deferred[producer] = deferred.get(producer, 0) + 1
    return interleaved, deferred


def _dir_to_glob(d: str) -> str:
    """Convert a catalog directory path (``src/http``) to an
    fnmatch glob that matches files inside it (``src/http/*``).
    Already-glob entries (``src/device/sysdep_*``) pass through
    unchanged.

    fnmatch ``*`` is greedy across ``/`` (per Python's
    ``fnmatch.translate``), so ``src/http/*`` matches both
    ``src/http/server.c`` AND ``src/http/foo/bar.c`` — no need
    for ``src/http/**`` or similar.
    """
    if "*" in d:
        return d
    return d.rstrip("/") + "/*"


def resolve_prefer_globs(
    operator_globs: list[str] | None,
    repo_path: Path | None,
) -> tuple:
    """Resolve the effective attack-surface prefer-globs for an
    /agentic run. Operator-supplied globs win unconditionally;
    when absent, fall back to the target-type catalog's
    ``attack_surface.high_priority_dirs`` for the matched target
    type.

    Returns ``(effective_globs, source_label)`` where
    ``source_label`` is for the operator-facing log line
    (``--prefer`` or ``catalog '<name>'``); both are None when
    neither operator nor catalog supplied anything (operator
    didn't pass --prefer AND no catalog entry matched, or repo_path
    is missing entirely).

    Module-level (rather than agent-method) so unit tests can
    drive it without instantiating the full AutonomousSecurityAgentV2
    (which pulls in LLMConfig, scorecard, sandbox, etc.).
    """
    if operator_globs:
        return list(operator_globs), "--prefer"
    if not repo_path:
        return None, None
    try:
        from core.run.target_types import load
        entry = load(Path(repo_path))
    except Exception:  # noqa: BLE001
        # Catalog substrate is best-effort; never fail the agent
        # on a catalog-load issue.
        return None, None
    if entry is None or not entry.attack_surface_high:
        return None, None
    globs = [_dir_to_glob(d) for d in entry.attack_surface_high]
    return globs, f"catalog '{entry.name}'"


def apply_exclude_dir_globs(
    findings: list[dict[str, Any]],
    exclude_globs: list[str] | None,
) -> list[dict[str, Any]]:
    """Drop findings whose path (``file`` / ``file_path``) matches any
    glob in ``exclude_globs``. Order-preserving. Operator escape hatch
    for cases the structural filters (binary-oracle, dataflow priority)
    can't help with: vendored third-party code in the target tree,
    test fixtures, generated dirs.

    No-op when ``exclude_globs`` is None/empty. Findings with no
    path key are kept (defensively — operator excludes shouldn't
    accidentally drop findings whose path metadata is malformed; if
    that happens the operator wants to see them, not have them
    silently filtered).
    """
    if not exclude_globs:
        return findings
    return [
        f for f in findings
        if not _file_matches_globs(_finding_rel_path(f), exclude_globs)
    ]


def _enrich_finding_with_ast_view(
    finding: dict[str, Any], repo_path: Path,
) -> None:
    """Attach a compact per-function AST view to ``finding["ast_view"]``.

    Mutates ``finding`` in-place. Idempotent — a pre-existing
    ``ast_view`` is preserved (caller-supplied or earlier-run wins).
    Best-effort: parse failure / unsupported language / function not
    in inventory / file missing all leave ``finding["ast_view"]``
    unset and the prompt builder's ``ast-view`` block is skipped.

    Function name resolution order:
      1. ``finding["metadata"]["name"]`` (set by the inventory
         enrichment block that runs just before this).
      2. ``finding["function"]`` (some scanners set this directly).
      3. Otherwise → no enrichment.

    File-path resolution:
      * Absolute paths pass through.
      * Relative paths resolve under ``repo_path``.

    Runs once per finding before any LLM call sees it; the four
    analysis-family tasks (Analysis, Consensus, Judge, Retry) all
    share the result via
    ``build_analysis_prompt_bundle_from_finding`` reading
    ``finding["ast_view"]``.
    """
    if finding.get("ast_view"):
        return
    fpath = finding.get("file_path") or finding.get("file") or ""
    fline = (
        finding.get("start_line")
        if finding.get("start_line") is not None
        else finding.get("startLine", 0)
    )
    metadata = finding.get("metadata") or {}
    function_name = (
        metadata.get("name")
        or finding.get("function")
        or ""
    )
    if not (function_name and fpath):
        return
    try:
        # Lazy-import keeps the agent.py module load light when
        # core.ast / tree-sitter grammars aren't installed (the
        # ImportError shouldn't break the whole agent).
        from core.ast import view as _view
    except ImportError:
        logger.debug("ast_view enrichment: core.ast not importable")
        return
    try:
        fp = Path(fpath)
        if not fp.is_absolute():
            fp = repo_path / fp
        fv = _view(fp, function_name, at_line=fline)
        if fv is not None:
            finding["ast_view"] = fv.to_dict()
    except Exception:
        logger.debug(
            "ast_view enrichment failed for %s:%s %s",
            fpath, fline, function_name,
            exc_info=True,
        )


def _enrich_finding_context(
    finding: dict[str, Any],
    checklist: dict[str, Any] | None,
    repo_path: Path,
    graph_db_path: Path | None,
) -> None:
    """Attach per-finding context before analysis. Mutates ``finding``.

    Three independent, read-only-input enrichments:
      1. Function metadata from the inventory checklist (name /
         priority merge).
      2. Graph memory from prior /understand runs (sqlite, one
         connection per query).
      3. The compact AST view (``_enrich_finding_with_ast_view``).

    Thread-safe: every shared input is read-only here (the checklist
    lookup index is lock-protected, the graph store opens a fresh
    connection per call, the tree-sitter parser cache is per-thread);
    the only mutation is this finding's own dict.
    """
    # Attach function metadata from inventory checklist.
    # Gate on missing "name" (not missing metadata dict):
    # upstream parsers may pre-populate metadata with
    # class/attribute fields but omit the function name,
    # and synthesis needs name to build a seed.
    existing_meta = finding.get("metadata") or {}
    if checklist and not existing_meta.get("name"):
        fpath = finding.get("file_path") or finding.get("file") or ""
        sl = finding.get("start_line")
        fline = (
            sl if sl is not None
            else finding.get("startLine", 0)
        )
        func = _lookup_function(
            checklist, fpath, fline,
            repo_root=str(repo_path),
        )
        if func:
            inv_meta = func.get("metadata") or {}
            merged = {**existing_meta, **inv_meta}
            if func.get("name"):
                merged["name"] = func["name"]
            finding["metadata"] = merged
        if func and func.get("priority"):
            metadata = finding.get("metadata") or {}
            metadata["priority"] = func["priority"]
            if func.get("priority_reason"):
                metadata["priority_reason"] = func["priority_reason"]
            finding["metadata"] = metadata

    try:
        if graph_db_path and graph_db_path.exists():
            fpath = finding.get("file_path") or finding.get("file") or ""
            fline = finding.get("start_line") if finding.get("start_line") is not None else finding.get("startLine", 0)
            from core.understand_graph import prompt_context_for_location
            graph_context = prompt_context_for_location(
                graph_db_path, fpath, fline,
                target_path=str(repo_path),
            )
            if graph_context:
                metadata = finding.get("metadata") or {}
                metadata["graph_context"] = graph_context
                finding["metadata"] = metadata
    except Exception:
        logger.debug("graph prompt context lookup skipped", exc_info=True)

    # Per-function AST view enrichment. Sits outside the
    # metadata-enrichment gate above so findings that arrive
    # pre-populated with metadata (from upstream scanners) still get
    # ast_view. See ``_enrich_finding_with_ast_view`` for the contract.
    _enrich_finding_with_ast_view(finding, repo_path)


def _enrichment_workers() -> int:
    """Pool size for the per-finding context-enrichment fan-out.

    Reuses ``tuning.json``'s ``max_inventory_workers``: the workload
    has the same shape as the inventory extractor pool (tree-sitter
    parse + sqlite reads + checklist lookups per item), so one
    operator knob governs both. More workers than that cap would
    recreate the transient tree-RSS peak the inventory bound exists to
    contain; fewer would re-serialize minutes of single-core wall time
    between scan and dispatch on large finding sets for no resource
    saving.
    """
    try:
        from core.tuning import load_tuning
        return max(1, load_tuning().max_inventory_workers)
    except Exception:  # noqa: BLE001
        return min(8, os.cpu_count() or 4)


def _enrich_findings_concurrently(
    findings: list[dict[str, Any]],
    checklist: dict[str, Any] | None,
    repo_path: Path,
    graph_db_path: Path | None,
) -> None:
    """Fan ``_enrich_finding_context`` over the findings on a thread
    pool. Mutates each finding in place; completion order is
    irrelevant (workers never touch another worker's finding and all
    shared inputs are read-only), so results are deterministic.

    Errors re-raise in submission order — same surface as the old
    serial loop, where the first failing finding aborted the run.
    """
    if not findings:
        return
    workers = min(len(findings), _enrichment_workers())
    if workers <= 1:
        for finding in findings:
            _enrich_finding_context(
                finding, checklist, repo_path, graph_db_path)
        return
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="finding-enrich",
    ) as pool:
        futures = [
            pool.submit(_enrich_finding_context,
                        finding, checklist, repo_path, graph_db_path)
            for finding in findings
        ]
        for future in futures:
            future.result()


class VulnerabilityContext:
    """Represents a vulnerability with full context for autonomous analysis."""

    # Per-finding analysis failure. ``None`` = no error. When set (the
    # LLM-analysis exception path), ``to_dict`` emits the canonical
    # ``error`` field + ``status="error"`` so report readers can
    # distinguish a crashed analysis from an analysed verdict.
    # Class-level default so partially-constructed instances (tests
    # build via ``__new__``) read the no-error state.
    error: str | None = None
    error_type: str | None = None

    def __init__(self, finding: dict[str, Any], repo_path: Path) -> None:
        self.finding = finding
        self.repo_path = repo_path
        self.finding_id = finding.get("finding_id")
        self.rule_id = finding.get("rule_id")
        self.file_path = finding.get("file")
        self.start_line = finding.get("startLine")
        self.end_line = finding.get("endLine")
        self.snippet = finding.get("snippet")
        self.message = finding.get("message")
        self.level = finding.get("level", "warning")
        self.cwe_id = finding.get("cwe_id")
        self.tool = finding.get("tool")

        # Dataflow analysis fields
        self.has_dataflow: bool = finding.get("has_dataflow", False)
        self.dataflow_path: dict[str, Any] | None = finding.get("dataflow_path")
        self.dataflow_source: dict[str, Any] | None = None
        self.dataflow_sink: dict[str, Any] | None = None
        self.dataflow_steps: list[dict[str, Any]] = []
        self.sanitizers_found: list[str] = []

        # Function metadata from inventory (if available)
        self.metadata: dict[str, Any] | None = finding.get("metadata")
        self.function_name: str | None = None

        # Feasibility data from validation pipeline (if available)
        from packages.exploitability_validation.models import Feasibility
        self.feasibility: dict[str, Any] = (
            Feasibility.from_dict(finding.get("feasibility"))
            .to_dict()
        )
        self.attack_path_ref: str | None = self.feasibility.get("attack_path_ref")

        # Will be populated by LLM analysis
        self.full_code: str | None = None
        self.surrounding_context: str | None = None
        self.exploitable: bool = False
        self.exploitability_score: float = 0.0
        self.exploit_code: str | None = None
        # Compilation-verification result for ``exploit_code``. ``None``
        # means verification was not attempted (no LLM exploit emitted,
        # or compiler unavailable / skipped); ``True`` / ``False``
        # reflect gcc's verdict in a sandbox.
        # ``exploit_compile_errors`` carries the parsed compiler
        # diagnostics when compilation fails — preserved so
        # downstream consumers (reporting, /validate, future
        # refinement loop) can see why the LLM's exploit didn't
        # build. Empty list means "no errors observed" or
        # "compilation not attempted".
        self.exploit_compiled: bool | None = None
        self.exploit_compile_errors: list[str] = []
        # Intent-match verdict on ``exploit_code`` — whether the
        # LLM-emitted exploit targets THIS finding or hit a
        # different bug / didn't engage at all. Produced by
        # ``packages.llm_analysis.intent_match.intent_match`` and
        # stored as a dict (the dataclass's ``asdict()`` form) so
        # ``to_dict()`` can serialise it cleanly. ``None`` means the
        # judge was not invoked (no exploit produced, or
        # ``--no-judge-intent`` opt-out).
        self.intent_match: dict[str, Any] | None = None
        # Sandboxed-execution oracle for ``exploit_code`` (P9). String
        # form of ``core.witness.WitnessOutcome`` plus the structured
        # detail dict (signal / sanitizer / blocked ...). ``None``
        # means execution was not attempted — gate off, compile
        # failed, or the oracle errored.
        self.execute_outcome: str | None = None
        self.execute_detail: dict[str, Any] = {}
        self.patch_code: str | None = None
        # Mechanical patch-gate annotations for ``patch_code`` —
        # ``GateResult.to_dict()`` from packages.llm_analysis.patch_gate.
        # ``None`` means the gate never ran (no patch generated, or the
        # gate itself errored and was skipped best-effort).
        self.patch_gate: dict[str, Any] | None = None
        self.analysis: dict[str, Any] | None = None

    def get_full_file_path(self) -> Path | None:
        """Get absolute path to vulnerable file."""
        if not self.file_path:
            return None
        # strip_file_uri drops only a LEADING file:// scheme — the old
        # substring-replace corrupted paths containing file:// mid-string.
        clean_path = strip_file_uri(self.file_path)
        resolved = confine(self.repo_path, clean_path)
        if resolved is None:
            logger.warning("Path traversal blocked: %s", self.file_path)
            return None
        return resolved

    def read_vulnerable_code(
        self, context_lines: int = FINDING_CONTEXT_LINES,
    ) -> bool:
        """Read the actual vulnerable code from the file.

        ``context_lines`` widens/narrows the surrounding-context
        window around the finding's own lines; the default is the
        shared classifier window. The verdict-triggered context
        expansion re-reads with the expanded window; ``full_code``
        (the finding's own line range) is independent of it.
        """
        file_path = self.get_full_file_path()
        if not file_path or not file_path.exists():
            logger.warning("Cannot read file: %s", file_path)
            return False

        # Character-capped read (the shared core.source limit):
        # a generated source file (single-line concatenated bundle,
        # vendored data file misclassified as code, hostile target
        # repo with a giant binary mislabeled as `.c`) would
        # otherwise OOM-kill the analyser. Truncated reads still
        # return True so the agent can analyse the visible portion.
        try:
            window = None
            if not self.start_line:
                window = (0, NO_LINE_INFO_HEAD_LINES)
            elif (type(self.start_line) is int and self.start_line > 0
                  and type(self.end_line or self.start_line) is int
                  and (self.end_line or self.start_line) >= 0
                  and type(context_lines) is int and context_lines >= 0):
                start_idx = self.start_line - 1
                end_line = self.end_line or self.start_line
                context_start = max(0, start_idx - context_lines)
                window = (context_start, max(context_start, end_line + context_lines))
            # Keep legacy Python slice/error semantics for malformed spans
            # and unusual context arguments; the normal path streams once.
            got = (read_text_line_window_capped(file_path, *window, target_root=self.repo_path)
                   if window is not None
                   else read_contained_text_capped(self.repo_path, file_path, newline=""))
            if got is None:
                logger.warning("Cannot read file: %s", file_path)
                return False
            payload, truncated = got
            if truncated:
                logger.warning(
                    "Source file %s exceeded the capped read; analysis sees truncated content", file_path
                )
            if isinstance(payload, list):
                assert window is not None  # Only the window reader returns lines.
                if not self.start_line:
                    self.full_code = "\n".join(payload)
                    self.surrounding_context = self.full_code
                else:
                    lo = max(0, start_idx - window[0])
                    hi = max(0, end_line - window[0])
                    self.full_code = "\n".join(payload[lo:hi])
                    self.surrounding_context = "\n".join(payload)
                return True
            # \n-model split (core.source.lines contract): the
            # slice indices are the finding's SARIF startLine/endLine,
            # which count \n only. A splitlines() view let form feeds
            # in a string literal above the finding shift the slice,
            # so the "vulnerable code" the LLM verdicts on was an
            # attacker-chosen substitute line.
            lines = split_lines(payload)

            # Get the specific vulnerable lines. endLine is optional
            # in SARIF (the parser coerces a missing value to None) —
            # treat a missing end as end == start so the finding's
            # actual location is shown, instead of falling into the
            # no-line-numbers branch and presenting the first 100
            # lines of the file as "the vulnerable code".
            if self.start_line:
                end_line = self.end_line or self.start_line
                start_idx = max(0, self.start_line - 1)
                end_idx = min(len(lines), end_line)
                self.full_code = "\n".join(lines[start_idx:end_idx])

                # Surrounding context: the shared classifier window
                # (context_lines before and after; default
                # FINDING_CONTEXT_LINES) — see core.llm.context_window
                # for the sizing rationale.
                context_start = max(0, start_idx - context_lines)
                context_end = min(len(lines), end_idx + context_lines)
                self.surrounding_context = "\n".join(lines[context_start:context_end])
            else:
                # No line numbers: untargeted head-of-file fallback.
                self.full_code = "\n".join(lines[:NO_LINE_INFO_HEAD_LINES])
                self.surrounding_context = self.full_code

            return True
        except Exception as e:  # noqa: BLE001
            logger.error("Error reading file %s: %s", file_path, e)
            return False

    def _read_code_at_location(
        self, file_uri: str, line: int,
        context_lines: int = DATAFLOW_STEP_CONTEXT_LINES,
    ) -> str:
        """
        Read code at a specific location with surrounding context.

        Args:
            file_uri: File URI from SARIF
            line: Line number (1-indexed)
            context_lines: Number of lines before/after to include
                (default: the shared per-dataflow-node window — see
                core.llm.context_window for the sizing rationale)

        Returns:
            Code snippet with context
        """
        try:
            # Clean up the file URI (leading scheme only — substring
            # replace corrupted mid-string file://) and validate the
            # path stays within the repo.
            clean_path = strip_file_uri(file_uri)
            file_path = confine(self.repo_path, clean_path)
            if file_path is None:
                return f"[Path traversal blocked: {file_uri}]"

            if not file_path.exists():
                return f"[File not found: {file_uri}]"

            # Same capped read as read_vulnerable_code above. Same
            # rationale: bound the in-flight memory regardless of
            # source-file size.
            numbered: Iterable[tuple[int, str]]
            if (type(line) is int and line >= 0
                    and type(context_lines) is int and context_lines >= 0):
                start = max(0, line - context_lines - 1)
                got = read_text_line_window_capped(
                    file_path, start, max(start, line + context_lines),
                    target_root=self.repo_path,
                )
                if got is None:
                    return f"[Error reading code: {file_uri}]"
                numbered = enumerate(got[0], start=start)
            else:
                text_result = read_contained_text_capped(self.repo_path, file_path, newline="")
                if text_result is None:
                    return f"[Error reading code: {file_uri}]"
                lines = split_lines(text_result[0])
                start = max(0, line - context_lines - 1)
                end = min(len(lines), line + context_lines)
                numbered = ((i, lines[i]) for i in range(start, end))
            # Same \n-model contract as read_vulnerable_code: *line*
            # comes from SARIF, so the >>> marker must land on the
            # \n-counted line, not a splitlines()-shifted one.
            context = []
            for i, source_line in numbered:
                marker = ">>>" if i == line - 1 else "   "
                context.append(f"{marker} {i + 1:4d} | {source_line.rstrip()}")

            return "\n".join(context)

        except Exception as e:  # noqa: BLE001
            return f"[Error reading code: {e}]"

    def _is_sanitizer(self, label: str) -> bool:
        """
        Heuristic to identify if a dataflow step is a sanitizer.

        Args:
            label: Step label from SARIF

        Returns:
            True if this looks like a sanitizer
        """
        return bool(re.search(
            r'\b(?:sanitiz|validat|filter|escape|encode|clean|strip'
            r'|remove|replace|whitelist|blacklist|check|verify|safe)\b',
            label, re.IGNORECASE,
        ))

    def extract_dataflow(self) -> bool:
        """
        Extract and enrich dataflow path information.

        Returns:
            True if dataflow was successfully extracted
        """
        if not self.has_dataflow or not self.dataflow_path:
            return False

        try:
            # Extract source
            if self.dataflow_path.get("source"):
                src = self.dataflow_path["source"]
                self.dataflow_source = {
                    "file": src["file"],
                    "line": src["line"],
                    "column": src.get("column", 0),
                    "label": src["label"],
                    "snippet": src.get("snippet", ""),
                    "code": self._read_code_at_location(src["file"], src["line"])
                }

            # Extract sink
            if self.dataflow_path.get("sink"):
                sink = self.dataflow_path["sink"]
                self.dataflow_sink = {
                    "file": sink["file"],
                    "line": sink["line"],
                    "column": sink.get("column", 0),
                    "label": sink["label"],
                    "snippet": sink.get("snippet", ""),
                    "code": self._read_code_at_location(sink["file"], sink["line"])
                }

            # Extract intermediate steps
            for step in self.dataflow_path.get("steps", []):
                is_sanitizer = self._is_sanitizer(step["label"])

                step_info = {
                    "file": step["file"],
                    "line": step["line"],
                    "column": step.get("column", 0),
                    "label": step["label"],
                    "snippet": step.get("snippet", ""),
                    "is_sanitizer": is_sanitizer,
                    "code": self._read_code_at_location(step["file"], step["line"])
                }

                self.dataflow_steps.append(step_info)

                if is_sanitizer:
                    self.sanitizers_found.append(step["label"])

            logger.info(
                "✓ Extracted dataflow: %d steps, %d sanitizers",
                len(self.dataflow_steps),
                len(self.sanitizers_found),
            )
            return True

        except Exception as e:  # noqa: BLE001
            logger.error("Failed to extract dataflow: %s", e)
            return False

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialisation."""
        result = {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "level": self.level,
            "message": self.message,
            "cwe_id": self.cwe_id,
            "tool": self.tool,
            "exploitable": self.exploitable,
            "exploitability_score": self.exploitability_score,
            "analysis": self.analysis,
            "has_exploit": self.exploit_code is not None,
            "has_patch": self.patch_code is not None,
        }

        if isinstance(self.finding.get("compiler_evidence"), dict):
            from core.detectors.compiler_paths import attach_paths
            evidence: dict[str, Any] = {}
            attach_paths(evidence, self.finding["compiler_evidence"])
            if evidence:
                result["compiler_evidence"] = evidence

        # Explicit analysis-failure marker. ``error`` is the canonical
        # field (``derive_status`` keys on it); the enum status is
        # stamped too so on-disk readers get the positive marker
        # without re-deriving. Omitted entirely on the happy path.
        if self.error is not None:
            from core.run.finding_status import ERROR, set_status
            result["error"] = self.error
            if self.error_type:
                result["error_type"] = self.error_type
            set_status(result, ERROR)

        # Surface compile-verification verdict on the finding so
        # reporting / downstream consumers can distinguish a viable
        # PoC from a hallucinated one. Omitted entirely when no
        # exploit was emitted (no value to encode "not attempted on
        # a non-existent artefact").
        if self.exploit_code is not None:
            result["exploit_compiled"] = self.exploit_compiled
            if self.exploit_compile_errors:
                result["exploit_compile_errors"] = list(
                    self.exploit_compile_errors
                )
            # Execution-oracle verdict (P9). Only emitted when the
            # sandboxed run actually happened — None encodes "not
            # attempted" and needs no key.
            if self.execute_outcome is not None:
                result["execute_outcome"] = self.execute_outcome
                if self.execute_detail:
                    result["execute_detail"] = dict(self.execute_detail)

        # Surface the intent-match verdict when present. Only emit
        # when actually populated — None means the judge wasn't
        # invoked (no exploit, opt-out, or pre-judge stage) and
        # there's no value in encoding that absence.
        if self.intent_match is not None:
            result["intent_match"] = dict(self.intent_match)

        # Mechanical patch-gate annotations — only present when a patch
        # was generated and the gate ran over it.
        if self.patch_gate is not None:
            result["patch_gate"] = dict(self.patch_gate)

        if self.function_name:
            result["function_name"] = self.function_name

        # Add function metadata if available (from inventory checklist)
        if self.metadata:
            result["metadata"] = self.metadata

        # Add code context if available (populated by read_vulnerable_code)
        if self.full_code:
            result["code"] = self.full_code
        if self.surrounding_context:
            result["surrounding_context"] = self.surrounding_context

        # Add feasibility data if present (always a dict, check for non-default)
        feas_status = self.feasibility.get("status", "pending")
        if feas_status != "pending" or self.feasibility.get("verdict"):
            result["feasibility"] = self.feasibility

        # Add dataflow information if present
        if self.has_dataflow:
            result["has_dataflow"] = True
            result["dataflow"] = {
                "source": self.dataflow_source,
                "sink": self.dataflow_sink,
                "steps": self.dataflow_steps,
                "sanitizers_found": self.sanitizers_found,
                "total_steps": len(self.dataflow_steps) + 2  # +2 for source and sink
            }
        else:
            result["has_dataflow"] = False

        # Mechanical evidence tier — derived from the receipts already
        # in this dict (SMT witness, mechanical dataflow validation,
        # execution oracle). Only stamped once an analysis verdict
        # exists: in prep-only mode there is no verdict to tier.
        if self.analysis is not None:
            from packages.llm_analysis.verification_tier import (
                derive_verification_tier,
            )
            result["verification_tier"] = derive_verification_tier(result)

        return result


def convert_validated_to_agent_format(data: dict) -> list[dict[str, Any]]:
    """Convert validation pipeline findings.json to VulnerabilityContext format.

    Skips ruled_out, confirmed_blocked, and unlikely-verdict findings.
    Normalizes status fields in-place before filtering (idempotent).
    """
    from packages.exploitability_validation.models import (
        EXPLOITABLE_FINAL_STATUSES,
        Finding,
    )

    try:
        from packages.exploitability_validation import normalize_findings
        normalize_findings(data)
    except ImportError:
        pass
    converted = []
    # Pre-fix the exclusion sets here had drifted from
    # core/schema_constants.py:
    #
    #   * `f.status in ("ruled_out", "disproven")` — fine.
    #   * `f.final_status in ("ruled_out", "confirmed_blocked")`
    #     — MISSED `disproven` (Stage B disqualifier outcome,
    #     which can land in final_status from upstream
    #     orchestrator wiring).
    #
    # Findings with `final_status="disproven"` then leaked
    # into the exploit / patch / report consumers as
    # warnings, even though they had been actively disproven
    # by Stage B. Operators saw "warning: this disproven
    # finding..." in reports.
    #
    # Add `disproven` to the exclusion set. Symmetric with
    # the `f.status` check above which already covers it.
    _SKIP_FINAL_STATUSES = ("ruled_out", "confirmed_blocked", "disproven")
    for raw in data.get("findings", []):
        f = Finding.from_dict(raw)
        # Check both status and final_status for exclusion
        if f.status in ("ruled_out", "disproven"):
            continue
        if f.final_status in _SKIP_FINAL_STATUSES:
            continue
        if f.feasibility.verdict == "unlikely":
            continue

        feasibility_d = f.feasibility.to_dict()
        converted.append({
            "finding_id": f.id,
            "rule_id": f.rule_id or f.vuln_type,
            "file": f.file,
            "startLine": f.line,
            "endLine": f.line,
            "snippet": f.proof.vulnerable_code,
            "message": (
                f.candidate_reasoning
                or f.message
                or f.rule_id
                or f"{f.vuln_type} in {f.function or 'unknown'}"
            ),
            "level": (
                "error"
                if f.final_status in EXPLOITABLE_FINAL_STATUSES
                else "warning"
            ),
            "has_dataflow": bool(f.proof.flow),
            "feasibility": feasibility_d,
            "attack_path_ref": f.feasibility.attack_path_ref,
            "ruling": f.ruling.to_dict(),
            "final_status": f.final_status or "pending",
            "tool": f.tool,
            "cwe_id": f.cwe_id,
        })
    return converted


class NoModelError(RuntimeError):
    """The analysis was started without any model to ask."""


class AutonomousSecurityAgentV2:
    def __init__(
        self, repo_path: Path, out_dir: Path,
        llm_config: LLMConfig | None = None,
        prep_only: bool = False,
                 synthesise_checkers: bool = True,
                 refine_checkers: bool = True,
                 generate_exploits: bool = True,
                 generate_patches: bool = True,
                 verify_exploits: bool = True,
                 judge_intent: bool = True,
                 record_witnesses: bool = True,
                 use_verified_exemplars: bool = True,
                 execute_exploits: bool = False,
                 execute_timeout: int = 5,
                 execute_sanitizers: list | None = None,
                 deep_validate: bool = False,
                 deep_validate_disabled: bool = False,
                 context_expansion: bool = False,
                 context_toolloop: bool = False) -> None:
        self.repo_path = repo_path
        self.out_dir = out_dir
        self.out_dir.mkdir(parents=True, exist_ok=True)
        try:
            from core.understand_graph import graph_path_for_run
            self.graph_db_path: Path | None = graph_path_for_run(self.out_dir, str(self.repo_path))
        except Exception:
            self.graph_db_path = None
        # KNighter follow-up: synthesise a checker rule for every
        # confirmed exploitable finding and emit suspicious annotations
        # for variants found across the codebase. Default on; opt out
        # via ``--no-checker-synthesis`` for cost-sensitive runs.
        self.synthesise_checkers = synthesise_checkers
        self.refine_checkers = refine_checkers
        self.generate_exploits = generate_exploits
        self.generate_patches = generate_patches
        # Compile-verify every LLM-emitted exploit by shelling out to
        # gcc in a sandboxed temp dir. Default on; opt out via
        # ``--no-verify-exploits`` for time-sensitive runs. Wall-clock
        # cost is ~140ms per finding in the steady state (measured on
        # a clean linux/x86_64 host; cold-start may add sandbox
        # init time on the first call). For a 100-finding run that's
        # ~14s of extra wall-clock — usually below the noise threshold
        # of the surrounding LLM calls, but the opt-out exists for
        # benchmarks / CI surfaces where every second counts.
        # See ``_verify_exploit_compiles`` for what the verdict
        # populates on each ``VulnerabilityContext``.
        self.verify_exploits = verify_exploits
        # IntentMatchJudge v1 — heuristic-first, LLM tiebreak on
        # ambiguous cases. Decides whether an LLM-generated exploit
        # actually targets the finding it was generated for, or
        # hit a different bug. Default on; opt out via
        # ``--no-judge-intent`` for runs where the extra LLM
        # tiebreak cost (~$0.001-0.01 per ambiguous finding) is
        # unwanted. See ``_judge_exploit_intent`` and
        # ``packages.llm_analysis.intent_match``.
        self.judge_intent = judge_intent
        # Record each LLM-emitted exploit as a canonical Witness
        # (source=LLM_EMIT_RUN, outcome=NOT_RUN) so the bytes are
        # available to downstream consumers (reporting, future
        # ZKPoX) on the same data path as fuzz witnesses. Lazy: the
        # WitnessStore is opened on the first successful exploit
        # generation rather than eagerly, so prep-only runs never
        # touch the filesystem. Failures are non-fatal — the
        # exploit artefact remains on disk regardless. Default on;
        # opt out via ``--no-record-witnesses``.
        self.record_witnesses = record_witnesses
        self._witness_store = None  # lazy
        # Tier-3 retrieval: prime each analysis prompt with RAPTOR's own
        # nearest previously-confirmed outcomes (this run's witness store +,
        # when a project is active, sibling runs') as exemplars beside the
        # curated CVE ones. Default on; opt out via ``--no-verified-exemplars``.
        # Empty corpus (fresh run, no project) -> no-op, so a first run's
        # prompts are unchanged.
        self.use_verified_exemplars = use_verified_exemplars
        self._verified_outcomes = None  # lazy, collected once per run
        # P9 execution oracle: compile AND run the LLM-emitted exploit
        # in the sandbox (same posture as crash-agent's
        # --execute-exploits and /audit's dark-verify: network blocked,
        # safe env, sanitizer/signal outcome classified via
        # core.witness). Default OFF — the CLI resolves the effective
        # value through core.project.trust.resolve_dynamic_validation
        # (explicit --execute-exploits / --no-execute-exploits wins,
        # else the project 'dynamic' trust marker, else off). Never
        # widens who may execute what: the same trust gate that
        # authorises /audit's dynamic channels authorises this.
        self.execute_exploits = execute_exploits
        self.execute_timeout = execute_timeout
        self.execute_sanitizers = execute_sanitizers
        # --deep-validate / --no-deep-validate for the SEQUENTIAL
        # path. The orchestrated path threads the same flags into
        # ``run_validation_pass``; here they gate the per-finding
        # LLM-backed deep dataflow validation (``validate_dataflow``):
        # ``deep_validate`` extends it to dataflow findings the
        # analysis ruled non-exploitable (force-enable for all),
        # ``deep_validate_disabled`` is the hard kill-switch and wins.
        # The free Tier 1 pre-flight is unaffected in both directions.
        self.deep_validate = bool(deep_validate)
        self.deep_validate_disabled = bool(deep_validate_disabled)
        # --context-expansion: opt-in second look for explicitly
        # uncertain verdicts (confidence=low / full abstention) —
        # one re-run with the expanded window + 1-hop caller/callee
        # context, joined replace-only-when-more-confident. Default
        # OFF; when off the analysis path is exactly the pre-flag
        # pipeline (differential-tested). Trigger/join/rails live in
        # packages.llm_analysis.context_expansion; the stats dict is
        # counted-never-silent and feeds the run report.
        self.context_expansion = bool(context_expansion)
        self._expansion_stats = {
            "expansions_triggered": 0,
            "expansions_performed": 0,
            "expansions_changed_verdict": 0,
            "skipped_cap": 0,
            "errors": 0,
        }
        # --context-toolloop: opt-in bounded retrieval loop for the
        # same explicitly-uncertain verdicts — instead of the one-shot
        # expansion the model may REQUEST specific context (read_span
        # / list_callers / list_callees) across a capped number of
        # turns before its forced verdict. Supersedes the one-shot
        # when both flags are on (one trigger, one budget, one second
        # look per finding). Default OFF; when off the analysis path
        # is exactly the pre-flag pipeline (differential-tested).
        # Vocabulary/validation/rails live in
        # packages.llm_analysis.context_toolloop; the stats are
        # counted-never-silent and feed the run report. Counter
        # semantics mirror the expansion's honest accounting:
        # ``loops_performed`` counts loops whose first extra LLM call
        # was actually issued, ``turns_performed`` counts issued
        # calls, and the shared cap gate burns a slot per attempt
        # (performed or errored).
        self.context_toolloop = bool(context_toolloop)
        self._toolloop_stats = {
            "loops_triggered": 0,
            "loops_performed": 0,
            "loops_changed_verdict": 0,
            "skipped_cap": 0,
            "errors": 0,
            "turns_performed": 0,
            "tool_calls_served": 0,
            "tool_calls_refused": 0,
            "turn_cap_hits": 0,
            "byte_cap_hits": 0,
        }
        # P23 guard-dominance chokepoint: lazy warm-CPG Joern server.
        # ``_probed`` distinguishes "never tried" from "tried, cold
        # cache" so a run without a CPG pays the probe exactly once.
        self._gd_server = None
        self._gd_server_probed = False

        # Detect LLM availability and choose provider
        availability = detect_llm_availability()

        if prep_only:
            # Phase 3 prep — read code, build structured findings
            self.llm_config = None
            self.llm = ClaudeCodeProvider()
            logger.debug("Prep mode: %s → %s", repo_path, out_dir)
        elif (config := self._usable_llm_config(llm_config, availability)) is not None:
            # External LLM configured — use LLMClient. Transcript
            # replay (core.llm.transcript) also takes this branch:
            # recorded responses need no external provider, so a
            # hermetic eval run with no credentials still drives the
            # full analysis loop. build_llm_client is a plain
            # LLMClient construction when no transcript session is
            # active; in replay it substitutes an inert placeholder
            # primary when none is configured, so the banner below
            # keeps working.
            self.llm = build_llm_client(config)  # type: ignore[assignment]
            self.llm_config = self.llm.config  # type: ignore[attr-defined]

            logger.info("RAPTOR Autonomous Security Agent initialised")
            logger.info("Repository: %s", repo_path)
            logger.info("Output: %s", out_dir)
            pm = self.llm_config.primary_model
            if pm is None:
                raise NoModelError
            logger.info("LLM: %s/%s", pm.provider, pm.model_name)

            # Also print to console so user can see
            print(
                f"\n🤖 Using LLM: {pm.provider}"
                f"/{pm.model_name}"
            )
            if pm.cost_per_1k_tokens > 0:
                print(
                    f"💰 Cost: ${pm.cost_per_1k_tokens:.4f}"
                    " per 1K tokens"
                )
            else:
                print("💰 Cost: FREE (self-hosted model)")

            # Warn about Ollama model limitations for exploit generation
            if "ollama" in self.llm_config.primary_model.provider.lower():
                print()
                print("IMPORTANT: You are using an Ollama model.")
                print(
                    "   • Vulnerability analysis and "
                    "patching: Works well with Ollama models"
                )
                print(
                    "   • Exploit generation: Requires "
                    "frontier models (Anthropic Claude "
                    "/ OpenAI GPT-4)"
                )
                print(
                    "   • Ollama models may generate "
                    "invalid/non-compilable exploit code"
                )
                print()
                print("   For production-quality exploits, use:")
                print("     export ANTHROPIC_API_KEY=your_key  (recommended)")
                print("     export OPENAI_API_KEY=your_key")
            print()
        else:
            # No external LLM — use ClaudeCodeProvider
            self.llm_config = None
            self.llm = ClaudeCodeProvider()

            logger.info("RAPTOR Autonomous Security Agent initialised (prep-only mode)")
            logger.info("Repository: %s", repo_path)
            logger.info("Output: %s", out_dir)

            if availability.claude_code:
                print(
                    "\n🤖 No external LLM configured — "
                    "Claude Code will handle analysis"
                )
            else:
                print(
                    "\n⚠️  No LLM available — producing "
                    "structured findings for manual review",
                    file=sys.stderr,
                )
            print()

    @staticmethod
    def _usable_llm_config(given: LLMConfig | None, availability: Any) -> LLMConfig | None:
        """The configuration to analyse with, or None if it names no model.

        A program that RAPTOR starts reaches the models through its parent, and
        so counts as having one even if none is set up.
        """
        replay = transcript_replay_active()
        if not (availability.external_llm or replay):
            return None
        config = given or LLMConfig()
        return config if replay or config.primary_model is not None else None

    def _prompt_budget(self) -> int:
        try:
            from core.llm.prompt_budget import (
                context_budget_for_model,
                estimate_tokens,
            )
            from packages.llm_analysis.prompts import (
                ANALYSIS_SYSTEM_PROMPT,
                ANALYSIS_TASK_INSTRUCTIONS,
            )
            if self.llm_config and self.llm_config.primary_model:
                model = self.llm_config.primary_model.model_name
            else:
                model = ""
            sys_text = (
                ANALYSIS_SYSTEM_PROMPT + "\n\n"
                + ANALYSIS_TASK_INSTRUCTIONS
            )
            sys_tokens = estimate_tokens(sys_text)
            return context_budget_for_model(
                model, system_prompt_tokens=sys_tokens,
            )
        except Exception:  # noqa: BLE001
            return 0

    def _load_attack_path(self, ref: str) -> dict[str, Any] | None:
        """Load attack path from a ref like 'attack-paths.json#PATH-001'.

        `ref` is read from finding JSON which may originate from
        an LLM response or a third-party SARIF — it is untrusted.
        Reject `file_name` segments that contain path separators
        or `..` so a malicious ref can't escape the intended search
        roots and load arbitrary attacker-controlled JSON files
        from the filesystem (e.g. `ref =
        "../../../tmp/attacker.json#x"` would otherwise resolve
        and the parsed list would feed straight into the
        validation pipeline as if it were a real attack path).
        """
        if not ref or '#' not in ref:
            return None
        try:
            file_name, path_id = ref.split('#', 1)
            # Containment: file_name must be a single bare filename
            # (no slashes, no parent traversal). Reject NUL bytes
            # for filesystem-API safety. Empty rejected too —
            # `Path / ""` is `Path` and would load the directory
            # listing as JSON (then fail at parse, but still
            # opens an unintended path).
            if (
                not file_name
                or "/" in file_name
                or "\\" in file_name
                or "\x00" in file_name
                or file_name in {".", ".."}
                or file_name.startswith("..")
            ):
                logger.debug(
                    "Refusing attack-path ref with non-bare filename: %r", ref,
                )
                return None
            # Search in validation directory — check multiple likely locations
            candidates = [
                self.out_dir.parent / "validation" / file_name,
                self.out_dir / file_name,
                self.out_dir.parent / file_name,
            ]
            for search_path in candidates:
                paths = load_json(search_path)
                if paths is not None and isinstance(paths, list):
                    return next((p for p in paths if p.get("id") == path_id), None)
            return None
        except (json.JSONDecodeError, OSError, StopIteration) as e:
            # `ref` is LLM/SARIF-derived (untrusted), and an OSError
            # message can embed the ref-derived filename — escape +
            # bound both before the log record. Identity for honest
            # short printable refs.
            from core.security.log_sanitisation import sanitise_excerpt
            logger.debug(
                "Failed to load attack path from '%s': %s",
                sanitise_excerpt(ref), sanitise_excerpt(e),
            )
            return None

    def validate_dataflow(self, vuln: VulnerabilityContext) -> dict[str, Any]:
        """
        Deep validation of dataflow path using LLM to assess true exploitability.

        This is the CRITICAL step that separates real
        vulnerabilities from false positives.

        Args:
            vuln: VulnerabilityContext with extracted dataflow

        Returns:
            Dictionary with validation results
        """
        if not vuln.has_dataflow or not vuln.dataflow_source or not vuln.dataflow_sink:
            logger.warning("No dataflow to validate")
            return {}

        logger.info("=" * 70)
        logger.info("DATAFLOW VALIDATION (Deep Analysis)")
        logger.info("=" * 70)

        from packages.llm_analysis.prompts import (
            DATAFLOW_VALIDATION_SCHEMA,
            build_dataflow_validation_bundle,
        )

        bundle = build_dataflow_validation_bundle(
            rule_id=vuln.rule_id,  # type: ignore[arg-type]
            message=vuln.message,  # type: ignore[arg-type]
            dataflow_source=vuln.dataflow_source,
            dataflow_sink=vuln.dataflow_sink,
            dataflow_steps=vuln.dataflow_steps,
            sanitizers_found=vuln.sanitizers_found,
        )
        validation_prompt = next(m.content for m in bundle.messages if m.role == "user")
        system_prompt = next(m.content for m in bundle.messages if m.role == "system")
        validation_schema = DATAFLOW_VALIDATION_SCHEMA

        try:
            logger.info("Sending dataflow to LLM for deep validation...")

            # transcript_subject keys the LLM-transcript record/
            # replay seam to this finding (see analyze_vulnerability);
            # no-op-cheap when no transcript is active.
            with transcript_subject(vuln.finding_id):
                raw_validation, _response = self.llm.generate_structured(
                    prompt=validation_prompt,
                    schema=validation_schema,
                    system_prompt=system_prompt,
                    task_type=TaskType.ANALYSE,
                )

                if raw_validation is None:
                    logger.info(
                        "No external LLM available — skipping dataflow "
                        "validation"
                    )
                    return {}

                from core.llm.response_validation import (
                    attempt_quality_retry,
                    validate_structured_response,
                )
                validated = validate_structured_response(
                    raw_validation, validation_schema,
                )
                # Single-retry uplift: if the LLM's first response is
                # missing required fields or had to be coerced,
                # re-prompt with the specific problems called out.
                # Returns the higher-quality of the two responses
                # (original if retry didn't beat it).
                validated = attempt_quality_retry(
                    self.llm, validated, validation_prompt,
                    validation_schema, system_prompt=system_prompt,
                    task_type=TaskType.ANALYSE, threshold=0.5,
                )
            validation = validated.data
            if validated.quality < 0.5:
                logger.warning(
                    "Low-quality dataflow validation "
                    "(q=%.2f), incomplete: %s",
                    validated.quality, validated.incomplete,
                )

            logger.info("✓ Dataflow validation complete:")
            logger.info(
                "  Source attacker-controlled: %s",
                validation.get("source_attacker_controlled"),
            )
            logger.info(
                "  Sanitizers effective: %s",
                validation.get("sanitizers_effective"),
            )
            logger.info("  Path reachable: %s", validation.get('path_reachable'))
            logger.info("  Is exploitable: %s", validation.get('is_exploitable'))
            # `.get(key, default)` only fires the default for MISSING keys;
            # an explicit `null` from the LLM passes through as None, then
            # `f"{None:.2f}"` raises TypeError mid-log-write and aborts
            # the whole validate_dataflow call. Coalesce explicitly.
            _conf = validation.get('exploitability_confidence')
            logger.info("  Confidence: %.2f", _conf if _conf is not None else 0)
            logger.info("  Attack complexity: %s", validation.get('attack_complexity'))
            logger.info("  False positive: %s", validation.get('false_positive'))

            if validation.get('sanitizer_details'):
                # LLM-authored free text: escape + bound before the
                # log line (the console formatter escapes as a
                # backstop; the site owns the length bound).
                from core.security.log_sanitisation import (
                    sanitise_for_terminal as _sft,
                )
                logger.info("\n  Sanitizer Analysis:")
                for san_detail in validation.get('sanitizer_details', []):
                    logger.info("    - %s",
                                _sft(str(san_detail.get('name')), max_len=128))
                    logger.info("      Purpose: %s",
                                _sft(str(san_detail.get('purpose')), max_len=200))
                    logger.info(
                        "      Bypassable: %s",
                        san_detail.get("bypass_possible"),
                    )
                    if san_detail.get('bypass_method'):
                        bm = _sft(str(san_detail.get("bypass_method")), max_len=100)
                        logger.info(
                            "      Bypass: %s", bm,
                        )

            if validation.get('attack_payload_concept'):
                from core.security.log_sanitisation import (
                    sanitise_for_terminal as _sft,
                )
                logger.info("\n  Attack Payload Concept:")
                logger.info("    %s",
                            _sft(str(validation.get('attack_payload_concept')), max_len=200))

            # Save validation details
            val_name = f"{_safe_id(vuln.finding_id)}_validation.json"  # type: ignore[arg-type]
            validation_file = (
                self.out_dir / "validation" / val_name
            )
            save_json(validation_file, validation)

            return validation

        except Exception as e:  # noqa: BLE001
            logger.error("✗ Dataflow validation failed: %s", e)
            return {}

    def analyze_vulnerability(
        self,
        vuln: VulnerabilityContext,
        extra_context_blocks: tuple = (),
        checklist: dict[str, Any] | None = None,
    ) -> bool:
        """Run LLM analysis on one finding.

        ``extra_context_blocks`` is an optional tuple of
        ``UntrustedBlock`` objects appended to the prompt envelope —
        used by the variant-review pass to carry the originating
        hypothesis of the synthesised checker's seed finding.

        ``checklist`` is the inventory checklist (optional); consumed
        only by the verdict-triggered context expansion's 1-hop
        caller/callee lookup — the base analysis path never reads it.
        """
        is_prep = isinstance(self.llm, ClaudeCodeProvider)

        if is_prep:
            logger.debug(
                "Prepping: %s at %s:%s",
                vuln.rule_id, vuln.file_path, vuln.start_line,
            )
        else:
            logger.info("=" * 70)
            logger.info("Analysing vulnerability: %s", vuln.rule_id)
            logger.info("  File: %s:%s", vuln.file_path, vuln.start_line)
            logger.info("  Severity: %s", vuln.level)
            logger.info("  Has dataflow: %s", 'Yes' if vuln.has_dataflow else 'No')
            msg = vuln.message or ""
            if len(msg) > 100:
                logger.info("  Message: %s...", msg[:100])
            else:
                logger.info("  Message: %s", msg)

        # Read the actual vulnerable code
        if not vuln.read_vulnerable_code():
            logger.error("✗ Cannot read code for %s", vuln.finding_id)
            if not is_prep:
                vuln.error, vuln.error_type = "The source file cannot be read", "source"
            return False

        if not is_prep:
            logger.info("✓ Read vulnerable code (%d chars)", len(vuln.full_code))  # type: ignore[arg-type]
            logger.info("✓ Read context (%d chars)", len(vuln.surrounding_context))  # type: ignore[arg-type]

        # Extract dataflow path if available
        if vuln.has_dataflow:
            if vuln.extract_dataflow():
                total = vuln.dataflow_path.get(  # type: ignore[union-attr]
                    "total_steps", 0,
                )
                logger.info(
                    "✓ Dataflow path: %d total steps",
                    total,
                )
                if vuln.sanitizers_found:
                    slist = ", ".join(vuln.sanitizers_found)
                    logger.info(
                        "  ⚠️  Sanitizers detected: %s", slist)
            else:
                logger.warning("⚠️  Failed to extract dataflow path")

        from packages.llm_analysis.prompts import (
            build_analysis_prompt_bundle,
            build_analysis_schema,
        )
        from packages.llm_analysis.source_intel_inject import (
            evidence_blocks_for_finding,
        )

        analysis_schema = build_analysis_schema(has_dataflow=vuln.has_dataflow)

        # Surface the function's inventory metadata to the strategy
        # picker so it can match on function-name keywords and any
        # known callees. ``vuln.metadata`` is populated upstream from
        # the inventory checklist when available.
        meta = vuln.metadata or {}
        function_name = meta.get("name") or ""
        file_includes = meta.get("includes") or ()
        function_calls_made = meta.get("calls") or meta.get("callees") or ()

        # Pull source_intel evidence (cached during sequential-mode
        # priming earlier in this run). Returns () for rule_ids not
        # in the memory-corruption set or when prep failed.
        si_blocks = evidence_blocks_for_finding({
            "rule_id": vuln.rule_id,
            "repo_path": str(vuln.repo_path),
            "metadata": meta,
        })
        extra_blocks = list(si_blocks)
        try:
            from core.threat_model import threat_model_untrusted_blocks
            extra_blocks.extend(threat_model_untrusted_blocks(Path(vuln.repo_path)))
        except Exception as exc:  # noqa: BLE001
            logger.debug("threat_model_untrusted_blocks failed: %s", exc)
        # Flow-trace + caller call-site context (cached per repo by
        # flow_context_inject.prepare_flow_context). () when the
        # finding is off every traced flow and has no caller data.
        try:
            from packages.llm_analysis.flow_context_inject import (
                context_blocks_for_finding,
            )
            extra_blocks.extend(context_blocks_for_finding({
                "repo_path": str(vuln.repo_path),
                "file_path": vuln.file_path,
                "metadata": meta,
            }))
        except Exception as exc:  # noqa: BLE001
            logger.debug("flow-context injection failed: %s", exc)
        # Attached-Ghidra RE context (decompilation/types/xrefs for
        # the finding's function, cached by prepare_ghidra_context at
        # run start). () when nothing is attached or nothing matches.
        try:
            from packages.ghidra.context_inject import (
                ghidra_blocks_for_finding,
            )
            extra_blocks.extend(ghidra_blocks_for_finding({
                "repo_path": str(vuln.repo_path),
                "metadata": meta,
            }))
        except Exception as exc:  # noqa: BLE001
            logger.debug("ghidra context injection failed: %s", exc)
        extra_blocks.extend(extra_context_blocks)

        # Filled by the bundle builder when L3-retrieved exemplars land
        # in the prompt; persisted onto the analysis record below so
        # A/B attribution can join exemplars to outcomes.
        exemplar_usage: dict = {}
        bundle = build_analysis_prompt_bundle(
            rule_id=vuln.rule_id,  # type: ignore[arg-type]
            level=vuln.level,
            file_path=vuln.file_path,  # type: ignore[arg-type]
            start_line=vuln.start_line,  # type: ignore[arg-type]
            end_line=vuln.end_line,  # type: ignore[arg-type]
            message=vuln.message,  # type: ignore[arg-type]
            code=vuln.full_code,  # type: ignore[arg-type]
            surrounding_context=vuln.surrounding_context,  # type: ignore[arg-type]
            has_dataflow=vuln.has_dataflow,
            dataflow_source=vuln.dataflow_source,
            dataflow_sink=vuln.dataflow_sink,
            dataflow_steps=vuln.dataflow_steps,
            compiler_evidence=vuln.finding.get("compiler_evidence"),
            metadata=meta,
            repo_path=str(vuln.repo_path),
            cwe_id=vuln.cwe_id,
            function_name=function_name,
            file_includes=file_includes,
            function_calls_made=function_calls_made,
            extra_blocks=extra_blocks,  # type: ignore[arg-type]
            verified_outcomes=(
                self._get_verified_outcomes()
                if self.use_verified_exemplars else ()
            ),
            budget_tokens=self._prompt_budget(),
            exemplar_usage=exemplar_usage,
        )
        prompt = next(m.content for m in bundle.messages if m.role == "user")
        system_prompt = next(m.content for m in bundle.messages if m.role == "system")

        try:
            if not isinstance(self.llm, ClaudeCodeProvider):
                logger.info("Sending vulnerability to LLM for analysis...")

            # Use LLM for intelligent analysis. transcript_subject
            # keys the LLM-transcript record/replay seam to this
            # finding's identity — replay then survives queue
            # re-ordering and prompt-template drift. No-op-cheap when
            # no transcript is active. The quality retry shares the
            # tag: its call belongs to the same finding.
            with transcript_subject(vuln.finding_id):
                raw_analysis, _full_response = self.llm.generate_structured(
                    prompt=prompt,
                    schema=analysis_schema,
                    system_prompt=system_prompt,
                    task_type=TaskType.ANALYSE,
                )

                if raw_analysis is None:
                    logger.debug("Prep mode — Phase 4 will handle analysis")
                    return False

                from core.llm.response_validation import (
                    attempt_quality_retry,
                    validate_structured_response,
                )
                validated = validate_structured_response(
                    raw_analysis, analysis_schema,
                )
                # See validate_dataflow above for the retry rationale.
                validated = attempt_quality_retry(
                    self.llm, validated, prompt, analysis_schema,
                    system_prompt=system_prompt, task_type=TaskType.ANALYSE,
                    threshold=0.5,
                )
            analysis = validated.data
            if validated.quality < 0.5:
                logger.warning(
                    "Low-quality LLM response "
                    "(q=%.2f), incomplete: %s",
                    validated.quality, validated.incomplete,
                )

            # Bool record field: an abstention (None) and a junk
            # shape both land False here — the record field cannot
            # carry the tri-state; the analysis dict (attached
            # below) keeps the honest value.
            vuln.exploitable = read_verdict(analysis, "is_exploitable") is True
            vuln.exploitability_score = analysis.get("exploitability_score") or 0.0
            if exemplar_usage.get("exemplars_used"):
                # Which L3 exemplars primed this analysis — persisted
                # with the finding so exemplar contribution is
                # attributable (LabeledAttempt.exemplars_used shape).
                analysis.setdefault(
                    "exemplars_used", exemplar_usage["exemplars_used"],
                )
            vuln.analysis = analysis

            logger.info("✓ LLM analysis complete:")
            logger.info("  True Positive: %s", read_verdict(analysis, "is_true_positive"))
            logger.info("  Exploitable: %s", vuln.exploitable)
            logger.info("  Exploitability Score: %.2f", vuln.exploitability_score)
            logger.info(
                "  Severity Assessment: %s",
                analysis.get("severity_assessment", "unknown"),
            )
            # Compute CVSS score from vector if provided
            from packages.cvss import score_finding
            score_finding(analysis)
            if analysis.get("cvss_score_estimate") is not None:
                cvss = analysis["cvss_score_estimate"]
                sev = analysis.get("severity_assessment", "?")
                vec = analysis.get("cvss_vector")
                logger.info(
                    "  CVSS: %s (%s) from %s", cvss, sev, vec
                )
            else:
                logger.info(
                    "  CVSS Estimate: %s",
                    analysis.get("cvss_score_estimate", "N/A"),
                )

            # Log dataflow-specific analysis
            if vuln.has_dataflow and 'source_attacker_controlled' in analysis:
                logger.info("\n  Dataflow Analysis:")
                logger.info(
                    "    Source attacker-controlled: %s",
                    analysis.get(
                        "source_attacker_controlled", "N/A",
                    ),
                )
                logger.info(
                    "    Sanitizers effective: %s",
                    analysis.get("sanitizers_effective", "N/A"),
                )
                if analysis.get('sanitizer_bypass_technique'):
                    bypass = (
                        analysis.get(
                            "sanitizer_bypass_technique"
                        ) or ""
                    )[:100]
                    logger.info(
                        "    Bypass technique: %s...", bypass
                    )
                logger.info(
                    "    Dataflow exploitable: %s",
                    analysis.get("dataflow_exploitable", "N/A"),
                )

            from core.security.log_sanitisation import (
                sanitise_for_terminal as _sft,
            )
            reasoning = _sft(str(analysis.get("reasoning") or ""), max_len=150)
            logger.info("\n  Reasoning: %s...", reasoning)
            if analysis.get('attack_scenario'):
                scenario = _sft(str(analysis.get("attack_scenario")), max_len=150)
                logger.info(
                    "  Attack Scenario: %s...", scenario,
                )

            # Verdict-triggered context expansion (--context-expansion,
            # default off): when THIS verdict is explicitly uncertain
            # (confidence=low or a full abstention), re-run the finding
            # once with the expanded window + 1-hop caller/callee
            # context. The join rule only ever upgrades certainty —
            # see packages.llm_analysis.context_expansion. Runs BEFORE
            # deep dataflow validation so that gate (and everything
            # downstream) sees the settled verdict. getattr keeps the
            # flag-off default and partially-constructed test agents
            # on the exact pre-flag path.
            # --context-toolloop rides the SAME trigger: when both
            # flags are on, the tool loop supersedes the one-shot
            # expansion — one trigger, one shared budget, one second
            # look per finding, never both.
            if getattr(self, "context_expansion", False) or getattr(
                self, "context_toolloop", False,
            ):
                from packages.llm_analysis.context_expansion import (
                    expansion_trigger,
                )
                _reason = expansion_trigger(analysis)
                if _reason is not None:
                    if getattr(self, "context_toolloop", False):
                        expanded = self._toolloop_and_rerun(
                            vuln, analysis, _reason,
                            meta=meta,
                            extra_blocks=tuple(extra_blocks),
                            analysis_schema=analysis_schema,
                            checklist=checklist,
                        )
                    else:
                        expanded = self._expand_context_and_rerun(
                            vuln, analysis, _reason,
                            meta=meta,
                            extra_blocks=tuple(extra_blocks),
                            analysis_schema=analysis_schema,
                            checklist=checklist,
                        )
                    if expanded is not None:
                        analysis = expanded
                        vuln.analysis = analysis
                        # Same tri-state discipline as the first
                        # verdict parse above.
                        vuln.exploitable = read_verdict(
                            analysis, "is_exploitable",
                        ) is True
                        vuln.exploitability_score = (
                            analysis.get("exploitability_score") or 0.0
                        )

            # Deep dataflow validation for high-confidence findings.
            # --deep-validate widens the gate to every dataflow
            # finding regardless of the initial verdict; the block
            # itself only ever downgrades (a validation that
            # "confirms" a non-exploitable finding does not flip it
            # to exploitable), so the widening is verdict-safe.
            if vuln.has_dataflow and (vuln.exploitable or self.deep_validate):
                # IRIS Tier 1 pre-flight — same pattern as the
                # `generate_exploit` gate below. A free CodeQL refutation
                # short-circuits the LLM-backed deep validation entirely.
                # Reuses the cached Tier 1 verdict if `validate_dataflow_claims`
                # already ran (the /agentic --validate-dataflow path);
                # otherwise discovers DBs lazily and runs Tier 1 against
                # this finding. Inconclusive / confirmed / no_check fall
                # through and the LLM call proceeds as before.
                gate = self._tier1_pre_flight(vuln)
                if gate == "refuted":
                    logger.info(
                        "⚠️  IRIS Tier 1 refuted dataflow for %s at %s:%s — skipping LLM deep validation", vuln.rule_id, vuln.file_path, vuln.start_line
                    )
                    vuln.exploitable = False
                    vuln.exploitability_score = 0.0
                    # Record the verdict in the same shape the LLM-backed
                    # validation would, so downstream consumers (report
                    # rendering, _tier1_pre_flight cache reuse from
                    # `generate_exploit`) see a consistent dataflow_validation
                    # record.
                    analysis["dataflow_validation"] = {
                        "verdict": "refuted",
                        "tier": "iris_tier1",
                        "false_positive": True,
                        "false_positive_reason": (
                            "iris_tier1_refuted: LocalFlowSource query "
                            "found no path; LLM deep validation skipped"
                        ),
                        "is_exploitable": False,
                    }
                elif self.deep_validate_disabled:
                    # Operator kill-switch: the free Tier 1 gate above
                    # still ran, but the LLM-backed deep validation is
                    # off for this run.
                    logger.info(
                        "⊘ Deep dataflow validation disabled "
                        "(--no-deep-validate)"
                    )
                else:
                    logger.info("\n%s", "─" * 70)
                    logger.info("🔍 Performing DEEP DATAFLOW VALIDATION...")
                    logger.info("─" * 70)

                    validation = self.validate_dataflow(vuln)

                    if validation:
                        # Update exploitability based on validation
                        if validation.get('false_positive'):
                            logger.info(
                                "⚠️  Validation marked as "
                                "False Positive:"
                            )
                            logger.info(
                                "    Reason: %s",
                                validation.get(
                                    "false_positive_reason"
                                ),
                            )
                            vuln.exploitable = False
                            vuln.exploitability_score = 0.0
                        elif read_verdict(validation, 'is_exploitable') is None:
                            # Schema validation nulls a missing or
                            # malformed is_exploitable — an abstention,
                            # not a verdict (a junk shape that slipped
                            # past it reads the same way). Casting it
                            # as "not exploitable" silently demoted a
                            # finding off a degraded response; leave
                            # the verdict untouched instead.
                            logger.info(
                                "⚠️  Validation returned no "
                                "exploitability verdict (abstained) — "
                                "verdict unchanged"
                            )
                        elif read_verdict(validation, 'is_exploitable') is False:
                            logger.info(
                                "⚠️  Validation determined "
                                "Not Exploitable:"
                            )
                            reason = (
                                validation.get(
                                    "exploitability_reasoning"
                                ) or ""
                            )[:150]
                            logger.info(
                                "    Reason: %s", reason,
                            )
                            vuln.exploitable = False
                            # Same null-vs-missing distinction as the
                            # log site above — explicit None from the
                            # LLM crashes `None * 0.5`.
                            _conf = validation.get('exploitability_confidence')
                            if _conf is None:
                                _conf = 0.0
                            vuln.exploitability_score = _conf * 0.5
                        else:
                            # Validation confirms exploitability
                            logger.info("✓ Validation confirms Exploitable")
                            # Use validation confidence to refine score —
                            # fall back to existing score if missing OR
                            # explicit null (max(float, None) → TypeError).
                            _conf = validation.get('exploitability_confidence')
                            if _conf is None:
                                _conf = vuln.exploitability_score
                            vuln.exploitability_score = max(
                                vuln.exploitability_score, _conf,
                            )

                        # Store validation in analysis
                        analysis['dataflow_validation'] = validation

            # Save detailed analysis
            analysis_file = self.out_dir / "analysis" / f"{_safe_id(vuln.finding_id)}.json"  # type: ignore[arg-type]
            save_json(analysis_file, {
                "finding_id": vuln.finding_id,
                "rule_id": vuln.rule_id,
                "file": vuln.file_path,
                "analysis": analysis,
            })

            return True

        except Exception as e:  # noqa: BLE001
            logger.error("✗ LLM analysis failed: %s", e)
            if _is_auth_error(e):
                print(
                    "⚠️  LLM authentication failed — "
                    "check your API key. Finding recorded "
                    "with an error status.",
                    file=sys.stderr,
                )
            else:
                logger.warning("  Recording analysis error for this finding")
            # Explicit error record — never a minted verdict. The
            # previous fallback marked scanner-severity-`error`
            # findings exploitable at 0.5 with `analysis=None` and no
            # marker, so a transport outage or auth failure was
            # indistinguishable from an analysed exploitable verdict
            # in the report. The `error` field is the canonical
            # marker (`core.run.finding_status.derive_status` keys on
            # it); `to_dict` stamps the explicit `status` too.
            vuln.exploitable = False
            vuln.exploitability_score = 0.0
            vuln.error = f"LLM analysis failed: {str(e) or type(e).__name__}"
            return False

    def _expand_context_and_rerun(
        self,
        vuln: VulnerabilityContext,
        first_analysis: dict[str, Any],
        reason: str,
        *,
        meta: dict[str, Any],
        extra_blocks: tuple,
        analysis_schema: dict[str, Any],
        checklist: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """One expanded re-run for an explicitly uncertain verdict.

        Widens the surrounding-context window to the derived
        ``EXPANDED_FINDING_CONTEXT_LINES``, attaches 1-hop
        caller/callee blocks through the existing assembly seams,
        sends ONE more analysis call under a distinct transcript
        subject (``<finding_id>::context-expansion`` — record/replay
        stays deterministic beside the base call's tag), and joins
        the two verdicts under the replace-only-when-more-confident
        rule. Both verdicts land in the chosen analysis dict's
        ``context_expansion`` record.

        Returns the chosen analysis dict, or ``None`` when the first
        verdict stands untouched because the expansion could not run
        (per-run cap reached / re-read failed / LLM call failed) —
        every such path is counted in the run stats and annotated on
        the record, never silent. Never raises.
        """
        from packages.llm_analysis.context_expansion import (
            EXPANDED_FINDING_CONTEXT_LINES,
            MAX_EXPANSIONS_PER_RUN,
            build_expansion_record,
            expansion_context_blocks,
            join_verdicts,
        )

        stats = self._expansion_stats
        stats["expansions_triggered"] += 1
        # Cap accounting: every ATTEMPT burns a slot — performed
        # expansions and failed ones alike (performed + errors) — so
        # an error-heavy run can never exceed the cap's worst-case
        # spend. `expansions_performed` itself stays honest: it counts
        # only expansions whose second LLM call was actually issued
        # (spend estimates multiply it by per-call cost), so a
        # pre-call failure burns its slot through `errors` without
        # inflating `performed`. A post-call failure counts in both
        # and burns two slots — conservative by design. The budget is
        # SHARED with the context tool loop (symmetric with the
        # loop-side check in _toolloop_and_rerun): trigger-site
        # supersession means both features never co-run on one finding
        # today, but the cap must hold even if a future fallback path
        # lets them co-spend within one run.
        spent = (
            stats["expansions_performed"]
            + stats["errors"]
            + self._toolloop_stats["loops_performed"]
            + self._toolloop_stats["errors"]
        )
        if spent >= MAX_EXPANSIONS_PER_RUN:
            stats["skipped_cap"] += 1
            logger.info(
                "⊘ Context expansion skipped for %s (%s): per-run cap "
                "of %d reached",
                vuln.finding_id, reason, MAX_EXPANSIONS_PER_RUN,
            )
            first_analysis["context_expansion"] = {
                "triggered": True,
                "reason": reason,
                "performed": False,
                "skipped": "expansion_cap",
            }
            return None

        original_context = vuln.surrounding_context
        llm_called = False
        try:
            logger.info(
                "🔎 Context expansion for %s (%s): re-running with "
                "±%d-line window + 1-hop callers/callees",
                vuln.finding_id, reason, EXPANDED_FINDING_CONTEXT_LINES,
            )
            if not vuln.read_vulnerable_code(
                context_lines=EXPANDED_FINDING_CONTEXT_LINES,
            ):
                raise RuntimeError("expanded-context re-read failed")

            function_name = meta.get("name") or ""
            hop_blocks = expansion_context_blocks(
                checklist, vuln.file_path or "", function_name,
                Path(vuln.repo_path),
            )

            from packages.llm_analysis.prompts import (
                build_analysis_prompt_bundle,
            )
            # Mirror of the base analysis bundle: identical inputs
            # except the widened surrounding_context and the appended
            # hop blocks. Exemplar attribution stays on the base
            # analysis (the re-run's exemplar usage is not
            # re-persisted).
            bundle = build_analysis_prompt_bundle(
                rule_id=vuln.rule_id,  # type: ignore[arg-type]
                level=vuln.level,
                file_path=vuln.file_path,  # type: ignore[arg-type]
                start_line=vuln.start_line,  # type: ignore[arg-type]
                end_line=vuln.end_line,  # type: ignore[arg-type]
                message=vuln.message,  # type: ignore[arg-type]
                code=vuln.full_code,  # type: ignore[arg-type]
                surrounding_context=vuln.surrounding_context,  # type: ignore[arg-type]
                has_dataflow=vuln.has_dataflow,
                dataflow_source=vuln.dataflow_source,
                dataflow_sink=vuln.dataflow_sink,
                dataflow_steps=vuln.dataflow_steps,
                compiler_evidence=vuln.finding.get("compiler_evidence"),
                metadata=meta,
                repo_path=str(vuln.repo_path),
                cwe_id=vuln.cwe_id,
                function_name=function_name,
                file_includes=meta.get("includes") or (),
                function_calls_made=(
                    meta.get("calls") or meta.get("callees") or ()
                ),
                extra_blocks=tuple(extra_blocks) + hop_blocks,
                verified_outcomes=(
                    self._get_verified_outcomes()
                    if self.use_verified_exemplars else ()
                ),
                budget_tokens=self._prompt_budget(),
                exemplar_usage={},
            )
            prompt = next(
                m.content for m in bundle.messages if m.role == "user"
            )
            system_prompt = next(
                m.content for m in bundle.messages if m.role == "system"
            )

            from core.llm.response_validation import (
                attempt_quality_retry,
                validate_structured_response,
            )
            # Distinct subject tag: the expansion call (and its
            # quality retry) is a different work item than the base
            # analysis — sharing the base tag would make replay serve
            # the base entry to whichever call comes first.
            with transcript_subject(
                f"{vuln.finding_id}::context-expansion",
            ):
                # "Performed" means the second LLM call was actually
                # issued — counted at the transport boundary, not at
                # attempt start, so pre-call failures never inflate it.
                stats["expansions_performed"] += 1
                llm_called = True
                raw_second, _full_response = self.llm.generate_structured(
                    prompt=prompt,
                    schema=analysis_schema,
                    system_prompt=system_prompt,
                    task_type=TaskType.ANALYSE,
                )
                if raw_second is None:
                    raise RuntimeError("expansion returned no analysis")
                validated = validate_structured_response(
                    raw_second, analysis_schema,
                )
                validated = attempt_quality_retry(
                    self.llm, validated, prompt, analysis_schema,
                    system_prompt=system_prompt,
                    task_type=TaskType.ANALYSE,
                    threshold=0.5,
                )
            second = validated.data

            # Same CVSS derivation the base verdict got — the join
            # may promote this dict to the finding's analysis.
            from packages.cvss import score_finding
            score_finding(second)

            chosen, replaced = join_verdicts(first_analysis, second)
            if replaced:
                stats["expansions_changed_verdict"] += 1
                logger.info(
                    "✓ Context expansion replaced the verdict for %s "
                    "(second verdict more confident)",
                    vuln.finding_id,
                )
            else:
                logger.info(
                    "✓ Context expansion kept the first verdict for %s "
                    "(second verdict not more confident)",
                    vuln.finding_id,
                )
                # The standing verdict was rendered on the ORIGINAL
                # window — restore it so the persisted context matches
                # the verdict that stands.
                vuln.surrounding_context = original_context
            kinds = {b.kind for b in hop_blocks}
            chosen["context_expansion"] = build_expansion_record(
                reason=reason,
                first=first_analysis,
                second=second,
                replaced=replaced,
                window_lines=EXPANDED_FINDING_CONTEXT_LINES,
                caller_context_attached="caller-call-sites" in kinds,
                callee_context_attached="callee-sources" in kinds,
            )
            return chosen
        except Exception as e:  # noqa: BLE001
            stats["errors"] += 1
            vuln.surrounding_context = original_context
            from core.security.log_sanitisation import (
                sanitise_for_terminal as _sft,
            )
            detail = _sft(str(e), max_len=200)
            logger.warning(
                "Context expansion failed for %s — first verdict "
                "stands: %s",
                vuln.finding_id, detail,
            )
            first_analysis["context_expansion"] = {
                "triggered": True,
                "reason": reason,
                # Honest: True only when the second LLM call was
                # actually issued before the failure.
                "performed": llm_called,
                "error": detail,
            }
            return None

    def _toolloop_and_rerun(
        self,
        vuln: VulnerabilityContext,
        first_analysis: dict[str, Any],
        reason: str,
        *,
        meta: dict[str, Any],
        extra_blocks: tuple,
        analysis_schema: dict[str, Any],
        checklist: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Bounded retrieval tool loop for an explicitly uncertain verdict.

        Same trigger, same expanded starting context and same join
        contract as ``_expand_context_and_rerun`` — but instead of one
        blind wider re-ask, the model may spend up to
        ``MAX_TOOLLOOP_TURNS - 1`` turns REQUESTING specific context
        (``context_requests`` in the augmented schema: read_span /
        list_callers / list_callees, validated and served by
        ``packages.llm_analysis.context_toolloop``) before rendering
        its verdict; the final allowed turn uses the base schema, so
        the loop mechanically ends in a verdict. Each turn is one LLM
        call under its own transcript subject
        (``<finding_id>::toolloop::turn<N>`` — record/replay stays
        deterministic per turn).

        Budget is SHARED with the one-shot expansion: one triggered
        second look (loop or expansion) per slot, gated on the same
        attempt accounting (performed + errors across both features),
        so enabling the loop never raises the number of findings that
        get re-examined — only the per-finding call count, bounded by
        the turn cap.

        Returns the chosen analysis dict, or ``None`` when the first
        verdict stands untouched (cap reached / re-read failed / LLM
        call failed) — every such path is counted and annotated, never
        silent. Never raises. A stated confident verdict is never
        demoted: the join is ``join_verdicts`` unchanged.
        """
        from packages.llm_analysis.context_expansion import (
            EXPANDED_FINDING_CONTEXT_LINES,
            MAX_EXPANSIONS_PER_RUN,
            expansion_context_blocks,
            join_verdicts,
        )
        from packages.llm_analysis.context_toolloop import (
            CONTEXT_REQUESTS_FIELD,
            MAX_TOOLLOOP_TURNS,
            ToolLoopState,
            augment_schema,
            build_toolloop_record,
            has_requests,
            run_turn_requests,
        )

        stats = self._toolloop_stats
        stats["loops_triggered"] += 1
        # Shared budget with --context-expansion: both features spend
        # the same MAX_EXPANSIONS_PER_RUN slots, one per attempted
        # second look, with the expansion's honest attempt accounting
        # (performed + errors) on both counters.
        spent = (
            self._expansion_stats["expansions_performed"]
            + self._expansion_stats["errors"]
            + stats["loops_performed"]
            + stats["errors"]
        )
        if spent >= MAX_EXPANSIONS_PER_RUN:
            stats["skipped_cap"] += 1
            logger.info(
                "⊘ Context tool loop skipped for %s (%s): shared "
                "per-run cap of %d reached",
                vuln.finding_id, reason, MAX_EXPANSIONS_PER_RUN,
            )
            first_analysis["context_toolloop"] = {
                "triggered": True,
                "reason": reason,
                "performed": False,
                "skipped": "expansion_cap",
            }
            return None

        original_context = vuln.surrounding_context
        llm_called = False
        state = None
        try:
            logger.info(
                "🔎 Context tool loop for %s (%s): ±%d-line window + "
                "up to %d retrieval turns",
                vuln.finding_id, reason, EXPANDED_FINDING_CONTEXT_LINES,
                MAX_TOOLLOOP_TURNS,
            )
            if not vuln.read_vulnerable_code(
                context_lines=EXPANDED_FINDING_CONTEXT_LINES,
            ):
                raise RuntimeError("expanded-context re-read failed")

            function_name = meta.get("name") or ""
            hop_blocks = expansion_context_blocks(
                checklist, vuln.file_path or "", function_name,
                Path(vuln.repo_path),
            )
            state = ToolLoopState.for_repo(
                vuln.repo_path,
                checklist=checklist,
                finding_file=vuln.file_path or "",
            )

            from core.llm.response_validation import (
                attempt_quality_retry,
                validate_structured_response,
            )
            from packages.llm_analysis.prompts import (
                build_analysis_prompt_bundle,
            )

            result_blocks: tuple = ()
            turn_records: list[dict[str, Any]] = []
            second: dict[str, Any] | None = None
            end_reason = "verdict"
            for turn in range(1, MAX_TOOLLOOP_TURNS + 1):
                # Requesting is closed on the final turn (the loop
                # must end in a verdict) and once the per-finding
                # byte budget is spent (nothing more can be served).
                request_allowed = turn < MAX_TOOLLOOP_TURNS
                if request_allowed and state.byte_budget_exhausted():
                    request_allowed = False
                    end_reason = "byte_cap"
                elif not request_allowed:
                    end_reason = "turn_cap"
                schema = (
                    augment_schema(analysis_schema)
                    if request_allowed else analysis_schema
                )
                # Rebuilt each turn: identical inputs except the
                # accumulated tool-result blocks. Per-turn cost stays
                # bounded — file splits are cached on the loop state,
                # and the appended blocks are byte-capped.
                bundle = build_analysis_prompt_bundle(
                    rule_id=vuln.rule_id,  # type: ignore[arg-type]
                    level=vuln.level,
                    file_path=vuln.file_path,  # type: ignore[arg-type]
                    start_line=vuln.start_line,  # type: ignore[arg-type]
                    end_line=vuln.end_line,  # type: ignore[arg-type]
                    message=vuln.message,  # type: ignore[arg-type]
                    code=vuln.full_code,  # type: ignore[arg-type]
                    surrounding_context=vuln.surrounding_context,  # type: ignore[arg-type]
                    has_dataflow=vuln.has_dataflow,
                    dataflow_source=vuln.dataflow_source,
                    dataflow_sink=vuln.dataflow_sink,
                    dataflow_steps=vuln.dataflow_steps,
                    compiler_evidence=vuln.finding.get("compiler_evidence"),
                    metadata=meta,
                    repo_path=str(vuln.repo_path),
                    cwe_id=vuln.cwe_id,
                    function_name=function_name,
                    file_includes=meta.get("includes") or (),
                    function_calls_made=(
                        meta.get("calls") or meta.get("callees") or ()
                    ),
                    extra_blocks=(
                        tuple(extra_blocks) + hop_blocks + result_blocks
                    ),
                    verified_outcomes=(
                        self._get_verified_outcomes()
                        if self.use_verified_exemplars else ()
                    ),
                    budget_tokens=self._prompt_budget(),
                    exemplar_usage={},
                )
                prompt = next(
                    m.content for m in bundle.messages if m.role == "user"
                )
                system_prompt = next(
                    m.content for m in bundle.messages if m.role == "system"
                )
                # One subject per turn: each turn is its own work item
                # for record/replay (a retry within the turn shares
                # the turn's subject, same as the base call's).
                with transcript_subject(
                    f"{vuln.finding_id}::toolloop::turn{turn}",
                ):
                    # Honest accounting at the transport boundary —
                    # see _expand_context_and_rerun.
                    stats["turns_performed"] += 1
                    if not llm_called:
                        stats["loops_performed"] += 1
                        llm_called = True
                    raw_turn, _full_response = self.llm.generate_structured(
                        prompt=prompt,
                        schema=schema,
                        system_prompt=system_prompt,
                        task_type=TaskType.ANALYSE,
                    )
                    if raw_turn is None:
                        raise RuntimeError("tool loop returned no analysis")
                    validated = validate_structured_response(
                        raw_turn, schema,
                    )
                    # Strip the request field in every case — it never
                    # rides a persisted analysis dict. (On base-schema
                    # turns validation already dropped it.)
                    requests = validated.data.pop(
                        CONTEXT_REQUESTS_FIELD, None,
                    )
                    if request_allowed and has_requests(requests):
                        # Request turn: serve (or refuse) each request
                        # and loop. No quality retry here — a request
                        # turn legitimately abstains on the verdict
                        # fields, and a retry would be a wasted paid
                        # call.
                        block, records = run_turn_requests(
                            requests, state,
                        )
                        turn_records.append(
                            {"turn": turn, "requests": records},
                        )
                        if block is not None:
                            result_blocks = result_blocks + (block,)
                        continue
                    # Verdict turn: the model answered (or the final /
                    # byte-capped turn forced the base schema). Only
                    # here is the quality retry worth paying for.
                    validated = attempt_quality_retry(
                        self.llm, validated, prompt, schema,
                        system_prompt=system_prompt,
                        task_type=TaskType.ANALYSE,
                        threshold=0.5,
                    )
                    validated.data.pop(CONTEXT_REQUESTS_FIELD, None)
                    second = validated.data
                    break

            if second is None:  # pragma: no cover — loop invariant
                raise RuntimeError("tool loop ended without a verdict")
            if end_reason == "turn_cap":
                stats["turn_cap_hits"] += 1
            elif end_reason == "byte_cap":
                stats["byte_cap_hits"] += 1

            # Same CVSS derivation the base verdict got — the join
            # may promote this dict to the finding's analysis.
            from packages.cvss import score_finding
            score_finding(second)

            chosen, replaced = join_verdicts(first_analysis, second)
            if replaced:
                stats["loops_changed_verdict"] += 1
                logger.info(
                    "✓ Context tool loop replaced the verdict for %s "
                    "(final verdict more confident)",
                    vuln.finding_id,
                )
            else:
                logger.info(
                    "✓ Context tool loop kept the first verdict for %s "
                    "(final verdict not more confident)",
                    vuln.finding_id,
                )
                # The standing verdict was rendered on the ORIGINAL
                # window — restore it so the persisted context matches
                # the verdict that stands.
                vuln.surrounding_context = original_context
            kinds = {b.kind for b in hop_blocks}
            chosen["context_toolloop"] = build_toolloop_record(
                reason=reason,
                first=first_analysis,
                final=second,
                replaced=replaced,
                turns=turn_records,
                end_reason=end_reason,
                total_result_bytes=state.total_result_bytes,
                window_lines=EXPANDED_FINDING_CONTEXT_LINES,
                caller_context_attached="caller-call-sites" in kinds,
                callee_context_attached="callee-sources" in kinds,
            )
            return chosen
        except Exception as e:  # noqa: BLE001
            stats["errors"] += 1
            vuln.surrounding_context = original_context
            from core.security.log_sanitisation import (
                sanitise_for_terminal as _sft,
            )
            detail = _sft(str(e), max_len=200)
            logger.warning(
                "Context tool loop failed for %s — first verdict "
                "stands: %s",
                vuln.finding_id, detail,
            )
            first_analysis["context_toolloop"] = {
                "triggered": True,
                "reason": reason,
                # Honest: True only when at least one loop LLM call
                # was actually issued before the failure.
                "performed": llm_called,
                "error": detail,
            }
            return None
        finally:
            # Served/refused fold into the run stats EXACTLY once, on
            # every exit path — success and failure alike. Folding on
            # the success path and again in the except handler would
            # double-count when a failure lands between the fold and
            # the return.
            if state is not None:
                stats["tool_calls_served"] += state.served
                stats["tool_calls_refused"] += state.refused

    def _tier1_pre_flight(self, vuln: VulnerabilityContext) -> str:
        """Run IRIS Tier 1 against `vuln` if a CodeQL DB is available.

        Returns one of "confirmed" / "refuted" / "inconclusive" /
        "no_check". Refuted is the only verdict that gates exploit
        generation — everything else proceeds. See
        `dataflow_validation.tier1_check_finding` for the verdict
        semantics.

        Two paths to a verdict, in priority order:

          1. Reuse `vuln.analysis['dataflow_validation']` if the
             orchestrator already ran `validate_dataflow_claims` on
             this finding. Avoids a second CodeQL invocation
             (free-but-not-zero), and survives the case where the
             CodeQL DB has been cleaned up between phases — the
             cached verdict still tells us what to do.
          2. Otherwise: discover DBs lazily from `<out_dir>/codeql/`
             and call `tier1_check_finding`. If the codeql phase
             didn't run for this target, the DB dict is empty and
             the gate becomes a no-op.

        The gate must never raise — any exception falls through to
        "no_check" so a sandbox / discovery / config bug can't break
        the exploit pipeline.
        """
        # Path 1: reuse orchestrator's earlier validation if present.
        existing = (vuln.analysis or {}).get("dataflow_validation") or {}
        if not isinstance(existing, dict):
            existing = {}
        verdict = existing.get("verdict")
        if verdict in ("confirmed", "inconclusive"):
            return verdict
        if verdict == "refuted":
            from packages.llm_analysis.verification_tier import mechanical_receipt

            # This gate stamps a CodeQL refutation. Cached diagnostics or
            # other proof mechanisms cannot acquire that producer identity.
            if all(existing.get(key) is None or isinstance(existing.get(key), str)
                   for key in ("method", "tier")) and mechanical_receipt(
                {"analysis": {"dataflow_validation": existing}}, "false_positive",
            ) == "codeql:dataflow":
                return verdict

        # Path 2: fresh Tier 1 check against the run's CodeQL DBs.
        if getattr(self, "_codeql_dbs", None) is None:
            try:
                from packages.llm_analysis.dataflow_validation import (
                    discover_codeql_databases,
                )
                self._codeql_dbs = discover_codeql_databases(self.out_dir) or {}
            except Exception as e:  # noqa: BLE001
                logger.debug("Tier 1 gate: DB discovery failed: %s", e)
                self._codeql_dbs = {}
        if not self._codeql_dbs:
            return "no_check"
        try:
            from packages.llm_analysis.dataflow_validation import (
                tier1_check_finding,
            )
            return tier1_check_finding(vuln.finding, self._codeql_dbs,
                                       target_path=self.repo_path)
        except Exception as e:  # noqa: BLE001
            # The gate must never break the pipeline. Log and proceed.
            logger.debug("Tier 1 gate: check raised: %s", e)
            return "no_check"

    def _smt_pre_flight(self, vuln: VulnerabilityContext) -> str:
        """Free SMT path-feasibility check using the LLM-extracted
        ``path_conditions`` / ``path_profile`` fields on this finding's
        analysis. Same shape as ``_tier1_pre_flight`` but reads SMT
        instead of CodeQL.

        Returns one of "refuted" / "confirmed" / "no_check":

          "refuted"   — SMT proved the conditions mutually exclusive;
                        the dangerous path is unreachable. Caller
                        should skip downstream LLM cost.
          "confirmed" — SMT found a satisfying assignment. Path is
                        reachable; falls through to exploit gen as
                        before. (Witness model is also recorded in
                        the analysis dict for downstream PoC seeding
                        in a future PR.)
          "no_check"  — no path_conditions on the analysis OR Z3 not
                        installed OR conditions unparseable. Same
                        meaning as the IRIS gate's no_check: caller
                        proceeds without information.

        Never raises — any failure mode returns "no_check" so the
        exploit pipeline is never broken by SMT issues.
        """
        analysis = vuln.analysis or {}
        # Same field-precedence as Tier 4 (`_tier4_smt_refine` in
        # dataflow_validation.py): nested deep-validation block wins
        # over top-level analysis.
        nested = analysis.get("dataflow_validation") or {}
        conditions = (
            nested.get("path_conditions")
            or analysis.get("path_conditions")
            or []
        )
        if not conditions:
            return "no_check"
        # Same schema-drift coercion as the Tier 4 twin
        # (`dataflow_validation._tier4_smt_refine_inner`): LLMs
        # routinely emit `path_profile` as an int/list/dict — the
        # shared to_lower_token_safe degrades to None instead of
        # crashing `.strip()` (which would abort the whole sequential
        # run out of `generate_exploit`). None means GUESSED
        # signedness: validate_path then reports infeasible only when
        # both signedness profiles agree. A pinned "uint64" default
        # asserted knowledge the LLM never declared — the ubiquitous
        # C signed error check (ret < 0) encoded as ULT(ret, 0),
        # unsat, and refuted a live finding outright.
        profile = to_lower_token_safe(
            nested.get("path_profile") or analysis.get("path_profile"),
            "",
        ) or None

        try:
            from packages.exploit_feasibility.smt_path import validate_path
        except ImportError as e:
            logger.debug("SMT pre-flight: substrate unavailable: %s", e)
            return "no_check"

        try:
            smt = validate_path(conditions, profile=profile)
        except Exception as e:  # noqa: BLE001
            logger.debug("SMT pre-flight: check raised: %s", e)
            return "no_check"

        if not smt.get("smt_available"):
            return "no_check"

        feasible = smt.get("feasible")
        if feasible is False:
            return "refuted"
        if feasible is True:
            return "confirmed"
        # feasible is None — Z3 timed out / all conditions unparseable.
        return "no_check"

    def generate_exploit(self, vuln: VulnerabilityContext) -> bool:

        if not vuln.exploitable:
            logger.debug("⊘ Skipping exploit generation (not exploitable)")
            return False

        # IRIS Tier 1 pre-flight gate — free CodeQL check before paying
        # for LLM exploit generation. If discovery surfaces an in-repo
        # LocalFlowSource query for the finding's (lang, CWE) and that
        # query refutes the dataflow (zero matches under the broad
        # source model), skip generation. Inconclusive / confirmed /
        # no_check fall through and proceed as before.
        gate = self._tier1_pre_flight(vuln)
        if gate == "refuted":
            logger.info(
                "⊘ Skipping exploit generation: IRIS Tier 1 refuted the dataflow claim for %s at %s:%s", vuln.rule_id, vuln.file_path, vuln.start_line
            )
            vuln.analysis = (vuln.analysis or {})
            vuln.analysis["exploit_skipped_reason"] = (
                "iris_tier1_refuted: Tier 1 LocalFlowSource query "
                "found no path; no LLM tokens spent"
            )
            return False

        # SMT pre-flight gate — free Z3 check using the same
        # `path_conditions` field that /agentic --validate-dataflow
        # Tier 4 reads. Fires only when the per-finding analysis
        # populated path_conditions (typically CWE-190/125/787/476/191).
        # Refute on unsat → skip exploit gen for free. Mirrors the IRIS
        # Tier 1 gate above; same fail-open semantics (any failure
        # → no_check → fall through).
        smt_gate = self._smt_pre_flight(vuln)
        if smt_gate == "refuted":
            logger.info(
                "⊘ Skipping exploit generation: SMT proved path conditions unsatisfiable for %s at %s:%s", vuln.rule_id, vuln.file_path, vuln.start_line
            )
            vuln.analysis = (vuln.analysis or {})
            vuln.analysis["exploit_skipped_reason"] = (
                "smt_unsat: path conditions are mutually exclusive; "
                "the dangerous path is unreachable. No LLM tokens spent."
            )
            return False

        logger.info("─" * 70)
        logger.info("Generating exploit PoC for %s", vuln.rule_id)
        logger.info("   Target: %s:%s", vuln.file_path, vuln.start_line)

        from packages.llm_analysis.prompts.exploit import build_exploit_prompt_bundle
        from packages.llm_analysis.source_intel_inject import (
            evidence_blocks_for_finding,
        )

        si_blocks = evidence_blocks_for_finding({
            "rule_id": vuln.rule_id,
            "repo_path": str(vuln.repo_path),
            "metadata": vuln.metadata or {},
        })

        bundle = build_exploit_prompt_bundle(
            rule_id=vuln.rule_id,  # type: ignore[arg-type]
            file_path=vuln.file_path,  # type: ignore[arg-type]
            start_line=vuln.start_line,  # type: ignore[arg-type]
            level=vuln.level,
            analysis=vuln.analysis,  # type: ignore[arg-type]
            code=vuln.full_code,  # type: ignore[arg-type]
            surrounding_context=vuln.surrounding_context,  # type: ignore[arg-type]
            feasibility=vuln.feasibility if hasattr(vuln, 'feasibility') else None,
            extra_blocks=si_blocks,
        )
        prompt = next(m.content for m in bundle.messages if m.role == "user")
        system_prompt = next(m.content for m in bundle.messages if m.role == "system")

        try:
            logger.info("Requesting exploit code from LLM...")

            # transcript_subject keys the LLM-transcript record/replay
            # seam to this finding (see analyze_vulnerability).
            with transcript_subject(vuln.finding_id):
                response = self.llm.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=0.8,  # Higher creativity for exploit generation. YMMV
                    task_type=TaskType.GENERATE_CODE,
                )

            if response is None:
                logger.info("No external LLM available — skipping exploit generation")
                return False

            # Extract code from response
            exploit_code = self._extract_code(response.content)

            if exploit_code:
                vuln.exploit_code = exploit_code

                # Save exploit
                exploit_name = f"{_safe_id(vuln.finding_id)}_exploit.cpp"  # type: ignore[arg-type]
                exploit_file = (
                    self.out_dir / "exploits" / exploit_name
                )
                exploit_file.parent.mkdir(exist_ok=True, parents=True)
                exploit_file.write_text(exploit_code)

                logger.info("   ✓ Exploit generated: %d bytes", len(exploit_code))
                logger.info("   ✓ Saved to: %s", exploit_file.name)

                # Compile-verify the LLM's output. Pre-fix, exploit_code
                # was saved unconditionally with no signal about whether
                # it would build — operators downstream had no way to
                # distinguish a viable PoC from a hallucinated one. The
                # sandbox-wrapped gcc invocation here matches the
                # pattern /codeql --autonomous has used since v2.0; the
                # only new thing is wiring it into /agentic's path.
                # Verdict populates ``ExploitResult.result``-equivalent
                # fields on the finding so reporting can surface
                # "exploit compiled" rates per run. Gated on
                # ``self.verify_exploits`` so operators with tight
                # time budgets can opt out via constructor / CLI flag.
                # When ``execute_exploits`` is on (dynamic trust
                # granted), the unified compile-and-execute path runs
                # instead so the binary is reachable for the sandboxed
                # run before tempdir cleanup. Execution requires the
                # compile prerequisite: ``execute_exploits=True,
                # verify_exploits=False`` falls back to compile-only
                # semantics (same rule as crash-agent).
                if self.verify_exploits and self.execute_exploits:
                    self._compile_and_execute_exploit(vuln, exploit_code)
                elif self.verify_exploits:
                    self._verify_exploit_compiles(vuln, exploit_code)

                # Intent-match judgement on the (possibly compile-
                # verified) exploit. Runs heuristics first (cheap);
                # escalates to a 2-step LLM tiebreak on ambiguous
                # cases. Gated on ``self.judge_intent`` so operators
                # opting out via ``--no-judge-intent`` skip the
                # tiebreak's LLM cost. See
                # ``packages.llm_analysis.intent_match`` for design.
                if self.judge_intent:
                    self._judge_exploit_intent(vuln, exploit_code)

                # Record the LLM-emitted exploit as a canonical
                # Witness (source=LLM_EMIT_RUN, outcome=NOT_RUN).
                # Same data path as fuzz witnesses; downstream
                # consumers filter by ``source`` when they care
                # about provenance. Gated on
                # ``self.record_witnesses``; failures are non-
                # fatal — the exploit file on disk is unaffected.
                if self.record_witnesses:
                    self._record_exploit_witness(vuln, exploit_code)

                return True
            logger.warning("   ✗ LLM response did not contain valid code")
            return False

        except Exception as e:  # noqa: BLE001
            logger.error("   ✗ Exploit generation failed: %s", e)
            if _is_auth_error(e):
                print("⚠️  LLM authentication failed — check your API key.")
            return False

    # File extensions that map to languages the gcc-based validator
    # can compile. Retained as a class attribute for back-compat with
    # external tests that mirror it onto stub agents; the canonical
    # set now lives in ``packages.llm_analysis.exploit_verify``.
    _COMPILABLE_EXTENSIONS = frozenset({
        ".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp",
    })

    def _verify_exploit_compiles(
        self, vuln: VulnerabilityContext, exploit_code: str,
    ) -> None:
        """Compile-check the LLM-emitted exploit in a sandbox.

        Thin wrapper around
        :func:`packages.llm_analysis.exploit_verify.compile_verify`
        that maps the shared helper's ``(compiled, errors)`` tuple
        onto the finding's ``exploit_compiled`` /
        ``exploit_compile_errors`` fields. See ``exploit_verify`` for
        the verification mechanics, language gate, sanitisation, and
        failure-mode semantics.

        Failures here are non-fatal: the helper returns ``None`` on
        unattempted/aborted verification rather than raising, so the
        exploit artefact remains on disk regardless and downstream
        reporting can distinguish "not attempted" (None) from
        "failed to compile" (False) from "compiled cleanly" (True).
        """
        from packages.llm_analysis.exploit_verify import compile_verify
        compiled, errors = compile_verify(
            exploit_code,
            vuln.file_path,
            vuln.finding_id,  # type: ignore[arg-type]
            logger,
        )
        vuln.exploit_compiled = compiled
        vuln.exploit_compile_errors = errors

    def _compile_and_execute_exploit(
        self, vuln: VulnerabilityContext, exploit_code: str,
    ) -> None:
        """Compile-verify AND sandbox-execute the LLM-emitted exploit.

        The P9 execution oracle for /agentic: same
        ``exploit_verify.compile_and_execute`` machinery the
        crash-agent uses (sandboxed run, network blocked, outcome
        classified via ``core.witness.outcome_from_sandbox_info``).
        The raw outcome is NOT unforgeable — a hostile target binary
        can print a fake sanitizer report or exit(139) into the shared
        stream — so ``execute_detail.evidence_grade`` carries the
        waitstatus-oracle tier and only ``"mechanical"`` may reach the
        CONFIRMED verification tier. Threads the outcome onto the
        finding as ``execute_outcome`` / ``execute_detail``; the
        witness recorder upgrades the Witness from NOT_RUN to the
        observed outcome.

        Failures are non-fatal — any error path leaves
        ``execute_outcome=None`` and behaves like compile-only — with
        one deliberate exception: a ``SandboxFloorError`` (containment
        floor unmet) stamps the structured unverifiable-environment
        verdict on the finding and re-raises (record-then-raise).
        """
        from core.sandbox import SandboxFloorError
        from core.witness import WitnessOutcome, refusal_detail

        from packages.llm_analysis.exploit_verify import compile_and_execute

        try:
            compiled, errors, outcome, detail = compile_and_execute(
                exploit_code,
                vuln.file_path,
                vuln.finding_id,  # type: ignore[arg-type]
                target_binary_path=None,
                timeout=self.execute_timeout,
                logger=logger,
                sanitizers=self.execute_sanitizers,
            )
        except SandboxFloorError as exc:
            # Record-then-raise: stamp the structured unverifiable-
            # environment verdict on THIS finding (UNKNOWN = "couldn't
            # even run the sandbox" — an environment verdict, never a
            # negative result), then re-raise so the host
            # misconfiguration fails the run loudly exactly once.
            vuln.execute_outcome = WitnessOutcome.UNKNOWN.value
            vuln.execute_detail = refusal_detail(exc) or {}
            raise
        vuln.exploit_compiled = compiled
        vuln.exploit_compile_errors = errors
        if outcome is not None:
            vuln.execute_outcome = outcome.value
            vuln.execute_detail = detail

    @staticmethod
    def _resolve_execute_outcome(value: str | None):
        """Map the string form on the finding back to WitnessOutcome.

        Same defensive re-lift as the crash-agent's recorder: unknown
        strings map to ``UNKNOWN`` rather than raising so a future
        writer of an unrecognised value cannot break the witness
        record.
        """
        if not value:
            return None
        from core.witness import WitnessOutcome
        try:
            return WitnessOutcome(value)
        except ValueError:
            return WitnessOutcome.UNKNOWN

    def _judge_exploit_intent(
        self, vuln: VulnerabilityContext, exploit_code: str,
    ) -> None:
        """Run IntentMatchJudge v1 against the LLM-emitted exploit.

        Skips findings the analysis pass already triaged as false
        positives — judging an exploit for a finding the LLM
        rejected is allocation that's not worth the cost.

        Heuristic-first; LLM tiebreak only on ambiguous results.
        Failures (LLM error, missing config) leave the verdict as
        ``uncertain`` with the error captured in
        ``intent_match['llm_error']`` — never raises.
        """
        # Skip when analysis already classified the finding as FP.
        # No exploit can meaningfully target a non-bug. Be defensive
        # against ``vuln.analysis`` being non-dict — the type hint
        # says ``Optional[Dict[str, Any]]`` but in-flight pipelines
        # have been observed to set it to other shapes (raw response
        # strings, lists). Treat anything non-dict as "no analysis
        # signal" and proceed to judge.
        if isinstance(vuln.analysis, dict):
            is_tp = vuln.analysis.get("is_true_positive")
            if is_tp is False:
                logger.debug(
                    "   · Skipping intent-match for %s (analysis is_true_positive=False)", vuln.finding_id
                )
                return

        # Function name from inventory-checklist metadata. Defensive
        # against ``vuln.metadata`` being non-dict — same shape-
        # tolerance reasoning as for vuln.analysis above.
        if isinstance(vuln.metadata, dict):
            function_name = vuln.metadata.get("name")
        else:
            function_name = None

        from dataclasses import asdict

        from packages.llm_analysis.intent_match import intent_match

        verdict = intent_match(
            exploit_code=exploit_code,
            finding_file_path=vuln.file_path,
            finding_function_name=function_name,
            finding_cwe=vuln.cwe_id,
            finding_message=vuln.message,
            exploit_compile_errors=list(vuln.exploit_compile_errors),
            llm_client=self.llm,
            logger=logger,
        )
        vuln.intent_match = asdict(verdict)

        if verdict.verdict == "matches":
            logger.info(
                "   ✓ Intent-match: matches "
                "(confidence=%.2f, used_llm=%s)",
                verdict.confidence,
                verdict.used_llm,
            )
        elif verdict.verdict == "off_target":
            logger.info(
                "   ⚠ Intent-match: off_target "
                "(confidence=%.2f, used_llm=%s) — "
                "exploit may have hit a different bug",
                verdict.confidence,
                verdict.used_llm,
            )
        else:
            logger.info(
                "   · Intent-match: uncertain (used_llm=%s)", verdict.used_llm
            )

    def _guard_dominance_refute(self, finding: dict) -> dict | None:
        """P23 pre-LLM refuter for missing-check-shaped findings.

        Binds (identifier, sink) from the finding's claim text; when a
        warm CPG exists, asks Joern whether a condition on the
        identifier dominates every matched sink call site. Returns the
        dominator receipt when the claim is refuted, else ``None``
        (no binding / cold CPG / not refuted). The Joern server is
        started lazily on the FIRST finding that binds and reused for
        the rest of the run — zero cost when nothing binds or no
        cached CPG exists.
        """
        from core.orchestration.guard_dominance import (
            missing_check_binding,
            refute_finding,
        )
        if missing_check_binding(finding) is None:
            return None
        server = self._acquire_guard_dominance_server()
        if server is None:
            return None
        return refute_finding(finding, Path(self.repo_path), server)

    def _acquire_guard_dominance_server(self):
        """Lazy warm-CPG Joern server; probed at most once per run."""
        if self._gd_server_probed:
            return self._gd_server
        self._gd_server_probed = True
        from core.orchestration.guard_dominance import acquire_warm_server
        out_dir = Path(self.out_dir)
        # /agentic analysis child writes to <run>/autonomous — the
        # cached CPG lives under the run dir or the project dir.
        self._gd_server = acquire_warm_server(
            Path(self.repo_path), out_dir.parent, out_dir.parent.parent,
        )
        return self._gd_server

    def _stop_guard_dominance_server(self) -> None:
        if getattr(self, "_gd_server", None) is not None:
            # JoernServer.stop() can leak OSError from signalling and
            # subprocess.TimeoutExpired from the post-SIGKILL wait.
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                self._gd_server.stop()  # type: ignore[attr-defined]
        self._gd_server = None
        self._gd_server_probed = False

    def _fail_open_adjudicate(self, finding: dict) -> dict | None:
        """Fail-open channel receipt for one finding, or ``None``.

        The channel adjudicates role × handler outcome × fallibility
        mechanically (no server, no subprocess) and returns a receipt
        dict only for a ``refuted`` or ``confirmed`` verdict; the
        caller decides skip-vs-corroborate. Claim-shape binding and
        the per-run cap are the caller's (they gate whether this is
        called at all).
        """
        from core.orchestration.fail_open_channel import (
            adjudicate_finding,
        )
        return adjudicate_finding(
            finding, Path(self.repo_path), out_dir=self.out_dir,
        )

    _SYNTHESIZED_RULE_PREFIX = "synthesized:"

    def _record_graduated_rule_feedback(self, vuln) -> None:
        """Feed an analysis verdict back to the rule library (P7).

        Graduated-rule findings carry ``rule_id =
        "synthesized:<library_rule_id>"`` (stamped by the scanner's
        graduated stage). When the LLM analysis reached a
        true/false-positive verdict, record it via
        ``RuleLibrary.record_match`` so per-rule precision keeps
        updating after graduation — rules that decay below the
        retirement threshold get archived on the next /audit pass.
        """
        rule_id = getattr(vuln, "rule_id", "") or ""
        if not rule_id.startswith(self._SYNTHESIZED_RULE_PREFIX):
            return
        analysis = vuln.analysis if isinstance(vuln.analysis, dict) else {}
        is_tp = read_verdict(analysis, "is_true_positive")
        if is_tp is None:
            # No verdict (absent, schema-nulled, or a junk shape —
            # a non-verdict either way): recording it would write a
            # fabricated precision event to the rule library.
            return
        library_rule_id = rule_id[len(self._SYNTHESIZED_RULE_PREFIX):]
        from packages.checker_synthesis.library import RuleLibrary
        # Default library dir — the same resolution /audit's
        # graduation pass uses, so feedback lands on the same
        # manifest the rule graduated from.
        RuleLibrary().record_match(library_rule_id, is_tp=is_tp)
        logger.debug(
            "graduated-rule feedback: %s is_tp=%s",
            library_rule_id, is_tp,
        )

    def _get_verified_outcomes(self):
        """Collect (once per run) the verified-outcome corpus visible to this
        run — its own witness store plus, when a project is active, sibling
        runs'. The substrate that primes analysis prompts with RAPTOR's own
        prior confirmations (Tier-3 retrieval).

        Best-effort: returns ``[]`` on any failure (substrate absent, no
        stores, project resolution error) so analysis is never blocked.
        """
        if self._verified_outcomes is not None:
            return self._verified_outcomes
        outcomes = []
        try:
            from core.labeled_attempts.view import collect_outcomes
            project_root = None
            try:
                from core.run.output import _resolve_active_project
                active = _resolve_active_project()
                if active:
                    project_root = Path(active[0])
            except Exception:  # noqa: BLE001
                project_root = None
            outcomes = collect_outcomes(self.out_dir, project_root=project_root)
        except Exception as e:
            logger.debug(
                "verified-outcome collection skipped: %s", e, exc_info=True,
            )
            outcomes = []
        self._verified_outcomes = outcomes
        return outcomes

    def _record_exploit_witness(
        self, vuln: VulnerabilityContext, exploit_code: str,
    ) -> None:
        """Record the LLM-emitted exploit as a canonical Witness.

        Lazy-opens ``self._witness_store`` against
        ``self.out_dir / "witnesses"`` on first call so prep-only
        runs never touch the filesystem. Reads ``compile_verify``
        and ``intent_match`` verdicts off the finding for the
        ``outcome_detail``; both may be ``None`` if their gates
        were disabled.

        Failures are non-fatal: a witness-store I/O error, an
        adapter exception, or a non-UTF-8 exploit_code (LLMs
        sometimes emit binary-looking fixtures inside code blocks)
        all log+continue. The exploit artefact on disk is the
        primary record; the witness is a downstream-facing
        secondary record.
        """
        try:
            if self._witness_store is None:
                from core.witness import WitnessStore
                self._witness_store = WitnessStore(  # type: ignore[assignment]
                    self.out_dir / "witnesses"
                )
            from packages.llm_analysis.witness_adapter import (
                witness_from_exploit,
            )
            target_source_path = vuln.get_full_file_path()
            intent_verdict = None
            intent_confidence = None
            if vuln.intent_match is not None:
                intent_verdict = vuln.intent_match.get("verdict")
                intent_confidence = vuln.intent_match.get(
                    "confidence",
                )
            witness, data = witness_from_exploit(
                exploit_code,
                finding_id=vuln.finding_id,  # type: ignore[arg-type]
                cwe_id=vuln.cwe_id,
                rule_id=vuln.rule_id,
                file_path=vuln.file_path,
                compiled=vuln.exploit_compiled,
                compile_error_count=len(
                    vuln.exploit_compile_errors or []
                ),
                intent_verdict=intent_verdict,
                intent_confidence=intent_confidence,
                target_source_path=target_source_path,
                # P9: when the execution oracle ran, upgrade the
                # Witness's observed_outcome from NOT_RUN to the
                # observed one (same as the crash-agent recorder).
                # Class-qualified call + getattr so duck-typed agent
                # stand-ins (tests) and pre-P9 finding shapes keep
                # working.
                executed_outcome=(
                    AutonomousSecurityAgentV2._resolve_execute_outcome(
                        getattr(vuln, "execute_outcome", None),
                    )
                ),
                executed_detail=getattr(vuln, "execute_detail", None) or None,
            )
            self._witness_store.put(witness, data)  # type: ignore[attr-defined]
            logger.debug(
                "   · Recorded witness %s (%sB)", witness.bytes_hash[:12], witness.bytes_len
            )
        except Exception as e:  # noqa: BLE001 — best-effort
            logger.warning(
                "   · Witness record failed for %s: %s: %s", vuln.finding_id, type(e).__name__, e
            )

    def generate_patch(self, vuln: VulnerabilityContext) -> bool:
        logger.info("─" * 70)
        logger.info("Generating secure patch for %s", vuln.rule_id)
        logger.info("   Target: %s:%s", vuln.file_path, vuln.start_line)

        # Read full file content for better context
        file_path = vuln.get_full_file_path()
        if not file_path or not file_path.exists():
            logger.error("   ✗ File not found: %s", file_path)
            return False

        logger.info("   ✓ Reading full file for context...")

        # Capped read — same target-repo file class (and the same
        # hostile-giant-file OOM rationale) as read_vulnerable_code
        # above. Behaviour-preserving for the prompt: the patch prompt
        # keeps only the first 5000 chars of this content.
        got = read_contained_text_capped(vuln.repo_path, file_path)
        if got is None:
            logger.error("   ✗ Failed to read source: %s", file_path)
            return False
        full_file_content, truncated = got
        if truncated:
            logger.warning(
                "   ⚠️ Source file truncated for patch context: %s",
                file_path,
            )

        from packages.llm_analysis.prompts.patch import build_patch_prompt_bundle
        from packages.llm_analysis.source_intel_inject import (
            evidence_blocks_for_finding,
        )

        # Load attack path if available
        attack_path = None
        if vuln.attack_path_ref:
            attack_path = self._load_attack_path(vuln.attack_path_ref)

        si_blocks = evidence_blocks_for_finding({
            "rule_id": vuln.rule_id,
            "repo_path": str(vuln.repo_path),
            "metadata": vuln.metadata or {},
        })

        bundle = build_patch_prompt_bundle(
            rule_id=vuln.rule_id,  # type: ignore[arg-type]
            file_path=vuln.file_path,  # type: ignore[arg-type]
            start_line=vuln.start_line,  # type: ignore[arg-type]
            end_line=vuln.end_line,  # type: ignore[arg-type]
            message=vuln.message,  # type: ignore[arg-type]
            analysis=vuln.analysis,  # type: ignore[arg-type]
            code=vuln.full_code,  # type: ignore[arg-type]
            full_file_content=full_file_content,
            feasibility=vuln.feasibility,
            attack_path=attack_path,
            extra_blocks=si_blocks,
        )
        prompt = next(m.content for m in bundle.messages if m.role == "user")
        system_prompt = next(m.content for m in bundle.messages if m.role == "system")

        try:
            logger.info("   🤖 Requesting secure patch from LLM...")

            # transcript_subject keys the LLM-transcript record/replay
            # seam to this finding (see analyze_vulnerability).
            with transcript_subject(vuln.finding_id):
                response = self.llm.generate(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=0.3,  # Lower temperature for safer patches
                    task_type=TaskType.GENERATE_CODE,
                )

            if response is None:
                logger.info("   No external LLM available — skipping patch generation")
                return False

            patch_content = response.content

            # Mechanical patch-validation gate — annotates the saved
            # artifact (format / scope / detector / control / compile),
            # never blocks the save and never applies anything. Gate
            # failures degrade to a warning so patch generation keeps
            # its existing behaviour.
            gate_block = ""
            try:
                from packages.llm_analysis.patch_gate import (
                    render_gate_block,
                    run_patch_gate,
                )
                gate = run_patch_gate(
                    patch_content,
                    repo_path=vuln.repo_path,
                    file_path=vuln.file_path or "",
                    start_line=vuln.start_line or 0,
                    end_line=vuln.end_line or vuln.start_line or 0,
                    rule_id=vuln.rule_id or "",
                    tool=vuln.tool or "",
                    checkers_dir=self.out_dir / "checkers",
                )
                vuln.patch_gate = gate.to_dict()
                gate_block = "\n" + render_gate_block(gate)
                logger.info(
                    "   · Patch gate: format=%s scope=%s detector=%s "
                    "control=%s",
                    gate.format, gate.scope, gate.detector, gate.control,
                )
            except Exception as e:  # noqa: BLE001 — gate is annotate-only
                logger.warning("   · Patch gate skipped: %s", e)

            # Save patch
            patch_file = self.out_dir / "patches" / f"{_safe_id(vuln.finding_id)}_patch.md"  # type: ignore[arg-type]
            patch_file.parent.mkdir(exist_ok=True, parents=True)

            from core.reporting.formatting import display_rule_id

            # The artifact interpolates untrusted-SARIF identifiers
            # (rule id, file path, level) and raw LLM output (analysis
            # dump, patch body) into a markdown file an operator opens
            # (and later LLM sessions may re-ingest). Sanitise on the
            # way out — same posture as the validation report writer:
            # single-line fields via sanitise_string (strips autofetch
            # markup, defangs markdown), the analysis dump via
            # sanitise_code inside a fence. The patch body keeps its
            # own markdown layout (the LLM's ``` fences around the
            # diff are part of the artifact's contract), so it gets
            # the targeted treatment: autofetch-markup stripping (the
            # documented exfil vector) + control/ANSI/BIDI byte
            # escaping, with a size cap — but no markdown defang that
            # would corrupt diff `---` separators or fence markers.
            from core.security.log_sanitisation import sanitise_for_terminal
            from core.security.prompt_envelope import (
                _strip_autofetch_markup,
            )
            from core.security.prompt_output_sanitise import (
                sanitise_code,
                sanitise_string,
            )
            rule_display = sanitise_string(
                display_rule_id(vuln.rule_id), max_chars=200,
            )
            file_display = sanitise_string(
                str(vuln.file_path or ""), max_chars=300,
            )
            level_display = sanitise_string(
                str(vuln.level or ""), max_chars=50,
            )
            analysis_display = sanitise_code(
                dumps_display(vuln.analysis, indent=2), max_chars=20_000,
            )
            patch_display = sanitise_for_terminal(
                _strip_autofetch_markup(patch_content),
                max_len=100_000, preserve_newlines=True,
            )
            patch_content_formatted = f"""# Security Patch for {rule_display}

**File:** {file_display}
**Lines:** {vuln.start_line}-{vuln.end_line}
**Severity:** {level_display}
{gate_block}
## Vulnerability Analysis
```json
{analysis_display}
```

## Patch

{patch_display}

---
*Generated by RAPTOR Autonomous Security Agent*
*Review and test before applying to production*
"""

            patch_file.write_text(patch_content_formatted)
            vuln.patch_code = patch_content

            logger.info("   ✓ Patch generated: %d bytes", len(patch_content))
            logger.info("   ✓ Saved to: %s", patch_file.name)
            return True

        except Exception as e:  # noqa: BLE001
            logger.error("   ✗ Patch generation failed: %s", e)
            if _is_auth_error(e):
                print("⚠️  LLM authentication failed — check your API key.")
            return False

    # Match a markdown fenced code block. Captures the optional
    # language tag and the body between fences. The language tag
    # must end at a newline or the closing fence — pre-fix the
    # plain `"```c" in content` substring check matched ```cpp,
    # ```csharp, ```cmake, ```css, and even ```c++ as if they were
    # the C-language branch (because "```c" is a prefix of all of
    # them). Anchored on a per-line basis (re.MULTILINE) so prose
    # text containing "```cpp" inline (`"like ```cpp would match"`)
    # doesn't false-positive as a code block.
    # The fence line's trailing gap is horizontal ([^\S\n]*\n):
    # with ``\s*\n`` every fence anchor could swallow following
    # blank lines and re-scan the tail — quadratic over planted
    # fence lines. Blank lines after the fence now stay in the body
    # (leading whitespace in extracted code is inert).
    _CODE_FENCE_RE = re.compile(
        r"^```(?P<lang>[a-zA-Z0-9_+-]*)[^\S\n]*\n"
        r"(?P<body>.*?)"
        r"^```\s*$",
        re.MULTILINE | re.DOTALL,
    )

    def _extract_code(self, content: str) -> str | None:
        """Extract code from LLM response (handles markdown code blocks).

        Preference order: ```cpp > ```c > ```python > untagged
        ``` > raw content. Pre-fix the substring matches conflated
        ```cpp / ```csharp / ```cmake / ```css with ```c, and
        matched ``` substrings inside prose as code blocks. The
        regex requires the fence to be at line start and the
        language tag to be a clean identifier ending at whitespace
        / newline.
        """
        # Find every fenced block and choose by language tag.
        blocks = list(self._CODE_FENCE_RE.finditer(content))
        if blocks:
            by_lang: dict[str, str] = {}
            for m in blocks:
                lang = (m.group("lang") or "").lower()
                # First occurrence per language wins (preserve order).
                by_lang.setdefault(lang, m.group("body").rstrip())
            for preferred in ("cpp", "c++", "c", "python", "py", ""):
                if preferred in by_lang:
                    return by_lang[preferred].strip()
            # Fall back to the first block of any other language so
            # captions like ```rust still extract.
            return next(iter(by_lang.values())).strip()

        # No code block — return content as-is.
        return content.strip()

    def _load_validated_findings(self, findings_path: str) -> list[dict[str, Any]]:
        """Load pre-validated findings from the validation pipeline's findings.json.

        Skips ruled_out findings and unlikely verdict findings.
        Converts validation format to VulnerabilityContext expected format.
        """
        data = load_json(findings_path, strict=True)
        if data is None:
            msg = f"Findings file not found: {findings_path}"
            raise FileNotFoundError(msg)

        converted = convert_validated_to_agent_format(data)

        skipped = len(data.get("findings", [])) - len(converted)
        logger.info(
            "Loaded %s findings from %s (skipped %s ruled out/unlikely)", len(converted), Path(findings_path).name, skipped
        )
        return converted

    def _emit_journal_entry(
        self, vuln: "VulnerabilityContext",
        checklist: dict[str, Any] | None,
    ) -> bool:
        """Emit a ``ReviewJournalEntry`` for ``vuln`` after analysis.

        Delegates to ``packages.llm_analysis.journal_emit`` (the shared
        finding-grade emitter, also used by the Phase-4 orchestration
        tail). Best-effort — any exception is logged and swallowed so
        journal failures cannot break the analysis loop.

        Returns True if an entry was written, False otherwise.
        """
        try:
            from packages.llm_analysis.journal_emit import (
                emit_finding_journal_entry,
            )

            model_name = None
            if self.llm_config and self.llm_config.primary_model:
                model_name = self.llm_config.primary_model.model_name

            name = emit_finding_journal_entry(
                out_dir=self.out_dir,
                repo_path=Path(self.repo_path),
                checklist=checklist,
                file_path=getattr(vuln, "file_path", None),
                start_line=getattr(vuln, "start_line", None),
                analysis=getattr(vuln, "analysis", None) or {},
                cwe_id=getattr(vuln, "cwe_id", None),
                tool=getattr(vuln, "tool", None),
                message=getattr(vuln, "message", None),
                model=model_name,
                has_dataflow=getattr(vuln, "has_dataflow", False),
            )
            if name is None:
                return False
            vuln.function_name = name
            return True
        except Exception:
            logger.debug("journal entry emit error", exc_info=True)
            return False

    @staticmethod
    def _derive_verdict(analysis: dict[str, Any] | None) -> str:
        """Map the analysis dict's verdict bools to the journal
        verdict enum (delegates to the shared emitter)."""
        from packages.llm_analysis.journal_emit import derive_verdict
        return derive_verdict(analysis)

    def _resolve_prefer_globs(
        self, operator_globs: list[str] | None,
    ) -> tuple:
        """Instance-method wrapper around module-level
        ``resolve_prefer_globs`` — passes the agent's
        ``self.repo_path``. Kept as a method so the call site in
        ``process_findings`` stays brief."""
        return resolve_prefer_globs(operator_globs, self.repo_path)

    def _review_variant_matches(
        self,
        checklist: dict[str, Any] | None,
        *,
        exclude_keys: set | frozenset = frozenset(),
        emit_journal: bool = True,
    ) -> dict[str, Any]:
        """Analyse checker-synthesis variant matches in the same run.

        Reads ``checker-matches.jsonl`` back as bounded, checklist-
        resolved candidate findings and pushes each through
        ``analyze_vulnerability`` with the originating hypothesis
        wrapped in an ``UntrustedBlock``. Provenance is marked on the
        finding (``tool=checker-synthesis``,
        ``metadata.from_synthesis``). Best-effort per candidate.
        """
        stats: dict[str, Any] = {
            "candidates": 0,
            "analyzed": 0,
            "exploitable": 0,
            "journal_entries": 0,
            "results": [],
        }
        from packages.llm_analysis.checker_followup import (
            load_variant_candidates,
        )

        candidates = load_variant_candidates(
            self.out_dir,
            checklist=checklist,
            repo_root=self.repo_path,
            exclude_keys=exclude_keys,
        )
        stats["candidates"] = len(candidates)
        if not candidates:
            return stats
        logger.info(
            "Variant review pass: %d candidate(s) from synthesized "
            "checkers",
            len(candidates),
        )

        for finding in candidates:
            try:
                context_text = finding.pop("synthesis_context", "")
                vuln = VulnerabilityContext(finding, self.repo_path)
                blocks: tuple = ()
                if context_text:
                    from core.security.prompt_envelope import (
                        UntrustedBlock,
                    )
                    blocks = (
                        UntrustedBlock(
                            content=context_text,
                            kind="synthesis-variant-context",
                            origin="checker-synthesis",
                        ),
                    )
                if not self.analyze_vulnerability(
                    vuln, extra_context_blocks=blocks,
                    checklist=checklist,
                ):
                    continue
                stats["analyzed"] += 1
                if vuln.exploitable:
                    stats["exploitable"] += 1
                if emit_journal and self._emit_journal_entry(
                    vuln, checklist,
                ):
                    stats["journal_entries"] += 1
                stats["results"].append(vuln.to_dict())
            except Exception:
                logger.warning(
                    "variant review error for %s",
                    finding.get("finding_id", "?"),
                    exc_info=True,
                )
        return stats

    def process_findings(
        self, sarif_paths: list[str] | None = None,
        findings_path: str | None = None,
        max_findings: int | None = None,
        checklist: dict[str, Any] | None = None,
        emit_journal: bool = True,
        prefer_globs: list[str] | None = None,
        exclude_globs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Process findings with full LLM-powered autonomous workflow.

        ``emit_journal``: when False, skip the per-finding journal
        entry emit and the end-of-run coverage record. Useful for
        operators who want analysis without persisting review state
        (e.g. CI runs that compare scanner output).

        ``prefer_globs``: optional list of fnmatch globs against each
        finding's ``file_path``. Matching findings sort to the front
        of the analysis queue (before ``max_findings`` caps the set),
        so a low cap reaches attack-surface code first instead of
        analysing in arbitrary file-order. Stable within each bucket —
        existing dataflow-then-SARIF order survives for non-matching
        findings (and for ties among matches).

        ``exclude_globs``: optional list of fnmatch globs; findings
        whose ``file_path`` matches any glob are dropped before
        analysis. Operator escape hatch for vendored / test /
        generated paths the structural filters can't cover. Applied
        BEFORE prefer + cap so excluded paths don't push attack-
        surface candidates out of the captured set.
        """
        start_time = time.time()

        # Resolve the provider-aware cap ONCE, up front, so every
        # downstream consumer (the producer fair-share interleave, the
        # sequential-path slice, log lines) sees a concrete int rather
        # than the ``None`` sentinel. Prep-only mode leaves the cap to
        # orchestrate() (Phase 4), which calls the same resolver.
        from packages.llm_analysis.orchestrator import resolve_max_findings
        max_findings = resolve_max_findings(
            max_findings, getattr(self, "llm_config", None),
        )

        # Parse findings
        is_prep_only = isinstance(self.llm, ClaudeCodeProvider)
        if not is_prep_only:
            logger.info("=" * 70)
            logger.info("AUTONOMOUS VULNERABILITY ANALYSIS")
            logger.info("=" * 70)

        if findings_path:
            # Load pre-validated findings
            unique_findings = self._load_validated_findings(findings_path)
        else:
            all_findings = []
            for sarif_path in (sarif_paths or []):
                # Cached: reuses the findings sidecar when the
                # parent process already parsed this file (the
                # OpenAnt dedup step) or an earlier phase did.
                findings = parse_sarif_findings_cached(Path(sarif_path))
                logger.info(
                    "Loaded %d findings from %s",
                    len(findings), Path(sarif_path).name,
                )
                all_findings.extend(findings)

            unique_findings = deduplicate_findings(all_findings)

        # Operator-controlled exclusion: --exclude-dir GLOB drops
        # findings whose file_path matches any glob before any of the
        # prioritisation/cap steps. Applied first so excluded paths
        # never compete for slots in the captured set.
        found = len(unique_findings)
        left_out_rows: list[dict[str, Any]] = []
        if exclude_globs:
            left_out_rows = [{"file": _finding_rel_path(finding)} for finding in unique_findings
                             if _file_matches_globs(_finding_rel_path(finding), exclude_globs)]
            mark_left_out(left_out_rows, exclude_globs)
            before = len(unique_findings)
            unique_findings = apply_exclude_dir_globs(
                unique_findings, exclude_globs,
            )
            dropped = before - len(unique_findings)
            if dropped and not is_prep_only:
                logger.info(
                    "--exclude-dir filtered %s of %s findings (%s)", dropped, before, exclude_globs
                )

        selection: dict[str, Any] = {"found": found, "excluded": found - len(unique_findings), "over_limit": 0}
        if left_out_rows:
            selection["excluded_by"] = dict(Counter(row["left_out_by"] for row in left_out_rows))

        # Prioritize findings with dataflow paths (for better validation coverage)
        findings_with_dataflow = [f for f in unique_findings if f.get('has_dataflow')]
        findings_without_dataflow = [
            f for f in unique_findings
            if not f.get('has_dataflow')
        ]

        # Put dataflow findings first, then others
        prioritized_findings = findings_with_dataflow + findings_without_dataflow

        # Attack-surface ordering: prefer-globs from operator
        # (--prefer GLOB) take precedence; when absent, the
        # target-type catalog's ``attack_surface.high_priority_dirs``
        # supplies an implicit default for the matched target type
        # so a low ``--max-findings`` cap reaches the architectural
        # attack surface (src/http, src/protocols, ...) instead of
        # spending budget on platform shims by SARIF order luck.
        # Operator override always wins; catalog only fires when
        # the operator didn't supply globs.
        effective_globs, prefer_source = self._resolve_prefer_globs(
            prefer_globs,
        )
        if effective_globs:
            total_before = len(prioritized_findings)
            prioritized_findings = apply_prefer_globs(
                prioritized_findings, effective_globs,
            )
            matched = sum(
                1 for f in prioritized_findings
                if _file_matches_globs(
                    _finding_rel_path(f), effective_globs,
                )
            )
            if matched and not is_prep_only:
                logger.info(
                    "attack-surface ranking (%s): %s of %s findings match %s (sorted to front)", prefer_source, matched, total_before, effective_globs
                )

        # Per-producer fair-share interleave — fires only when the cap
        # binds AND the taint producer is present (see
        # apply_producer_fair_share; unchanged list otherwise). Applied
        # in BOTH modes: sequential mode truncates right below, and
        # prep mode hands this ORDER to Phase 4, whose cap keeps the
        # same fair-share prefix.
        prioritized_findings, fair_share_deferred = apply_producer_fair_share(
            prioritized_findings, max_findings,
        )
        if fair_share_deferred is not None:
            from core.security.log_sanitisation import (
                sanitise_for_terminal as _sft_producer,
            )
            deferred_summary = ", ".join(
                f"{_sft_producer(producer, max_len=64)}={count}"
                for producer, count in sorted(fair_share_deferred.items())
            )
            _fair_share_log = logger.debug if is_prep_only else logger.info
            _fair_share_log(
                "producer fair-share: max_findings=%s binds — "
                "interleaved by producer; beyond-cap per producer: %s",
                max_findings, deferred_summary or "none",
            )

        if not is_prep_only:
            # Cap in sequential mode — in prep mode, Phase 4 (orchestrate)
            # enforces the cap. ``max_findings`` was resolved to a concrete
            # int at the top of this method; <= 0 means "no cap".
            if max_findings > 0:
                selection["over_limit"] = max(0, len(prioritized_findings) - max_findings)
                selection["limit"] = max_findings
                prioritized_findings = prioritized_findings[:max_findings]

        if is_prep_only:
            logger.debug(
                "Dedup: %d unique, %d with dataflow",
                len(unique_findings),
                len(findings_with_dataflow),
            )
        else:
            logger.info("After deduplication: %d unique findings", len(unique_findings))
            logger.info("  With dataflow: %d", len(findings_with_dataflow))
            logger.info("  Without dataflow: %d", len(findings_without_dataflow))
            if max_findings > 0:
                logger.info(
                    "Processing top %d findings (dataflow prioritized)",
                    max_findings,
                )
            else:
                logger.info(
                    "Processing all %d findings — no cap (dataflow prioritized)",
                    len(prioritized_findings),
                )
            logger.info("=" * 70)

        unique_findings = prioritized_findings

        # Phase D PR1: prime source_intel cache for sequential mode.
        # Parallel / prep-only mode is handled by orchestrate() in the
        # parent raptor_agentic.py process — priming there doesn't
        # help THIS subprocess. Sequential mode (full LLM analysis
        # happening here) needs the cache primed locally so
        # ``tasks.py:evidence_blocks_for_finding`` finds populated
        # state when each finding's prompt bundle is assembled.
        #
        # Pre-fix the per-finding ``evidence_blocks_for_finding``
        # silently returned ``()`` because no caller had populated
        # the cache for this subprocess — gap-#2-final-E2E surfaced
        # the latent bug by observing zero source-intel-evidence
        # blocks in an /agentic --sequential run despite the wiring
        # being in place.
        if not is_prep_only and self.repo_path:
            logger.info(
                "agent.py: priming source_intel cache for %s "
                "(sequential-mode finding analysis)",
                self.repo_path,
            )
            try:
                from packages.llm_analysis.source_intel_inject import (
                    prepare_source_intel,
                )
                prepare_source_intel(
                    self.repo_path, checklist=checklist,
                )
            except Exception as e:  # noqa: BLE001
                # Surface at INFO so the failure path is visible in
                # operator logs — gap-#2 verification on /agentic
                # subprocess made the prior debug-level log
                # invisible, making "did this call run?" impossible
                # to answer from the log alone.
                logger.info(
                    "agent.py: prepare_source_intel(%s) failed: %s — "
                    "continuing without source_intel evidence",
                    self.repo_path, e,
                )
        else:
            logger.info(
                "agent.py: skipping source_intel cache prime "
                "(is_prep_only=%s, repo_path=%s)",
                is_prep_only, self.repo_path,
            )

        # Attached-Ghidra databases (cache-only): the sequential path
        # runs in its own subprocess, so the orchestrator's prime is
        # invisible here — without this, per-finding injection never
        # fires in sequential mode.
        if self.repo_path:
            try:
                from packages.ghidra.context_inject import (
                    prepare_ghidra_context,
                )
                prepare_ghidra_context(Path(self.repo_path))
            except Exception as e:  # noqa: BLE001
                logger.info(
                    "agent.py: prepare_ghidra_context(%s) failed: %s — "
                    "continuing without Ghidra context",
                    self.repo_path, e,
                )

        results = []
        analyzed = 0
        exploitable = 0
        exploits_generated = 0
        patches_generated = 0
        dataflow_validated = 0
        false_positives_found = 0
        journal_entries_emitted = 0
        variant_matches = 0
        # D-1 fixture-detection pre-flight metrics. Counts of
        # findings the pre-flight saw and how it ruled. Surfaced
        # in the autonomous report so operators can see whether
        # the pre-flight is firing usefully and how many LLM
        # tokens it saved.
        fixture_prep_outcomes = {"true": 0, "false": 0, "candidate": 0}
        fixture_skipped_llm_calls = 0
        # Reachability-chokepoint LLM-call skips (binary_oracle_absent /
        # module_aborts / lexical_dead). Counted separately so the operator
        # can see the savings split across the two short-circuit paths.
        reachability_skipped_llm_calls = 0
        sage_fp_skipped_llm_calls = 0
        # Guard-dominance chokepoint (P23) LLM-call skips.
        guard_dominance_skipped_llm_calls = 0
        # Fail-open channel chokepoint: refutation skips + confirmed
        # corroboration receipts attached, and the dispatch count that
        # enforces the per-run cap.
        fail_open_skipped_llm_calls = 0
        fail_open_corroborated = 0
        fail_open_checked = 0
        sage_fp_stored = 0
        idx = 0  # prevent UnboundLocalError when empty

        is_prep = isinstance(self.llm, ClaudeCodeProvider)

        # Status stamps for chokepoint-suppressed findings retained in
        # ``results`` (see ``_suppressed_result_dict``).
        from core.run.finding_status import SKIPPED, SKIPPED_DEAD_CODE

        # Per-finding context enrichment (checklist metadata, graph
        # memory, AST view), fanned over a thread pool BEFORE the
        # analysis loop. The loop below only read its own finding's
        # enrichment and nothing in it writes the enrichment inputs
        # (checklist / graph store / source tree), so hoisting the
        # whole stage preserves per-finding ordering (enrich →
        # chokepoints → LLM) exactly. On large finding sets the old
        # serial in-loop enrichment was minutes of single-core wall
        # time between scan and dispatch.
        if unique_findings:
            if is_prep:
                print(f"  Enriching {len(unique_findings)} findings...",
                      flush=True)
            else:
                logger.info("Enriching %d findings (context pre-stage)",
                            len(unique_findings))
        _enrich_findings_concurrently(
            unique_findings, checklist,
            self.repo_path, self.graph_db_path,
        )

        with HackerProgress(
            total=len(unique_findings),
            operation="Analyzing vulnerabilities",
            disabled=is_prep,
        ) as progress:
            for idx, finding in enumerate(unique_findings, 1):
                rule = finding.get("rule_id", "unknown")
                progress.update(current=idx, message=rule)

                if is_prep and idx % 10 == 0:
                    print(f"  Preparing... {idx}/{len(unique_findings)}", flush=True)

                if not is_prep:
                    logger.info("")
                    logger.info("%s", '█' * 70)
                    logger.info("VULNERABILITY %d/%d", idx, len(unique_findings))
                    logger.info("%s", '█' * 70)

                # Context enrichment (checklist metadata, graph memory,
                # AST view) already ran in the concurrent pre-stage
                # above — see _enrich_findings_concurrently.
                vuln = VulnerabilityContext(finding, self.repo_path)

                # 0. Pre-flight: D-1 fixture-detection. When the
                # finding sits in test code AND the function isn't
                # reachable from any production entry point, the
                # LLM verdict is essentially deterministic — skip
                # the LLM call to save tokens and emit a clean
                # annotation directly. Only the high-confidence
                # ``true`` case skips; ``candidate`` (path matches
                # but reachability uncertain) still runs the LLM
                # so it can verify. A VERIFIED ``manual_override``
                # operator flag bypasses pre-flight entirely
                # (core.run.verdict_mac — the finding dict is
                # attacker bytes, so the flag alone carries no
                # authority).
                #
                # See core/inventory/fixture_detection for the
                # path + reachability gate logic; mirrors the
                # /validate Stage D [D-1] integration.
                fixture_skipped_this = False
                if checklist and not verified_manual_override(finding):
                    try:
                        from core.inventory.fixture_detection import (
                            detect_fixture,
                        )
                        _fx_rel, _fx_fn, _ = _finding_coords(finding)
                        verdict = detect_fixture(
                            file_path=_fx_rel,
                            function=_fx_fn,
                            inventory=checklist,
                        )
                        finding["likely_test_harness"] = (
                            verdict.likely_test_harness
                        )
                        finding["harness_evidence"] = [
                            e.to_dict() for e in verdict.evidence
                        ]
                        fixture_prep_outcomes[
                            verdict.likely_test_harness
                        ] = (
                            fixture_prep_outcomes.get(
                                verdict.likely_test_harness, 0,
                            ) + 1
                        )
                        if verdict.likely_test_harness == "true":
                            # Synthesise a deterministic clean
                            # analysis. _derive_verdict maps
                            # is_true_positive=False to verdict=
                            # clean automatically; the
                            # ``fixture_demotion`` tag flags the
                            # reason for the operator's review.
                            vuln.analysis = {
                                "is_true_positive": False,
                                "is_exploitable": False,
                                "reasoning": (
                                    "Test-harness circularity: the "
                                    "finding's enclosing function is "
                                    "in test-fixture code and not "
                                    "reachable from any production "
                                    "entry point. See harness_evidence "
                                    "for the path-pattern match and "
                                    "reachability check that confirmed "
                                    "this. To override, run "
                                    "``raptor-review verdict <id> tp`` "
                                    "(mints the verified "
                                    "manual_override claim) and "
                                    "re-run."
                                ),
                                "fixture_demotion": True,
                                "harness_evidence": (
                                    finding["harness_evidence"]
                                ),
                            }
                            fixture_skipped_this = True
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "fixture pre-flight failed on %s: %s",
                            finding.get("finding_id") or finding.get("id"),
                            e,
                        )

                if fixture_skipped_this:
                    analyzed += 1
                    fixture_skipped_llm_calls += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    results.append(_suppressed_result_dict(
                        vuln, SKIPPED, "fixture_demotion",
                    ))
                    continue  # skip LLM analyze + exploit + patch

                # 0b. Reachability chokepoint — SOUND, corpus-earned
                # dead witness (module_aborts / lexical_dead /
                # binary_oracle_absent) on the finding's enclosing
                # function means no exploit is reachable; skip the LLM
                # call. Mirrors the codeql autonomous_analyzer
                # suppression so semgrep findings get the same cost
                # savings (Phase 3b). Uses the shared
                # ``reach_chokepoint`` helper for path/module
                # normalisation — copy-paste-reductionism in the prior
                # implementation produced silent-drop bugs on absolute
                # paths, file:// URIs, and non-Python languages where
                # ``module`` was the literal path string (adversarial
                # review P0-C-1 / P0-C-2).
                reach_skipped_this = False
                if checklist:
                    try:
                        from core.analysis.reach_chokepoint import (
                            check_suppress,
                        )
                        rel, fn, line_no = _finding_coords(finding)
                        decision = check_suppress(
                            checklist=checklist,
                            file_path=rel, function_name=fn,
                            line=line_no,
                            repo_root=Path(self.repo_path),
                            allow_unreachable=getattr(
                                self, "allow_unreachable", False),
                            manual_override=verified_manual_override(
                                finding),
                        )
                        if decision is not None:
                            verdict, reason = decision  # type: ignore[assignment]
                            vuln.analysis = {
                                "is_true_positive": False,
                                "is_exploitable": False,
                                "reasoning": reason,
                                "reachability_suppression": True,
                                "reachability_verdict": verdict,
                            }
                            reach_skipped_this = True
                            # Aggregate audit trail (Agent C P1-1) —
                            # one-stop ``suppressions.jsonl`` so an
                            # operator can ``jq`` / count instead of
                            # walking each per-finding annotation.
                            # Best-effort on IO only; the callee
                            # already swallows its own OSErrors.
                            with contextlib.suppress(OSError):
                                from core.analysis.reach_chokepoint import (
                                    record_suppression,
                                )
                                record_suppression(
                                    self.out_dir,
                                    finding=finding,
                                    verdict=verdict, reason=reason,  # type: ignore[arg-type]
                                )
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "reachability pre-flight failed on %s: %s",
                            finding.get("finding_id") or finding.get("id"),
                            e,
                        )

                if reach_skipped_this:
                    analyzed += 1
                    reachability_skipped_llm_calls += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    results.append(_suppressed_result_dict(
                        vuln, SKIPPED_DEAD_CODE,
                        (vuln.analysis or {}).get(
                            "reachability_verdict", "unreachable",
                        ),
                    ))
                    continue  # skip LLM analyze + exploit + patch

                # 0c. SAGE prior-verdict suppression — if a prior run
                # already classified this finding as FP / not-exploitable
                # and the source around the finding hasn't changed, skip
                # the LLM call entirely.
                sage_fp_skipped_this = False
                try:
                    from core.sage.hooks import (
                        compute_finding_source_hash,
                        recall_prior_finding_verdict,
                    )
                    _rel, _fn, _line = _finding_coords(finding)
                    _rule = (finding.get("rule_id")
                             or finding.get("check_id") or "")
                    # Per-finding operator opt-out — the same
                    # manual_override the sibling chokepoints honour
                    # (reachability suppression); previously only the
                    # run-wide env kill switch applied here. VERIFIED
                    # only: a prior FP verdict here is operator-tier
                    # suppression, so the bypass needs the operator's
                    # claim token (core.run.verdict_mac).
                    if verified_manual_override(finding):
                        _rel = ""
                    if _rel and _fn and _rule and _line > 0:
                        _src_hash = compute_finding_source_hash(
                            Path(self.repo_path) / _rel, _line)
                        if _src_hash:
                            prior = recall_prior_finding_verdict(
                                str(self.repo_path), _rule,
                                _rel, _fn, _src_hash,
                            )
                            if prior is not None:
                                vuln.analysis = {
                                    "is_true_positive": False,
                                    "is_exploitable": False,
                                    "reasoning": (
                                        f"SAGE prior verdict: "
                                        f"{prior['verdict']} "
                                        f"(confidence "
                                        f"{prior['confidence']:.2f})"
                                    ),
                                    "sage_fp_suppression": True,
                                    "sage_verdict": prior["verdict"],
                                }
                                sage_fp_skipped_this = True
                                # Best-effort on IO only; the callee
                                # already swallows its own OSErrors.
                                with contextlib.suppress(OSError):
                                    from core.analysis.reach_chokepoint import (
                                        record_suppression,
                                    )
                                    record_suppression(
                                        self.out_dir,
                                        finding=finding,
                                        verdict=f"sage_{prior['verdict']}",
                                        reason=(
                                            "SAGE prior-verdict "
                                            "suppression: source "
                                            "unchanged"
                                        ),
                                    )
                except Exception as e:  # noqa: BLE001
                    logger.debug(
                        "SAGE FP pre-flight failed on %s: %s",
                        finding.get("finding_id") or finding.get("id"),
                        e,
                    )

                if sage_fp_skipped_this:
                    analyzed += 1
                    sage_fp_skipped_llm_calls += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    results.append(_suppressed_result_dict(
                        vuln, SKIPPED, "sage_prior_verdict",
                    ))
                    continue  # skip LLM analyze + exploit + patch

                # 0d. Guard-dominance chokepoint (P23) — for
                # missing-check-shaped findings when a warm CPG
                # exists: a condition on the claimed identifier
                # dominating every matched sink call site refutes the
                # claim mechanically. Skips the LLM call with the
                # dominator receipt in the analysis record (explicit
                # disqualifier, never a silent drop). Zero cost when
                # no cached CPG exists — the server is only started
                # lazily for the first finding that binds.
                gd_skipped_this = False
                if not verified_manual_override(finding):
                    try:
                        gd_evidence = self._guard_dominance_refute(finding)
                        if gd_evidence is not None:
                            vuln.analysis = {
                                "is_true_positive": False,
                                "is_exploitable": False,
                                "reasoning": (
                                    "Guard-dominance refutation: "
                                    + gd_evidence.get("reason", "")
                                    + " (CFG dominance via Joern — see "
                                    "guard_dominance for the dominator "
                                    "sites). To override, run "
                                    "``raptor-review verdict <id> tp`` "
                                    "(mints the verified "
                                    "manual_override claim) and "
                                    "re-run."
                                ),
                                "guard_dominance_refutation": True,
                                "guard_dominance": gd_evidence,
                            }
                            gd_skipped_this = True
                            # Best-effort on IO only; the callee
                            # already swallows its own OSErrors.
                            with contextlib.suppress(OSError):
                                from core.analysis.reach_chokepoint import (
                                    record_suppression,
                                )
                                record_suppression(
                                    self.out_dir,
                                    finding=finding,
                                    verdict="guard_dominance_refuted",
                                    reason=gd_evidence.get("reason", ""),
                                )
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "guard-dominance pre-flight failed on %s: %s",
                            finding.get("finding_id") or finding.get("id"),
                            e,
                        )

                if gd_skipped_this:
                    analyzed += 1
                    guard_dominance_skipped_llm_calls += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    results.append(_suppressed_result_dict(
                        vuln, SKIPPED, "guard_dominance_refuted",
                    ))
                    continue  # skip LLM analyze + exploit + patch

                # 0e. Fail-open channel chokepoint — for findings whose
                # claim reads as a fail-open / swallowed-error shape:
                # the mechanical channel adjudicates role x handler
                # outcome x fallibility with receipts (no server, no
                # subprocess — one parse per checked finding). A
                # refuted claim skips the LLM call with the receipt in
                # the analysis record (explicit disqualifier, never a
                # silent drop); a confirmed one rides onto the finding
                # as tool corroboration — evidence, never a verdict.
                # Mirrors the guard-dominance (P23) consumption shape.
                fo_skipped_this = False
                if not verified_manual_override(finding):
                    try:
                        from core.orchestration.fail_open_channel import (
                            FAIL_OPEN_CHANNEL_CAP,
                            fail_open_binding,
                        )
                        fo_receipt = None
                        if fail_open_binding(finding) is not None \
                                and fail_open_checked \
                                < FAIL_OPEN_CHANNEL_CAP:
                            fail_open_checked += 1
                            fo_receipt = self._fail_open_adjudicate(
                                finding,
                            )
                        if fo_receipt \
                                and fo_receipt.get("outcome") == "refuted":
                            vuln.analysis = {
                                "is_true_positive": False,
                                "is_exploitable": False,
                                "reasoning": (
                                    "Fail-open channel refutation: "
                                    + fo_receipt.get("reason", "")
                                    + " (mechanical handler/site "
                                    "receipts — see fail_open). To "
                                    "override, run ``raptor-review "
                                    "verdict <id> tp`` (mints the "
                                    "verified manual_override claim) "
                                    "and re-run."
                                ),
                                "fail_open_refutation": True,
                                "fail_open": fo_receipt,
                            }
                            fo_skipped_this = True
                            # Best-effort on IO only; the callee
                            # already swallows its own OSErrors.
                            with contextlib.suppress(OSError):
                                from core.analysis.reach_chokepoint import (
                                    record_suppression,
                                )
                                record_suppression(
                                    self.out_dir,
                                    finding=finding,
                                    verdict="fail_open_refuted",
                                    reason=fo_receipt.get("reason", ""),
                                )
                        elif fo_receipt and fo_receipt.get(
                                "outcome") == "confirmed":
                            # Corroboration receipt: the LLM still
                            # rules; verification_tier grades the
                            # reported verdict tool_backed.
                            finding["fail_open"] = fo_receipt
                            fail_open_corroborated += 1
                    except Exception as e:  # noqa: BLE001
                        logger.debug(
                            "fail-open pre-flight failed on %s: %s",
                            finding.get("finding_id") or finding.get("id"),
                            e,
                        )

                if fo_skipped_this:
                    analyzed += 1
                    fail_open_skipped_llm_calls += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    results.append(_suppressed_result_dict(
                        vuln, SKIPPED, "fail_open_refuted",
                    ))
                    continue  # skip LLM analyze + exploit + patch

                # 1. Autonomous analysis (LLM-powered, or prep-only)
                if self.analyze_vulnerability(vuln, checklist=checklist):
                    analyzed += 1
                    if emit_journal and self._emit_journal_entry(vuln, checklist):
                        journal_entries_emitted += 1
                    # P7 precision loop: analysis verdicts on findings
                    # produced by graduated synthesized rules feed
                    # RuleLibrary.record_match so graduation /
                    # retirement keeps tracking real-world precision
                    # (a scan hit judged FP must count against the
                    # rule). Best-effort against manifest IO failures
                    # — never blocks analysis; RuleLibrary handles
                    # corrupt-manifest shapes itself. ImportError too:
                    # the helper imports packages.checker_synthesis
                    # lazily, and one synthesized: finding in an env
                    # without that package must degrade to "no
                    # feedback recorded", not crash the whole
                    # analysis loop mid-run.
                    with contextlib.suppress(OSError, ImportError):
                        self._record_graduated_rule_feedback(vuln)

                    # Track dataflow validation
                    has_dv = (
                        vuln.has_dataflow
                        and vuln.analysis
                        and "dataflow_validation" in vuln.analysis
                    )
                    if has_dv:
                        dataflow_validated += 1
                        validation = vuln.analysis['dataflow_validation']  # type: ignore[index]
                        if validation.get('false_positive'):
                            false_positives_found += 1

                    if vuln.exploitable:
                        exploitable += 1

                        # 2. Generate exploit using LLM
                        if self.generate_exploits and self.generate_exploit(vuln):
                            exploits_generated += 1

                        # 3. Generate patch using LLM (only for exploitable)
                        if self.generate_patches and self.generate_patch(vuln):
                            patches_generated += 1

                        # 4. KNighter follow-up: synthesise a checker
                        # rule for the confirmed pattern, run across
                        # the codebase, record variant matches in
                        # checker-matches.jsonl. One bug → N candidate
                        # variants. Best-effort — failures don't break
                        # the analysis loop.
                        if (
                            emit_journal
                            and getattr(self, "synthesise_checkers", True)
                        ):
                            try:
                                from packages.llm_analysis.checker_followup import (
                                    emit_variant_matches_for_finding,
                                )
                                # transcript_subject: the followup's
                                # LLM calls belong to this finding
                                # (see analyze_vulnerability).
                                with transcript_subject(vuln.finding_id):
                                    n_variants = emit_variant_matches_for_finding(
                                        vuln,
                                        out_dir=self.out_dir,
                                        checklist=checklist,
                                        repo_root=self.repo_path,
                                        llm_client=self.llm,
                                        refine=self.refine_checkers,
                                    )
                                variant_matches += n_variants
                            except Exception:
                                logger.warning(
                                    "checker followup error", exc_info=True,
                                )
                    else:
                        logger.debug("⊘ Skipping patch generation (not exploitable)")

                # Post-LLM: store verdict to SAGE for cross-run
                # FP suppression.  Best-effort — never blocks.
                # Errored analyses never store: ``vuln.analysis`` is
                # assigned before raise-capable code, so a mid-flight
                # crash leaves a populated analysis dict alongside a
                # status=error record (operator expects a re-test) —
                # persisting its verdict would seed the pre-LLM
                # suppression and silently skip the LLM next run for
                # the verdict's TTL.
                if (vuln.analysis and vuln.error is None
                        and not sage_fp_skipped_this):
                    try:
                        from core.sage.hooks import (
                            finding_verdict_source_hash,
                            store_finding_verdict,
                        )
                        from packages.llm_analysis.verification_tier import (
                            mechanical_receipt,
                        )
                        _rel, _fn, _line = _finding_coords(finding)
                        _rule = (finding.get("rule_id")
                                 or finding.get("check_id") or "")
                        if _rel and _fn and _rule and _line >= 0:
                            # Shared writer formula (windowed hash for
                            # line>0, capped file-prefix hash for
                            # line-less findings) — the operator
                            # verdict CLI stores rows through the same
                            # helper, so both writers stay
                            # recall-compatible by construction.
                            _src_hash = finding_verdict_source_hash(
                                Path(self.repo_path), _rel, _line)
                            if _src_hash:
                                is_tp = vuln.analysis.get(
                                    "is_true_positive")
                                is_ex = vuln.analysis.get(
                                    "is_exploitable")
                                # Abstained / schema-nulled verdict
                                # fields cast no verdict — never
                                # derive a durable suppression memory
                                # from one (`not None` would read as
                                # false_positive).
                                _v = None
                                if not isinstance(is_tp, bool) or \
                                        not isinstance(is_ex, bool):
                                    _v = None
                                elif not is_tp:
                                    _v = "false_positive"
                                elif is_ex:
                                    _v = "exploitable"
                                else:
                                    _v = "not_exploitable"
                                if _v is not None and \
                                        store_finding_verdict(
                                            str(self.repo_path), _rule,
                                            _rel, _fn, _src_hash, _v,
                                            evidence_tool=mechanical_receipt(
                                                vuln.to_dict(), _v,
                                            ),
                                        ):
                                    sage_fp_stored += 1
                    except Exception:
                        logger.debug("SAGE verdict storage failed", exc_info=True)

                # Always include finding in results (with or without LLM analysis)
                results.append(vuln.to_dict())

            # Show progress
            if isinstance(self.llm, ClaudeCodeProvider):
                logger.debug("Progress: %d/%d prepped", idx, len(unique_findings))
            else:
                logger.info("")
                logger.info("Progress: %d/%d analyzed, "
                           "%d exploitable, "
                           "%d exploits, "
                           "%d patches, "
                           "%d dataflow validated",
                           idx, len(unique_findings),
                           exploitable,
                           exploits_generated,
                           patches_generated,
                           dataflow_validated)

        # Guard-dominance server (if the chokepoint lazily started one)
        # is per-process; release it as soon as the loop is done.
        self._stop_guard_dominance_server()

        # Same-run variant analysis (Mode 2 second pass): the checker
        # rules synthesised above swept the codebase and recorded
        # variant matches — analyse a bounded number of them NOW, with
        # the originating hypothesis as context, instead of leaving
        # the file for a hypothetical next run. Best-effort.
        variant_review_stats: dict[str, Any] = {
            "candidates": 0, "analyzed": 0, "exploitable": 0,
        }
        if (
            variant_matches > 0
            and getattr(self, "synthesise_checkers", True)
            and not isinstance(self.llm, ClaudeCodeProvider)
        ):
            try:
                analyzed_keys = {
                    (
                        f.get("file") or f.get("file_path") or "",
                        (f.get("metadata") or {}).get("name") or "",
                    )
                    for f in unique_findings
                }
                variant_review_stats = self._review_variant_matches(
                    checklist,
                    exclude_keys=analyzed_keys,
                    emit_journal=emit_journal,
                )
                results.extend(variant_review_stats.pop("results", []))
                exploitable += variant_review_stats.get("exploitable", 0)
                journal_entries_emitted += variant_review_stats.get(
                    "journal_entries", 0,
                )
            except Exception:
                logger.warning("variant review pass error", exc_info=True)

        execution_time = time.time() - start_time

        # Get LLM stats from client (aggregates all provider stats)
        llm_stats = self.llm.get_stats()

        # Determine mode: full (external LLM did analysis)
        # or prep_only (mechanical prep, Claude Code or
        # manual review handles reasoning)
        is_prep_only = isinstance(self.llm, ClaudeCodeProvider)

        # Evidence tiering: mechanically corroborated verdicts surface
        # first (stable within tier); untiered prep-only entries keep
        # their order at the end. Labeling/ordering only — nothing is
        # dropped or demoted by tier.
        from packages.llm_analysis.verification_tier import (
            sort_results_by_tier,
            tier_counts,
        )
        results = sort_results_by_tier(results)
        verification_tiers = tier_counts(results)

        report = {
            "mode": "prep_only" if is_prep_only else "full",
            "selection": selection,
            "processed": len(unique_findings),
            "prepped": len(results),
            "analyzed": analyzed,
            "exploitable": exploitable,
            "exploits_generated": exploits_generated,
            "patches_generated": patches_generated,
            "dataflow_validated": dataflow_validated,
            # Summary block for render_dataflow_validation_lines —
            # the sequential path tracks only the per-finding deep-
            # validation count (no tier split), surfaced as
            # n_validated so the operator telemetry block in main()
            # actually renders on sequential runs instead of always
            # receiving an absent key.
            "dataflow_validation": {"n_validated": dataflow_validated},
            "false_positives_caught": false_positives_found,
            "journal_entries_emitted": journal_entries_emitted,
            "variant_matches": variant_matches,
            "variant_reviews": {
                "candidates": variant_review_stats.get("candidates", 0),
                "analyzed": variant_review_stats.get("analyzed", 0),
                "exploitable": variant_review_stats.get("exploitable", 0),
            },
            "fixture_detection_metrics": {
                "prep_outcomes": fixture_prep_outcomes,
                "skipped_llm_calls": fixture_skipped_llm_calls,
            },
            "reachability_suppression": {
                "skipped_llm_calls": reachability_skipped_llm_calls,
            },
            "sage_fp_suppression": {
                "skipped_llm_calls": sage_fp_skipped_llm_calls,
                "verdicts_stored": sage_fp_stored,
            },
            "guard_dominance": {
                "skipped_llm_calls": guard_dominance_skipped_llm_calls,
            },
            "fail_open_channel": {
                "checked": fail_open_checked,
                "skipped_llm_calls": fail_open_skipped_llm_calls,
                "corroborated": fail_open_corroborated,
            },
            "verification_tiers": verification_tiers,
            "execution_time": execution_time,
            "llm_stats": llm_stats,
            "results": results,
        }

        # Context-expansion stats — emitted only when the opt-in flag
        # is on, so flag-off reports stay byte-identical to the
        # pre-flag pipeline. Always the full counter set when on
        # (zeros included): counted-never-silent.
        if getattr(self, "context_expansion", False):
            report["context_expansion"] = dict(self._expansion_stats)
        # Tool-loop stats — same flag-gated contract.
        if getattr(self, "context_toolloop", False):
            report["context_toolloop"] = dict(self._toolloop_stats)

        # Save report
        report_file = self.out_dir / "autonomous_analysis_report.json"
        save_json(report_file, report)

        # Emit a coverage record from the review journal, so
        # ``raptor-coverage-summary`` picks them up as reviewed
        # functions. Best-effort — coverage record failures should
        # not break the analysis report. Skipped when journal
        # emission was suppressed.
        if emit_journal:
            try:
                from core.coverage.record import (
                    build_from_journal,
                    write_record,
                )
                journal_record = build_from_journal(self.out_dir)
                if journal_record:
                    write_record(
                        self.out_dir, journal_record, tool_name="journal",
                    )
            except Exception:
                logger.debug("journal coverage record failed", exc_info=True)

        if is_prep_only:
            logger.debug("Prep complete: %d findings", len(unique_findings))
        else:
            logger.info("✓ Processed: %d findings", len(unique_findings))
            logger.info("✓ Analyzed: %d with LLM", analyzed)
            logger.info("✓ Exploitable: %d vulnerabilities", exploitable)
            if verification_tiers:
                logger.info(
                    "✓ Evidence tiers: %d confirmed / %d tool_backed "
                    "/ %d llm_only",
                    verification_tiers.get("confirmed", 0),
                    verification_tiers.get("tool_backed", 0),
                    verification_tiers.get("llm_only", 0),
                )
            logger.info("✓ Exploits generated: %d", exploits_generated)
            logger.info("✓ Patches generated: %d", patches_generated)
            if journal_entries_emitted > 0:
                logger.info(
                    "✓ Journal entries: %d (in %s)",
                    journal_entries_emitted,
                    self.out_dir / 'review-journal.jsonl',
                )
            if variant_matches > 0:
                logger.info(
                    "✓ Checker-synthesised variants: %d (in %s)",
                    variant_matches,
                    self.out_dir / 'checker-matches.jsonl',
                )
            if variant_review_stats.get("analyzed", 0) > 0:
                logger.info(
                    "✓ Variant matches analysed this run: %d "
                    "(%d exploitable)",
                    variant_review_stats["analyzed"],
                    variant_review_stats["exploitable"],
                )
            if fixture_skipped_llm_calls > 0:
                logger.info(
                    "✓ Fixture-detection (D-1): "
                    "%d LLM call(s) skipped "
                    "(test-harness circularity); prep outcomes "
                    "%s",
                    fixture_skipped_llm_calls,
                    fixture_prep_outcomes,
                )
            if reachability_skipped_llm_calls > 0:
                logger.info(
                    "✓ Binary-oracle reachability: "
                    "%d LLM call(s) skipped (function absent from "
                    "every declared binary)",
                    reachability_skipped_llm_calls,
                )
            if sage_fp_skipped_llm_calls > 0:
                logger.info(
                    "✓ SAGE prior-verdict suppression: "
                    "%d LLM call(s) skipped, "
                    "%d verdict(s) stored",
                    sage_fp_skipped_llm_calls,
                    sage_fp_stored,
                )
            if guard_dominance_skipped_llm_calls > 0:
                logger.info(
                    "✓ Guard-dominance refutation: "
                    "%d LLM call(s) skipped (dominating check found)",
                    guard_dominance_skipped_llm_calls,
                )
            if fail_open_skipped_llm_calls > 0 or fail_open_corroborated > 0:
                logger.info(
                    "✓ Fail-open channel: %d LLM call(s) skipped "
                    "(claim mechanically refuted), %d finding(s) "
                    "corroborated with receipts",
                    fail_open_skipped_llm_calls,
                    fail_open_corroborated,
                )
            if getattr(self, "context_expansion", False):
                # Always emitted while the flag is on — the eval
                # protocol reads these counters, and an all-zero run
                # is itself a measurement.
                from packages.llm_analysis.context_expansion import (
                    MAX_EXPANSIONS_PER_RUN,
                )
                _es = self._expansion_stats
                logger.info(
                    "✓ Context expansion: %d triggered, %d performed, "
                    "%d changed verdict (cap %d; %d skipped at cap, "
                    "%d errors)",
                    _es["expansions_triggered"],
                    _es["expansions_performed"],
                    _es["expansions_changed_verdict"],
                    MAX_EXPANSIONS_PER_RUN,
                    _es["skipped_cap"],
                    _es["errors"],
                )
            if getattr(self, "context_toolloop", False):
                from packages.llm_analysis.context_expansion import (
                    MAX_EXPANSIONS_PER_RUN as _cap,
                )
                _ts = self._toolloop_stats
                logger.info(
                    "✓ Context tool loop: %d triggered, %d performed "
                    "(%d turns), %d changed verdict (shared cap %d; "
                    "%d skipped at cap, %d errors); tool calls "
                    "%d served / %d refused; %d turn-cap, "
                    "%d byte-cap",
                    _ts["loops_triggered"],
                    _ts["loops_performed"],
                    _ts["turns_performed"],
                    _ts["loops_changed_verdict"],
                    _cap,
                    _ts["skipped_cap"],
                    _ts["errors"],
                    _ts["tool_calls_served"],
                    _ts["tool_calls_refused"],
                    _ts["turn_cap_hits"],
                    _ts["byte_cap_hits"],
                )
            logger.info("")
            if dataflow_validated > 0:
                logger.info("Dataflow Validation:")
                logger.info("   Deep validated: %d dataflow paths", dataflow_validated)
                logger.info("   False positives caught: %d", false_positives_found)
                logger.info("")
            logger.info("LLM Statistics:")
            logger.info("   Total requests: %s", llm_stats['total_requests'])
            logger.info("   Total cost: $%.4f", llm_stats['total_cost'])
            logger.info("   Execution time: %.1fs", execution_time)
        if not is_prep_only:
            logger.info("")
            logger.info("Report saved: %s", report_file)
            logger.info("=" * 70)

        return report


# Validation run-directory naming families. Only the legacy orchestrator
# default-workdir fallback still mints the exploitability-validation-
# prefix; live /validate runs go through core.run.output.get_output_dir,
# which names standalone runs `validate_<target>_<ts>` (under out/) and
# project runs `validate-<ts>` (under the project's output dir).
_VALIDATION_RUN_PATTERNS = (
    "exploitability-validation-*",  # legacy orchestrator layout
    "validate_*",                   # modern standalone layout (out/)
    "validate-*",                   # modern project run layout
)


def _validation_search_bases() -> list[Path]:
    """Output bases that can hold /validate run directories.

    Canonical RAPTOR out/ and the validation pipeline's ``.out``
    conventions (the same base table as
    ``packages.exploitation.bootstrap._get_search_bases``), plus
    per-project output dirs (a project run lands in
    ``<project.output_dir>/validate-<ts>``, one level below any
    top-level base, so no top-level glob reaches it). Project-registry
    read failures must not break discovery for projectless setups.
    """
    bases: list[Path] = []
    seen: set[Path] = set()

    def _add(candidate: Path) -> None:
        if not candidate.is_dir():
            return
        resolved = candidate.resolve()
        if resolved not in seen:
            bases.append(candidate)
            seen.add(resolved)

    _add(RaptorConfig.get_out_dir())
    _add(Path(".out").resolve())  # Lock to absolute path at call time
    _add(Path.home() / ".out")

    try:
        from core.project.project import ProjectManager
        for project in ProjectManager().list_projects():
            project_out = getattr(project, "output_dir", "") or ""
            if project_out:
                _add(Path(project_out))
    except Exception as e:  # noqa: BLE001 — registry unavailable ≠ fatal
        logger.debug(
            "Project registry unavailable for validation-run discovery: %s", e,
        )

    return bases


def _mtime_or_zero(path: Path) -> float:
    """Recency key for candidate artifacts. A racing cleanup that
    unlinks a candidate between glob and stat must demote it, not
    abort artifact discovery."""
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def find_validation_artifacts(workdir: Path | None = None) -> Path | None:
    """Search for validation artifacts from recent pipeline runs.

    Checks:
    - workdir/validation/findings.json (from /agentic)
    - findings.json inside validation run dirs across every output
      base (from /validate) — the legacy ``exploitability-validation-*``
      layout plus both modern run-lifecycle layouts (``validate_*``
      standalone, ``validate-*`` under project output dirs).

    Returns the most recent findings.json path, or None.
    """
    candidates: list[Path] = []

    # Check workdir/validation/ (from /agentic pipeline)
    if workdir:
        agentic_findings = workdir / "validation" / "findings.json"
        if agentic_findings.exists():
            candidates.append(agentic_findings)

    # Validation runs across all bases and naming families. Recency is
    # decided by mtime below: a directory-name sort only orders
    # correctly within ONE family (the timestamp sits after different
    # prefixes), so the old take-first-by-name shortcut mis-picked as
    # soon as a second family appeared.
    for base in _validation_search_bases():
        for pattern in _VALIDATION_RUN_PATTERNS:
            for run_dir in base.glob(pattern):
                findings_path = run_dir / "findings.json"
                if run_dir.is_dir() and findings_path.exists():
                    candidates.append(findings_path)

    if candidates:
        # Return most recently modified
        return max(candidates, key=_mtime_or_zero)
    return None


def main() -> int:
    from core.reporting.steps import RunSteps
    from packages.llm_analysis import conclusion
    from packages.llm_analysis.cli import build_parser

    ap = build_parser()
    args = ap.parse_args()
    from core.reporting.options import ReportOptions, options_from_args
    from packages.llm_analysis.reporting import prepare as prepare_report, emit as emit_report
    report_options = options_from_args(args, ap)
    if not (args.report_format or args.report_output or args.no_report):
        report_options = ReportOptions(enabled=False)

    if not args.sarif and not args.findings:
        ap.error("Either --sarif or --findings is required")
    if args.findings:
        if not Path(args.findings).is_file():
            ap.error(f"The file given with --findings does not exist: {args.findings}")
        try:
            known = load_json(args.findings, strict=True)
        except (OSError, ValueError) as exc:
            ap.error(f"The file given with --findings cannot be read ({type(exc).__name__}): {args.findings}")
        if not isinstance(known, dict) or not isinstance(known.get("findings", []), list):
            ap.error(f"The file given with --findings holds no list of findings: {args.findings}")

    _has_role_flags = any([
        getattr(args, "model", []),
        getattr(args, "consensus", None),
        getattr(args, "judge", None),
        getattr(args, "aggregate", None),
        getattr(args, "exploit_model", None),
    ])

    try:
        from core.llm.log_quiet import quiet_noisy_loggers
        quiet_noisy_loggers()
    except ImportError:
        pass

    # Suggest --findings if validation artifacts exist nearby
    if args.sarif and not args.findings:
        out_path = Path(args.out).resolve() if args.out else None
        nearby = find_validation_artifacts(out_path)
        if nearby:
            logger.info("Validation artifacts found at %s", nearby)
            logger.info("Use --findings for enriched analysis with feasibility data")

    repo_path = Path(args.repo).resolve()
    if args.out:
        # Child of a run: adopt the owning run's pin as the process
        # override so every ambient consumer (trust resolvers, IRIS
        # store, exemplar pools, threat model, verified outcomes)
        # follows it.
        from core.run.pin import bootstrap_process_pin
        bootstrap_process_pin(args.out)
        out_dir = Path(args.out).resolve()
    else:
        # Collision-prevention via unique_run_suffix — see core/run/output.py.
        out_dir = RaptorConfig.get_out_dir() / f"autonomous_v2_{unique_run_suffix('_')}"

    report_inputs = [Path(path) for path in (args.sarif or [])]
    if args.findings:
        report_inputs.append(Path(args.findings))
    if args.checklist:
        report_inputs.append(Path(args.checklist))
    try:
        prepare_report(report_options, out_dir, report_inputs, repo_path)
    except ValueError as exc:
        ap.error(str(exc))

    # P9 execution-oracle gate. Explicit per-run flags win in both
    # directions; else the project's 'dynamic' trust marker; else off.
    # This is the SAME gate that authorises /audit's dynamic channels
    # (core.project.trust) — no new authority is introduced here.
    _execute_explicit: bool | None = None
    if args.no_execute_exploits:
        _execute_explicit = False
    elif args.execute_exploits:
        _execute_explicit = True
    try:
        from core.project.trust import resolve_dynamic_validation
        execute_exploits = resolve_dynamic_validation(
            _execute_explicit, target_path=repo_path,
            run_dir=Path(args.out).resolve() if args.out else None,
        )
    except ImportError:
        execute_exploits = bool(_execute_explicit)

    # When role flags are present, force prep-only then hand off to orchestrator
    prep_only = args.prep_only or _has_role_flags
    if not prep_only:
        from core.run import agentic_keys
        agentic_keys.prepare_agent(
            exploits=not args.no_exploits, journal=not args.no_journal,
            findings=bool(args.findings))
        # The specs that earlier runs learned guide the data flow checks.
        from core.iris.api import prepare_for_run as prepare_learned_specs
        prepare_learned_specs(out_dir, None)
    agent = AutonomousSecurityAgentV2(
        repo_path, out_dir,
        prep_only=prep_only,
        synthesise_checkers=not args.no_checker_synthesis,
        refine_checkers=not args.no_checker_refinement,
        verify_exploits=not args.no_verify_exploits,
        judge_intent=not args.no_judge_intent,
        record_witnesses=not args.no_record_witnesses,
        use_verified_exemplars=not args.no_verified_exemplars,
        generate_exploits=not args.no_exploits,
        generate_patches=not args.no_patches,
        execute_exploits=execute_exploits,
        # Sequential-path IRIS gate — the orchestrated path receives
        # the same flags via orchestrate() below; without this the
        # flags were silent no-ops on plain /analyze runs.
        deep_validate=args.deep_validate,
        deep_validate_disabled=args.no_deep_validate,
        context_expansion=args.context_expansion,
        context_toolloop=args.context_toolloop,
    )

    # Load checklist for metadata lookup
    checklist = None
    if args.checklist:
        # Non-strict: checklist is optional metadata, pipeline continues without it
        _cl_arg = Path(args.checklist)
        if _cl_arg.name == "checklist.json":
            # The flag names the run's checklist SLOT: read through
            # the accessor so the sharded checklist/ layout (and the
            # project symlink) resolve — a bare load_json reads
            # nothing once a big target's inventory goes sharded.
            from core.inventory import read_checklist
            checklist = read_checklist(_cl_arg.parent) or None
        else:
            checklist = load_json(args.checklist)
        if checklist:
            logger.info("Loaded inventory checklist: %s", args.checklist)
        else:
            logger.warning("Could not load checklist: %s", args.checklist)

    # Process findings - route based on input type
    emit_journal = not args.no_journal
    if args.findings:
        report = agent.process_findings(
            findings_path=args.findings,
            max_findings=args.max_findings,
            checklist=checklist,
            emit_journal=emit_journal,
            prefer_globs=args.prefer,
            exclude_globs=args.exclude_dir,
        )
    else:
        report = agent.process_findings(
            sarif_paths=args.sarif,
            max_findings=args.max_findings,
            checklist=checklist,
            emit_journal=emit_journal,
            prefer_globs=args.prefer,
            exclude_globs=args.exclude_dir,
        )

    unreadable = [] if args.findings else conclusion.unreadable_inputs(args.sarif)
    refusal: list[Gap] = []
    steps = RunSteps()

    def _finish(final: dict[str, Any], name: str, **emit_options: Any) -> int:
        """Write why findings have no answer into the report and tell the user."""
        outcome = conclusion.conclude(final.get("results") or [], report.get("selection") or {},
                                      refusal=refusal[0] if refusal else None, steps=steps.gaps, unreadable=unreadable)
        final.update(conclusion.record(outcome))
        save_json(out_dir / name, final)
        emit_report(final, out_dir, report_inputs, repo_path, report_options, **emit_options)
        return conclusion.finish(outcome, steps.first, steps.final)

    # Orchestrated path: role flags → prep then parallel dispatch
    if _has_role_flags and report.get("mode") == "prep_only":
        prep_report_path = out_dir / "autonomous_analysis_report.json"
        if prep_report_path.exists():
            from packages.llm_analysis.orchestrator import (
                build_llm_config_from_flags,
                orchestrate,
            )
            llm_config = build_llm_config_from_flags(
                models=args.model or [],
                consensus=args.consensus,
                judge=args.judge,
                aggregate=args.aggregate,
                exploit=args.exploit_model,
            )
            if llm_config:
                result = orchestrate(
                    prep_report_path=prep_report_path,
                    repo_path=repo_path,
                    out_dir=out_dir,
                    max_parallel=args.max_parallel,
                    max_findings=args.max_findings,
                    no_exploits=args.no_exploits,
                    no_patches=args.no_patches,
                    llm_config=llm_config,
                    deep_validate=getattr(args, "deep_validate", False),
                    deep_validate_disabled=getattr(args, "no_deep_validate", False),
                    checklist=checklist,
                    refusal=refusal,
                    steps=steps,
                )
                if result:
                    return _finish(result, "orchestrated_report.json")
            else:
                refusal.append(Gap("no model could be set up from the names given.", NO_MODEL_NEXT))
        return _finish(report, prep_report_path.name, orchestration_skipped=True)

    if report.get('mode') != 'prep_only':
        print("\n" + "=" * 70)
        print("Autonomous Security Agent Report")
        print("=" * 70)
        print(f"Analyzed: {report['analyzed']}")
        print(f"Exploitable: {report['exploitable']}")
        print(f"Exploits generated: {report['exploits_generated']} (LLM-generated)")
        print(f"Patches generated: {report['patches_generated']} (LLM-generated)")
        # IRIS Tier 1/2/3/4 + path_conditions telemetry — same
        # surfacing /agentic uses (raptor_agentic.py). Renders only
        # when validation actually ran on at least one finding;
        # silent on prep-only / no-CodeQL-DB runs. Indent at zero
        # because /analyze's report uses flat lines (no leading
        # whitespace), unlike /agentic which uses "   " for the
        # nested-under-summary cadence.
        from core.reporting.dataflow_summary import render_dataflow_validation_lines
        dv = (report or {}).get("dataflow_validation") or {}
        for line in render_dataflow_validation_lines(dv, indent=""):
            print(line)
        # Context-expansion stats — present only on --context-expansion
        # runs (the eval protocol reads these counters).
        ce = report.get("context_expansion")
        if ce:
            print(
                f"Context expansions: {ce['expansions_triggered']} "
                f"triggered, {ce['expansions_performed']} performed, "
                f"{ce['expansions_changed_verdict']} changed verdict"
            )
        # Context tool-loop stats — present only on --context-toolloop
        # runs (same eval-protocol contract as the expansion block).
        tl = report.get("context_toolloop")
        if tl:
            print(
                f"Context tool loops: {tl['loops_triggered']} "
                f"triggered, {tl['loops_performed']} performed "
                f"({tl['turns_performed']} turns), "
                f"{tl['loops_changed_verdict']} changed verdict; "
                f"tool calls {tl['tool_calls_served']} served / "
                f"{tl['tool_calls_refused']} refused"
            )
        print(f"LLM cost: ${report['llm_stats']['total_cost']:.4f}")
        print(f"Output: {out_dir}")
        print("=" * 70)

    if args.prep_only:
        emit_report(report, out_dir, report_inputs, repo_path, report_options)
        return 0
    if report.get("mode") == "prep_only":
        refusal.append(conclusion.no_model(out_dir / "autonomous_analysis_report.json"))
    return _finish(report, "autonomous_analysis_report.json")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SandboxSetupError as e:
        # Emit the dedicated exit code so the /agentic parent translates it
        # into a fail-loud abort instead of treating an empty report as a
        # silent "analysis produced no output".
        print(f"\n✗ Analysis aborted — sandbox isolation could not engage.\n{e}",
              file=sys.stderr)
        sys.exit(SANDBOX_ENGAGE_EXIT_CODE)
    except NoModelError:
        because = ", and RAPTOR_NO_CLAUDE excludes Claude Code" if no_claude() else ""
        sys.exit(f"\n✗ Nothing was analysed: no model is configured{because}. "
                 "See docs/llm.md.")
    except LLMEgressBringupError as e:
        sys.exit(f"\n✗ {e}")
