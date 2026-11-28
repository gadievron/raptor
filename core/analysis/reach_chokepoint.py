"""Shared reachability-chokepoint helper for finding-suppression.

Both ``/agentic`` (packages/llm_analysis/agent.py) and ``/codeql``
(packages/codeql/autonomous_analyzer.py) consult the same reachability
witnesses to skip the LLM call when a finding's enclosing function is
provably dead. Adversarial review flagged duplication: the /agentic
hook was copy-paste-reduced without the autonomous_analyzer's path
normalisation and module-derivation helpers, producing wrong-path
lookups (file:// URI, absolute, repo-rooted ./ prefix) and
language-incorrect module strings (literal "src/util.c" for C
findings). This module is the canonical entry point.

Usage::

    from core.analysis.reach_chokepoint import check_suppress

    from core.run.verdict_mac import verified_manual_override

    decision = check_suppress(
        checklist=checklist_inventory,
        file_path=finding_file,
        function_name=finding_function,
        line=finding_line,
        repo_root=repo_path,
        allow_unreachable=cli_allow_unreachable,
        manual_override=verified_manual_override(finding),
    )
    if decision is not None:
        verdict, reason = decision
        # suppress + record verdict on the finding's analysis
"""

from __future__ import annotations

import logging
from typing import Any, TYPE_CHECKING

from core.paths import path_to_module as _path_to_module
from core.paths import to_repo_relative

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


def normalise_path(file_path: str, repo_root: Path) -> str | None:
    """SARIF emitters / semgrep / scanner output produce a mix of
    absolute paths, ``file://``-URI paths, and repo-relative paths.
    Normalise to a repo-relative ``a/b/c.ext`` form so the inventory
    lookup (keyed on repo-relative paths) matches. Returns ``None``
    when the input is absolute but not under ``repo_root`` —
    something outside the analysed tree, do not suppress. Delegates to
    :func:`core.paths.to_repo_relative` (strict mode), which also
    collapses ``./``/``..`` segments in relative paths and returns
    ``None`` for a relative path that escapes the root — an escaping
    path must never license suppression.
    """
    return to_repo_relative(file_path, repo_root, outside_root="none")


def path_to_module(rel_path: str) -> str | None:
    """``packages/foo/bar.py`` → ``packages.foo.bar``. Delegates to
    :func:`core.paths.path_to_module` (re-exported here for the
    chokepoint's existing importers).
    """
    return _path_to_module(rel_path)


def coerce_manual_override(value) -> bool:
    """Coerce a finding-level ``manual_override`` to bool.

    Explicit string-False becomes bool-False so an emitter that writes
    ``"manual_override": "false"`` doesn't accidentally bypass a
    chokepoint via Python truthiness on the non-empty string. One
    convention for every consumer (reachability suppression, the SAGE
    prior-verdict skip).
    """
    if isinstance(value, str):
        return value.strip().lower() not in ("", "false", "0", "no", "off")
    return bool(value)


def check_suppress(
    *,
    checklist: dict,
    file_path: str,
    function_name: str,
    line: int,
    repo_root: Path,
    allow_unreachable: bool = False,
    manual_override: object = None,
) -> tuple[str, str] | None:
    """Single source of truth for "should this finding be suppressed?"

    Returns ``(verdict, reason)`` if the finding's enclosing function
    is unreachable via a SOUND, corpus-earned witness that licenses
    suppression. Returns ``None`` when:

      * ``manual_override`` is truthy — callers pass the VERIFIED
        claim (``core.run.verdict_mac.verified_manual_override``),
        never the raw finding field: findings files are attacker
        bytes and a bare flag carries no bypass authority,
      * ``allow_unreachable`` is True (CLI opted out globally),
      * the checklist is missing or empty,
      * path or module derivation fails,
      * the verdict isn't suppressable (heuristic / live).

    Caller's responsibility: record ``verdict`` + ``reason`` on the
    finding's audit output and skip the LLM call. Never modify the
    finding silently; the suppression must be visible to the operator
    via annotations / suppressions.jsonl / report output.
    """
    if coerce_manual_override(manual_override):
        return None
    if allow_unreachable:
        return None
    if not checklist or not isinstance(checklist, dict):
        return None
    if not file_path or not function_name:
        return None
    rel = normalise_path(file_path, repo_root)
    if rel is None:
        return None
    module = path_to_module(rel)
    if not module:
        return None

    # Local imports — the chokepoint module stays cheap to import; the
    # reach_audit + reach_witness graph is heavier and only paid on
    # the first suppression attempt.
    from core.analysis.reach_audit import classify_reachability
    from core.analysis.reach_witness import (
        STRUCTURALLY_SUPPRESSIBLE_KINDS,
        verdict_from_classification,
    )

    # Shape-tolerant line coercion: every other input on this path
    # survives odd SARIF shapes, but a non-numeric line ("N/A") made
    # this one raw int() raise out of the chokepoint into the
    # /agentic + /codeql consumer loops. Line 0 already means
    # "no line".
    try:
        line_no = int(line or 0)
    except (TypeError, ValueError):
        line_no = 0
    verdict = classify_reachability(
        checklist, rel, function_name, line_no, module)
    spec = verdict_from_classification(verdict)
    if not spec.may_suppress(STRUCTURALLY_SUPPRESSIBLE_KINDS):
        return None
    reason = (
        f"Reachability chokepoint: the finding's enclosing function "
        f"({rel}:{function_name}) is unreachable via a SOUND, corpus-"
        f"earned witness ({verdict}). No exploit is reachable in this "
        f"build / deployment surface. To override, run "
        f"``raptor-review verdict <id> tp`` (mints the verified "
        f"manual_override claim) and re-run, or pass "
        f"``--allow-unreachable`` to evaluate the function's "
        f"inherent vulnerability shape regardless of deployment "
        f"reachability."
    )
    return (verdict, reason)


def record_suppression(
    out_dir: Path,
    *,
    finding: dict[str, Any],
    verdict: str,
    reason: str,
    dropped: bool = True,
    extra: dict[str, Any] | None = None,
) -> bool:
    """Append one record to ``out_dir/suppressions.jsonl`` describing
    the finding the chokepoint just dropped. Best-effort — IO errors
    are logged at debug and never propagate. Return True only after the
    complete append and close; caught failures return False. This is an
    append acknowledgement, not fsync, readback or durable-publication proof.
    Existing record-only callers may ignore the return. Adversarial review
    Agent C P1-1: per-finding ``analysis.reachability_suppression``
    + ``reachability_verdict`` records carry the data, but operators
    asked "show me the N findings the binary-oracle dropped" can't
    grep individual annotations cheaply. The JSONL gives them a
    one-stop aggregate view.

    Record schema (stable, additive)::

      {
        "finding_id": "...",         # or "id" if that's the key used
        "rule_id":    "...",         # if present
        "file_path":  "...",
        "line":       42,
        "function":   "...",
        "verdict":    "binary_oracle_absent",
        "reason":     "Reachability chokepoint: ...",
        "dropped":    true,          # phase 6 addition: false when the
                                     # record describes a finding that
                                     # SURVIVED to the LLM (e.g. the
                                     # sanitizer-cut ``candidate_only``
                                     # verdict)
        ...                          # phase 6 ``extra`` fields
                                     # merged in here; consumers
                                     # tolerant of unknown keys
      }

    Phase 6 added the optional ``dropped`` and ``extra`` kwargs:

    * ``dropped`` — back-compat default ``True`` so existing
      binary-oracle suppression records preserve their meaning.
      Set ``False`` for records that describe a NON-suppressed
      finding (the sanitizer-cut ``candidate_only`` case writes
      these so operators can see what the value-bound suppressor
      saw but didn't act on).
    * ``extra`` — additional fields merged into the record. Phase
      6's sanitizer-cut uses this to carry ``sink_arg``,
      ``bindings`` (the per-binding witness), and similar audit
      data. Unknown keys are tolerated by every existing reader.

    Order of operations between verdict producers (review #6 on
    PR #794). ``suppressions.jsonl`` has a SINGLE writer — this
    function. Producers feeding it:

    * binary-oracle reachability (``verdict="binary_oracle_absent"``)
      — the LIVE producer, invoked from the /agentic and /codeql
      reachability chokepoint as a PRE-LLM hard-suppress.
    * sanitizer-cut (``verdict="sanitizer_dominated"`` /
      ``candidate_only``) — bridged in via
      :func:`core.analysis.sanitizer_cut.record_sanitizer_cut_suppression`
      and LIVE: the scan post-pass
      (:mod:`core.analysis.sanitizer_cut_postpass`, invoked from the
      static-analysis scanner) enforces full-proof ``suppress``
      verdicts by default (corpus-earned 2026-08-19; opt out with
      ``--no-sanitizer-cut-enforce``) and records ``candidate_only``
      evidence; the SMT-barrier lane
      (:mod:`core.dataflow.smt_barrier`) writes record-only entries.
    * the audit pipeline — the /audit orchestrator's oracle-earned
      and vendored/generated triage drops, the refutation engine's
      witness records, and the merge fence all write the same record
      shape here (CLAUDE.md documents the shared contract), as does
      ``packages/source_intel``.

    The order between the producers is binary-oracle
    FIRST: a function absent from the binary is dropped before any
    dataflow/sanitizer reasoning runs, so the sanitizer-cut gate never
    sees it and can't double-record it. The producers do not observe
    each other's verdicts; records are additive (one line per event,
    distinguished by ``verdict``), so a reader attributes a drop to its
    source by filtering on ``verdict``. (Note: ``binary_oracle_edges.py``
    builds call edges and does NOT write here — this is the only writer.)

    """
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        record: dict[str, Any] = {
            "finding_id": (finding.get("finding_id")
                           or finding.get("id") or ""),
            "rule_id":    finding.get("rule_id") or "",
            "file_path":  (finding.get("file_path")
                           or finding.get("file") or ""),
            "line":       finding.get("line"),
            "function":   (finding.get("function")
                           or (finding.get("metadata") or {}).get(
                               "function_name", "")),
            "verdict":    verdict,
            "reason":     reason,
            "dropped":    bool(dropped),
        }
        if extra:
            record.update(extra)
        from core.json import append_jsonl
        append_jsonl(out_dir / "suppressions.jsonl", record)
        return True
    except (OSError, TypeError, ValueError) as e:
        # TypeError/ValueError: core.json.append_jsonl raises them for
        # non-serialisable / NaN values a producer smuggles in through
        # ``extra`` — the "best-effort, never propagate" contract must
        # be structural, not dependent on every caller's enclosing
        # except.
        #
        # WARNING, not debug: a suppressed finding whose receipt never
        # persisted is indistinguishable from "never suppressed" in the
        # audit trail, so the drop must be visible at default log
        # level. Callers that want fail-closed behaviour (keep the
        # finding when its receipt cannot be persisted) can act on the
        # ``False`` return.
        logger.warning(
            "reach_chokepoint: failed to write suppression receipt to "
            "%s (%s: %s) — the suppression decision has NO durable "
            "record; verdict=%s finding=%s",
            out_dir / "suppressions.jsonl", type(e).__name__, e,
            verdict,
            finding.get("finding_id") or finding.get("id") or "<no id>")
        return False


__all__ = [
    "check_suppress",
    "normalise_path",
    "path_to_module",
    "record_suppression",
]
