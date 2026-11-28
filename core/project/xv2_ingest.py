"""Ingestion of exploit-v2 engine run artifacts; read-only, additive.

The exploit-v2 engine (a separate codebase — zero code sharing in
either direction) emits two contract artifacts per run: a
``findings.json`` in RAPTOR's de-facto findings shape (payload dict
with ``producer: "exploit-v2"`` and a ``findings`` list) and a
``report-document.json`` (``core.reporting`` ReportDocument,
schema_version 1, kind ``exploit-v2-run``). Operators bring such runs
into a project with ``/project adopt``; this module supplies the three
seams that make the adopted evidence first-class in project views:

1. :func:`quarantine_engine_run` — adopt-time foreign-evidence stamp.
2. :func:`normalize_foreign_engine_rows` — load-time row vetting
   (status clamp, CVSS fill) at the shared findings chokepoint.
3. :func:`capture_xv2_documents` / :func:`xv2_blocks` — bounded
   report-document capture for the project report, modelled on
   ``core.project.fuzz_reports``.

Seam rationale (two directions — why adopt-time + load-time, and not
the alternatives):

* Quarantine at ADOPT, not inside ``run_is_imported``: the imported
  predicate runs per sibling inside merge / report / gate loops, and
  teaching it to recognise engine runs would force a findings.json
  parse (legitimately up to the 64 MiB findings gate) on every call —
  a hot-loop regression on every project with many runs. Stamping the
  existing ``.raptor-imported.json`` marker once, at the
  operator-gated adopt boundary, gives every existing consumer
  (merge origin demotion, report selection, re-adjudication, journal /
  coverage trust gates, merge re-stamp propagation) the correct
  foreign-origin behaviour with zero call-site changes — and matches
  the ``/project import`` precedent for evidence that arrived from
  outside this installation's own runs. The cost is that a run copied
  into the project tree by hand (bypassing adopt) misses the stamp;
  that path already bypasses every adopt safeguard (target vetting,
  liveness, pin rewrite) and the load-time normalizer below still
  clamps its statuses.

* Row vetting at the LOAD chokepoint
  (``findings_utils.load_findings_from_dir``), not at report assembly:
  every project view (``/project findings``, report, merge, correlate,
  diff) funnels through that loader, so one in-memory hook covers them
  all; normalizing only in ``_generate_project_report`` would leave
  the other views showing unclamped foreign statuses and missing CVSS
  estimates. The on-disk artifact is never rewritten — the engine's
  artifact remains the evidence of what the engine claimed.
"""
from __future__ import annotations

import stat as stat_module
from pathlib import Path
from typing import Any

from core.json import load_json, save_json
from core.logging import get_logger
# The shared findings-file byte gate and import-marker vocabulary come
# from findings_utils (which calls back into this module LAZILY, so
# there is no import cycle): adopt-time detection and load-time
# ingestion must agree on which artifacts are readable at all.
from core.project.findings_utils import (
    IMPORTED_RUN_MARKER_FILE,
    MAX_FINDINGS_JSON_BYTES,
    run_is_imported,
)
from core.reporting.document import SCHEMA_VERSION, Block, ReportDocument
from core.security.prompt_output_sanitise import sanitise_inline
from core.status import normalize_status

logger = get_logger()

#: The producer string the engine stamps into its findings payload.
ENGINE_PRODUCER = "exploit-v2"

#: ReportDocument kind the engine's renderer emits.
ENGINE_DOCUMENT_KIND = "exploit-v2-run"

#: The engine's honesty-gated final_status contract. Its renderer maps
#: claim tiers onto exactly these three statuses; anything else in an
#: artifact is a tampered or future-contract claim and clamps DOWN to
#: "unconfirmed" — ingestion never promotes a foreign claim (and in
#: particular never mints confirmed-tier statuses the engine cannot
#: itself assert).
ENGINE_FINAL_STATUSES = frozenset({"exploitable", "ruled_out", "unconfirmed"})

#: Verdict channels OUTSIDE the engine contract that RAPTOR display /
#: status readers consult with higher precedence than final_status
#: (``get_display_status`` checks error / is_true_positive /
#: is_exploitable first; merge and views fall back to ``status`` and
#: ``ruling``). A planted ``is_exploitable: true`` would display
#: "Exploitable" regardless of the clamped final_status, so every
#: out-of-contract channel is dropped at ingestion: the clamped
#: final_status is the sole verdict a foreign engine row carries.
_OUT_OF_CONTRACT_VERDICT_KEYS = (
    "status", "ruling", "feasibility",
    "is_true_positive", "is_exploitable",
    "error", "error_type",
)

#: Byte budget for one engine report-document.json. Real engine
#: renders are ~20 KB (one finding per run, bounded evidence blocks);
#: 2 MiB leaves two orders of magnitude for richer deep-dives. Held
#: far below core.reporting's 32 MiB document ceiling deliberately:
#: this file sits in a child-writable run dir and is parsed once per
#: run per project report, so a planted maximal document must not make
#: every report generation buffer 32 MiB per adopted run. Raising it
#: is safe if engine documents legitimately outgrow it (the refusal
#: note names the gate); lowering it below real document sizes would
#: silently drop engine evidence from reports.
MAX_ENGINE_DOCUMENT_BYTES = 2 * 1024 * 1024

#: Bound on engine-document rows carried into one project report —
#: same shape and rationale as ``fuzz_reports._MAX_FUZZ_ROWS``: the
#: report stays readable and bounded on pathological projects; later
#: runs beyond the cap are noted, not silently dropped. Raising it
#: only lengthens one table; lowering it hides adopted evidence.
_MAX_ENGINE_DOC_ROWS = 64

def _engine_findings_payload(run_dir: Path) -> dict[str, Any] | None:
    """The parsed findings.json payload iff it declares the engine.

    Hardened read: regular file only (``lstat`` — a planted symlink is
    never followed), shared findings byte gate, tolerant parse (any
    failure reads as "not an engine run").
    """
    path = Path(run_dir) / "findings.json"
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat_module.S_ISREG(info.st_mode) or info.st_size > MAX_FINDINGS_JSON_BYTES:
        return None
    try:
        data = load_json(path, max_bytes=MAX_FINDINGS_JSON_BYTES,
                         follow_symlinks=False)
    except (ValueError, RecursionError, OSError):
        return None
    if isinstance(data, dict) and data.get("producer") == ENGINE_PRODUCER:
        return data
    return None


def quarantine_engine_run(run_dir: Path) -> bool:
    """Stamp an engine-produced run as foreign evidence; True when it is one.

    Called by ``/project adopt`` BEFORE the run moves into the project
    (the marker travels with the move, atomically). The stamp is the
    standard ``/project import`` marker, so every existing consumer
    demotes the run's claims without modification. An already-imported
    run keeps its original marker (import's payload carries archive
    provenance this stamp must not clobber).

    Raises OSError when the run IS an engine run but the marker cannot
    be written — the caller refuses the adoption rather than admit an
    unquarantined foreign run whose statuses would rank as local.
    """
    run_dir = Path(run_dir)
    if _engine_findings_payload(run_dir) is None:
        return False
    if run_is_imported(run_dir):
        return True
    from datetime import datetime, timezone
    save_json(run_dir / IMPORTED_RUN_MARKER_FILE, {
        "imported": True,
        "imported_at": datetime.now(timezone.utc).isoformat(),
        "source": "adopt-engine",
        "producer": ENGINE_PRODUCER,
    })
    return True


def normalize_foreign_engine_rows(producer: Any, rows: list[dict[str, Any]]) -> None:
    """Vet freshly-loaded engine finding rows in place; non-engine no-op.

    Hook for ``load_findings_from_dir`` — the single chokepoint every
    project view loads per-run findings through. Only the in-memory
    rows change; the on-disk artifact is the engine's untouched claim.

    Per row:

    * ``final_status`` is normalized (``core.status``) and clamped to
      :data:`ENGINE_FINAL_STATUSES`; anything else — including
      confirmed-tier statuses the engine contract cannot assert —
      clamps DOWN to ``unconfirmed`` with the original claim preserved
      in ``engine_claimed_status`` for forensics. Statuses map only
      sideways or down, never up.
    * Out-of-contract verdict channels are dropped (see
      :data:`_OUT_OF_CONTRACT_VERDICT_KEYS`).
    * ``cvss_score_estimate`` / ``severity_assessment`` are COMPUTED
      from the row's ``cvss_vector`` via ``packages.cvss`` — the
      engine deliberately omits the estimate, and a planted foreign
      numeric is never trusted: no valid vector, no estimate.
    """
    if producer != ENGINE_PRODUCER:
        return
    from packages.cvss import compute_score_safe
    for row in rows:
        claimed = row.get("final_status")
        normalized = normalize_status(claimed) if claimed is not None else None
        if normalized not in ENGINE_FINAL_STATUSES:
            if claimed is not None:
                row["engine_claimed_status"] = str(claimed)[:200]
            normalized = "unconfirmed"
        row["final_status"] = normalized
        for key in _OUT_OF_CONTRACT_VERDICT_KEYS:
            row.pop(key, None)
        vector = row.get("cvss_vector")
        score, label = (compute_score_safe(vector)
                        if isinstance(vector, str) else (None, None))
        if score is not None and label is not None:
            row["cvss_score_estimate"] = score
            row["severity_assessment"] = label.lower()
        else:
            row.pop("cvss_score_estimate", None)
            row.pop("severity_assessment", None)
            if vector is not None and not isinstance(vector, str):
                row.pop("cvss_vector", None)
        severity = row.get("severity")
        if severity is not None and not isinstance(severity, str):
            row.pop("severity", None)
        # Engine rows are run-scoped claims with no file/function/line,
        # so every project grouping key — merge's (file, function,
        # line, vuln_type) and the views' dedup/group keys — collapses
        # two different specs sharing a vuln_type onto one entry, and
        # the lower-ranked one silently vanishes from every merged
        # view. Backfill the GROUPING identity from the engine's own
        # per-spec finding id (never a fabricated source location:
        # `file` stays empty) so distinct engine findings stay
        # distinct.
        if not row.get("file") and not row.get("function"):
            identity = row.get("id") or row.get("finding_id")
            if isinstance(identity, str) and identity:
                row["function"] = identity[:120]


def _clamped_status(claimed: Any) -> str:
    """Contract-clamped snake_case status for display derivation."""
    normalized = normalize_status(claimed) if claimed is not None else None
    return normalized if normalized in ENGINE_FINAL_STATUSES else "unconfirmed"


def capture_xv2_documents(
    run_dirs: "list[Path] | tuple[Path, ...]",
) -> tuple[list[dict[str, Any]], list[str]]:
    """Bounded rows from each engine run's ``report-document.json``.

    RAPTOR-published runs (those with a ``reporting-manifest.json``)
    are skipped outright — their documents belong to RAPTOR's own
    publication pipeline. Everything surfaced from a document is a
    foreign string: sanitised inline (control bytes escaped, length
    bounded) before it can reach a report or terminal. Malformed or
    refused documents produce an actionable note, never a crash.
    """
    rows: list[dict[str, Any]] = []
    notes: list[str] = []
    for run in run_dirs:
        if len(rows) >= _MAX_ENGINE_DOC_ROWS:
            notes.append("Project engine-report view limited to "
                         f"{_MAX_ENGINE_DOC_ROWS} run documents")
            break
        run = Path(run)
        name = sanitise_inline(run.name, max_chars=120)
        if (run / "reporting-manifest.json").exists():
            continue
        path = run / "report-document.json"
        try:
            info = path.lstat()
        except OSError:
            continue
        if not stat_module.S_ISREG(info.st_mode):
            notes.append(f"{name}: engine report document refused — "
                         "not a regular file")
            continue
        if info.st_size > MAX_ENGINE_DOCUMENT_BYTES:
            notes.append(f"{name}: engine report document refused — "
                         f"{info.st_size} bytes exceeds the "
                         f"{MAX_ENGINE_DOCUMENT_BYTES}-byte gate")
            continue
        try:
            data = load_json(path, max_bytes=MAX_ENGINE_DOCUMENT_BYTES,
                             follow_symlinks=False)
        except (ValueError, RecursionError, OSError):
            data = None
        if not isinstance(data, dict) or data.get("kind") != ENGINE_DOCUMENT_KIND:
            continue
        declared = data.get("schema_version")
        if type(declared) is not int or declared != SCHEMA_VERSION:
            notes.append(
                f"{name}: engine report document refused — unsupported "
                f"schema version {sanitise_inline(str(declared), max_chars=40)}; "
                f"this RAPTOR ingests schema_version {SCHEMA_VERSION}")
            continue
        try:
            document = ReportDocument.from_dict(data)
        except (ValueError, TypeError) as exc:
            notes.append(f"{name}: engine report document invalid "
                         f"({sanitise_inline(str(exc), max_chars=200)})")
            continue
        meta = document.metadata
        milestone = meta.get("milestone")
        rows.append({
            "run": name,
            "title": sanitise_inline(document.title, max_chars=200),
            "final_status": _clamped_status(meta.get("final_status")),
            "claim_tier": sanitise_inline(str(meta.get("claim_tier") or ""),
                                          max_chars=60),
            "milestone": (milestone if type(milestone) is int
                          and milestone >= 0 else None),
            "verification_grade": sanitise_inline(
                str(meta.get("verification_grade") or ""), max_chars=60),
            "mode": sanitise_inline(str(meta.get("mode") or ""), max_chars=40),
            "builder_version": sanitise_inline(document.builder_version,
                                               max_chars=60),
            "diagnostics": len(document.diagnostics),
        })
    return rows, notes


def xv2_blocks(rows: list[dict[str, Any]]) -> list[Block]:
    """Render captured engine-document rows; empty input renders nothing."""
    if not rows:
        return []
    from core.reporting.formatting import get_display_status
    return [
        Block("paragraph", title="Engine run evidence scope",
              text="Each row is one adopted exploit-v2 engine run's "
                   "recorded report document (report-document.json). "
                   "Statuses are the engine's own honesty-gated claims, "
                   "clamped to its contract and never promoted; the runs "
                   "are quarantined as foreign evidence in merges, so "
                   "locally-produced verdicts always take precedence."),
        Block("table", title="Engine run reports (exploit-v2)",
              columns=["Run", "Title", "Status", "Claim tier", "Milestone",
                       "Verification grade"],
              rows=[[row["run"], row["title"],
                     get_display_status({"final_status": row["final_status"]}),
                     row["claim_tier"], row["milestone"],
                     row["verification_grade"]]
                    for row in rows]),
    ]


__all__ = [
    "ENGINE_DOCUMENT_KIND",
    "ENGINE_FINAL_STATUSES",
    "ENGINE_PRODUCER",
    "MAX_ENGINE_DOCUMENT_BYTES",
    "capture_xv2_documents",
    "normalize_foreign_engine_rows",
    "quarantine_engine_run",
    "xv2_blocks",
]
