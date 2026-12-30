"""Shared run-digest reader + renderers.

ONE reader over a run directory's existing artifacts, consumed by both
operator introspection surfaces so they can never drift apart:

* ``raptor-run-status`` — read-only LIVE view of a run (phase,
  heartbeat age, spend vs cap, breaker/retry counts);
* the end-of-run digest — the ranked "what matters" summary printed at
  /agentic completion and served by ``raptor-review digest``.

Artifacts read (all optional — every layer degrades to absent):

* ``.raptor-run.json`` via :func:`core.run.metadata.load_run_metadata`
  (status / timestamps / ``extra`` counters / error);
* ``llm-telemetry.jsonl`` via the bounded JSONL reader (call /
  failed-attempt / breaker-trip counters, live cost sum, last event);
* ``cost-breakdown.json`` + ``spend-floor.json`` + the journal floor
  via :func:`core.audit.resume.resolve_prior_spend`, and the run's cap
  from ``audit-run-config.json`` where one exists;
* findings artifacts via
  :func:`core.project.findings_utils.load_findings_from_dir` +
  tri-state verdict reads (:mod:`core.run.finding_status`);
* oracle-verified outcomes via
  :func:`core.labeled_attempts.view.collect_outcomes`;
* ``suppressions.jsonl`` counts;
* the coverage store view (:mod:`core.coverage.store_summary`);
* deferred-tail operator hints via
  :func:`core.audit.resume.pipeline_tail_hint`.

Heartbeat is the existing mtime convention (there is no heartbeat
file): the freshest mtime across the run dir and its immediate
children, bounded — appenders like the telemetry sink and the journal
touch the dir's children on every event.

Every value read here comes out of the sandbox-writable run dir —
attacker bytes. The reader keeps them raw (JSON consumers get exact
values); the RENDERERS in this module escape at render
(``core.security.log_sanitisation``) before any terminal output, so
CLIs printing these strings verbatim stay inside the audited-writer
contract.
"""

from __future__ import annotations

import math
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.logging import get_logger
from core.reporting.formatting import display_rule_id
from core.security.log_sanitisation import sanitise_for_terminal

logger = get_logger()

# Bounded reads: telemetry / suppressions are append-only JSONL in a
# child-writable dir; the shared 64 MiB artifact convention applies.
_MAX_JSONL_BYTES = 64 * 1024 * 1024
# Immediate-children heartbeat scan bound — a run dir with thousands
# of entries still answers in one readdir pass.
_HEARTBEAT_SCAN_CAP = 4096
# Digest listing caps (rendering; the counts stay exact).
_MAX_LISTED = 10

_TERMINAL_NONE = "unknown"
_AGENT_REPORT = "autonomous/autonomous_analysis_report.json"


@dataclass
class RunDigest:
    """Everything both introspection surfaces need, read once."""

    run_dir: Path
    # lifecycle (.raptor-run.json)
    command: str = _TERMINAL_NONE
    status: str = _TERMINAL_NONE
    timestamp: str = ""
    end_timestamp: str | None = None
    duration_seconds: float | None = None
    error: str | None = None
    heartbeat_age_s: float | None = None
    # what the run left out (extra.execution_status and its reasons)
    completeness: str = ""
    missing: str = ""
    missing_steps: list[str] = field(default_factory=list)
    left_out: list[str] = field(default_factory=list)
    nothing_scanned: bool = False
    # spend
    spend_usd: float | None = None
    spend_note: str = ""
    max_cost_usd: float | None = None
    max_cost_verified: bool = False
    # telemetry counters
    llm_calls: int = 0
    llm_failed_attempts: int = 0
    llm_timeouts: int = 0
    breaker_trips: int = 0
    last_call_class: str | None = None
    last_call_ts: str | None = None
    # findings
    findings_total: int | None = None
    verified: list[dict[str, Any]] = field(default_factory=list)
    exploitable_unverified: list[dict[str, Any]] = field(
        default_factory=list)
    # suppressions
    suppressed_dropped: int = 0
    suppression_verdicts: dict[str, int] = field(default_factory=dict)
    # coverage
    coverage_percent: float | None = None
    # coverage scope: "run" — this run's scheduled queue (audit /
    # gap-audit runs; reviewed/total carry the split), or
    # "checklist" — the store view over the run's checklist. None
    # when no coverage layer produced a figure.
    coverage_scope: str | None = None
    coverage_reviewed: int | None = None
    coverage_total: int | None = None
    # unverified residue (audit runs): nonzero class → count, plus a
    # bounded per-item preview (function / file / title / status /
    # confidence). Raw target-derived values — renderers escape.
    residue_counts: dict[str, int] = field(default_factory=dict)
    residue_top: list[dict[str, Any]] = field(default_factory=list)
    residue_journal_unreadable: bool = False
    # target (sealed into .raptor-run.json at start_run)
    target_path: str | None = None
    # True only when the sealed target's authorship stamp verifies
    # for this run dir (core.run.resume_state_provenance): host-side
    # consumers that WALK the path (the fuzz census) require it;
    # display lanes may render the unverified value escaped.
    target_path_verified: bool = False
    # shipped fuzz harnesses on the target tree, engine → count
    # (packages.fuzzing.harness_census; read once at digest build,
    # terminal runs only). Empty when none found / census failed.
    fuzz_harness_counts: dict[str, int] = field(default_factory=dict)
    # True when the census hit a walk/sniff cap — counts partial.
    fuzz_harness_counts_partial: bool = False
    # operator hints (already operator-authored text or built here
    # from constants + paths)
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["run_dir"] = str(self.run_dir)
        return d


def _last_activity_age_s(run_dir: Path) -> float | None:
    """Seconds since the freshest mtime across the run dir and its
    immediate children (bounded readdir) — the run-liveness mtime
    convention. ``None`` when the dir cannot be statted."""
    try:
        latest = run_dir.stat().st_mtime
    except OSError:
        return None
    try:
        with os.scandir(run_dir) as it:
            for i, entry in enumerate(it):
                if i >= _HEARTBEAT_SCAN_CAP:
                    break
                try:
                    mtime = entry.stat(follow_symlinks=False).st_mtime
                except OSError:
                    continue
                latest = max(latest, mtime)
    except OSError:
        pass
    return max(0.0, time.time() - latest)


def _finite_number(value: Any) -> float | None:
    """Convert display metadata without discarding independent evidence."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _read_lifecycle(digest: RunDigest) -> None:
    from core.run.metadata import load_run_metadata
    meta = load_run_metadata(digest.run_dir)
    if not isinstance(meta, dict):
        return
    digest.command = str(meta.get("command") or _TERMINAL_NONE)
    digest.status = str(meta.get("status") or _TERMINAL_NONE)
    digest.timestamp = str(meta.get("timestamp") or "")
    end = meta.get("end_timestamp")
    digest.end_timestamp = str(end) if end else None
    digest.duration_seconds = _finite_number(meta.get("duration_seconds"))
    target = meta.get("target_path")
    if isinstance(target, str) and target:
        digest.target_path = target
        from core.run.resume_state_provenance import verified_target_path
        digest.target_path_verified = (
            verified_target_path(meta, digest.run_dir) is not None)
    extra = meta.get("extra")
    if isinstance(extra, dict):
        err = extra.get("error")
        if isinstance(err, str) and err:
            digest.error = err
        left_out = extra.get("left_out")
        if isinstance(left_out, list):
            digest.left_out = [text for text in left_out if isinstance(text, str)]
        digest.nothing_scanned = extra.get("nothing_scanned") is True
        if extra.get("execution_status") in ("partial", "prepared"):
            digest.completeness = extra["execution_status"]
            digest.missing = str(extra.get("missing_coverage") or "")
            steps = extra.get("next_steps")
            if isinstance(steps, list):
                digest.missing_steps = [step for step in steps if isinstance(step, str)]
        fc = extra.get("findings_count")
        if isinstance(fc, int) and not isinstance(fc, bool):
            digest.findings_total = fc
    if digest.status == "running":
        digest.heartbeat_age_s = _last_activity_age_s(digest.run_dir)


def _read_spend(digest: RunDigest) -> None:
    try:
        from core.audit.resume import (
            load_run_config,
            resolve_prior_spend,
        )
        booked, note = resolve_prior_spend(digest.run_dir)
        cfg = load_run_config(digest.run_dir) or {}
        cap = _finite_number(cfg.get("max_cost_usd"))
        if cap is not None and cap > 0:
            digest.max_cost_usd = cap
            # Same discipline as the resume reader: the pinned run
            # config lives in the child-writable run dir, so the cap
            # only renders as authoritative under its authorship
            # stamp. An unverified cap still displays — flagged — so
            # a rewritten huge cap cannot silently hide exhaustion
            # from the one surface an operator watches.
            from core.run.resume_state_provenance import verify_cost_cap
            digest.max_cost_verified = verify_cost_cap(
                cfg, digest.run_dir)
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: spend layer unreadable", exc_info=True)
        return
    if booked > 0:
        digest.spend_usd = booked
        digest.spend_note = note


def _telemetry_ts(value: Any) -> str | None:
    """Displayable timestamp from a telemetry record's ``ts``.

    The sink stamps ``ts`` as an epoch FLOAT (``time.time()``);
    resume markers and foreign rows may carry ISO strings. Numeric
    values render as ISO UTC; strings pass through; anything else is
    dropped.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        from datetime import datetime, timezone
        try:
            return datetime.fromtimestamp(
                float(value), tz=timezone.utc,
            ).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str) and value:
        return value
    return None


def _read_telemetry(digest: RunDigest) -> None:
    from core.llm.telemetry import TELEMETRY_FILENAME
    from core.run.resume import spend_value
    path = digest.run_dir / TELEMETRY_FILENAME
    if not path.is_file():
        return
    from core.json.jsonl import load_jsonl
    records = load_jsonl(path, max_total_bytes=_MAX_JSONL_BYTES)
    live_cost = 0.0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        event = rec.get("event")
        cost = spend_value(rec.get("cost_usd"))
        if cost is not None:
            live_cost += cost
        if event == "call":
            digest.llm_calls += 1
        elif event == "attempt_failed":
            digest.llm_failed_attempts += 1
            if rec.get("disposition") == "timeout":
                digest.llm_timeouts += 1
        elif event == "breaker_tripped":
            digest.breaker_trips += 1
            continue  # run_breaker is not a phase hint
        else:
            continue
        # Phase hint: the newest call-shaped record's class + ts,
        # updated together so the pair never mixes two records.
        cc = rec.get("call_class")
        if isinstance(cc, str) and cc:
            digest.last_call_class = cc
            digest.last_call_ts = _telemetry_ts(rec.get("ts"))
    # The telemetry sum is the ONLY spend source when no ledger was
    # ever reconciled (plain /agentic runs). On a RUNNING run it may
    # also run ahead of the last reconciliation — surface whichever
    # books more. On a terminal run an existing ledger is
    # authoritative (reconciliation corrects naive per-record
    # double-counting), so it is never overridden.
    if live_cost > 0 and (
        digest.spend_usd is None
        or (digest.status == "running" and live_cost > digest.spend_usd)
    ):
        digest.spend_usd = live_cost
        digest.spend_note = "live telemetry sum"


def _finding_line(finding: dict[str, Any]) -> dict[str, Any]:
    from core.project.findings_utils import finding_file, get_finding_id
    line = finding.get("line")
    if not isinstance(line, int) or isinstance(line, bool):
        line = None
    return {
        "finding_id": get_finding_id(finding) or "",
        "file": finding_file(finding),
        "line": line,
        "vuln_type": str(finding.get("vuln_type")
                         or finding.get("rule_id")
                         or finding.get("check_id") or ""),
    }


def _is_exploitable(finding: dict[str, Any]) -> bool:
    # The repo's verdict vocabulary — imported, never copied (the
    # digest must classify exactly like the project report/correlate
    # views, or a status they show as confirmed reads here as an
    # all-clear).
    from core.project.correlate import (
        NEGATIVE_VERDICTS,
        POSITIVE_VERDICTS,
    )
    from core.run.finding_status import read_verdict

    # A post-validation ruling slot is authoritative when present.
    # Negative-set INVERSION, not positive-set membership: the
    # confirm-direction vocabulary grows (confirmed_unverified,
    # likely_exploitable, ...) and a new positive status missed here
    # would render as a false all-clear — the worst failure
    # direction for an end-of-run digest. Anything not explicitly
    # ruled out stays in the operator's face.
    for slot in (
        finding.get("final_status"),
        (finding.get("ruling") or {}).get("status")
        if isinstance(finding.get("ruling"), dict) else None,
    ):
        if isinstance(slot, str) and slot:
            return slot not in NEGATIVE_VERDICTS
    if read_verdict(finding, "is_exploitable") is True:
        return True
    analysis = finding.get("analysis")
    if isinstance(analysis, dict) and \
            read_verdict(analysis, "is_exploitable") is True:
        return True
    # The plain ``status`` key doubles as a LIFECYCLE enum on
    # orchestrated records (analysed / skipped / error), so only a
    # recognised POSITIVE verdict word counts here — inversion would
    # read every analysed record as exploitable.
    status = finding.get("status")
    return isinstance(status, str) and status in POSITIVE_VERDICTS


def _agent_verdict(row: Any) -> Any:
    """The analysis agent's record with its FINAL verdict in the common field.

    ``exploitable`` already holds what a later validation decided;
    ``analysis`` keeps the first answer. Without an analysis (prep-only)
    ``exploitable`` is only a default, not a verdict.
    """
    if not isinstance(row, dict) or not isinstance(row.get("analysis"), dict) \
            or not isinstance(row.get("exploitable"), bool):
        return row
    return {**row, "is_exploitable": row["exploitable"], "analysis": None}


def _has_verdict(finding: dict[str, Any]) -> bool:
    """Whether the record says anything about the finding's outcome."""
    from core.project.correlate import NEGATIVE_VERDICTS, POSITIVE_VERDICTS
    from core.run.finding_status import read_verdict

    ruling = finding.get("ruling")
    analysis = finding.get("analysis")
    return bool(
        finding.get("final_status")
        or (isinstance(ruling, dict) and ruling.get("status"))
        or finding.get("status") in (*POSITIVE_VERDICTS, *NEGATIVE_VERDICTS)
        or any(read_verdict(record, key) is not None
               for record in (finding, analysis)
               for key in ("is_exploitable", "is_true_positive")))


def _collect_findings(run_dir: Path) -> list[dict[str, Any]]:
    """Per-finding records across the run-type shapes, merged by id.

    Source order builds precedence: raw findings files first, then
    the per-finding results of an /agentic run (it has NO top-level
    findings.json — its verdicts live in orchestrated_report.json, or
    with --sequential in the analysis agent's own report), then the
    /validate outcome records (post-validation status overrides an
    earlier exploitable claim — a ruled-out finding must not resurface
    in the digest). Later sources REPLACE earlier records with the same
    id, except that a record without a verdict never replaces one that
    has a verdict: /agentic itself writes validation/findings.json
    before the analysis. Id-less records ride along unmerged.
    """
    from core.project.findings_utils import (
        MAX_FINDINGS_JSON_BYTES,
        get_finding_id,
        load_findings_from_dir,
    )
    by_id: dict[str, dict[str, Any]] = {}
    idless: list[dict[str, Any]] = []

    def _fold(records: list[Any]) -> None:
        for f in records:
            if not isinstance(f, dict):
                continue
            fid = get_finding_id(f)
            if isinstance(fid, str) and fid:
                known = by_id.get(fid)
                if known is None or _has_verdict(f) or not _has_verdict(known):
                    by_id[fid] = f
            else:
                idless.append(f)

    try:
        _fold(load_findings_from_dir(run_dir))
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: findings files unreadable", exc_info=True)
    from core.json import load_json
    for rel in (_AGENT_REPORT, "orchestrated_report.json",
                "validation/findings.json"):
        path = run_dir / rel
        if not path.is_file():
            continue
        data = load_json(path, max_bytes=MAX_FINDINGS_JSON_BYTES)
        if isinstance(data, list):
            _fold(data)
        elif isinstance(data, dict):
            for key in ("findings", "results"):
                rows = data.get(key)
                if isinstance(rows, list):
                    _fold([_agent_verdict(row) for row in rows]
                          if rel == _AGENT_REPORT else rows)
                    break
    return list(by_id.values()) + idless


def _read_findings(digest: RunDigest) -> None:
    findings = _collect_findings(digest.run_dir)
    if findings and digest.findings_total is None:
        digest.findings_total = len(findings)

    verified_ids: set[str] = set()
    verified_files: set[str] = set()
    try:
        from core.labeled_attempts.view import collect_outcomes
        for outcome in collect_outcomes(digest.run_dir):
            if getattr(outcome, "status", "") != "verified":
                continue
            fid = str(getattr(outcome, "finding_id", "") or "")
            vfile = str(getattr(outcome, "file", "") or "")
            if fid:
                verified_ids.add(fid)
            elif vfile:
                # Id-less outcome: fall back to file-level dedup so
                # the same defect never counts under BOTH headings.
                verified_files.add(vfile)
            digest.verified.append({
                "finding_id": fid,
                "oracle": str(getattr(outcome, "oracle", "") or ""),
                "cwe_id": str(getattr(outcome, "cwe_id", "") or ""),
                "file": vfile,
            })
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: outcomes layer unreadable", exc_info=True)

    for f in findings:
        if not isinstance(f, dict) or not _is_exploitable(f):
            continue
        row = _finding_line(f)
        if row["finding_id"] and row["finding_id"] in verified_ids:
            continue
        if not row["finding_id"] and row["file"] in verified_files:
            continue
        digest.exploitable_unverified.append(row)


def _read_suppressions(digest: RunDigest) -> None:
    path = digest.run_dir / "suppressions.jsonl"
    if not path.is_file():
        return
    from core.json.jsonl import load_jsonl
    for rec in load_jsonl(path, max_total_bytes=_MAX_JSONL_BYTES):
        if not isinstance(rec, dict):
            continue
        verdict = str(rec.get("verdict") or "unknown")
        # dropped defaults True for legacy records (the writer's
        # documented back-compat).
        if bool(rec.get("dropped", True)):
            digest.suppressed_dropped += 1
            digest.suppression_verdicts[verdict] = (
                digest.suppression_verdicts.get(verdict, 0) + 1)


def _read_coverage(digest: RunDigest) -> None:
    # Run-scope first — the honest figure for runs driven by a
    # scheduled gap queue. The store view below was structurally
    # wrong for them twice over: (1) it is built with
    # ``store_path=<run>/coverage.json``, so the store's project-dir
    # derivation lands on the RUN dir and the project journal index
    # is never found; (2) the store is line-interval based, so
    # line-less (binary) checklist items can never earn credit. A
    # residual-queue gap audit that reviewed 4 of its 6 queued
    # functions rendered "Coverage: 0.0% of reviewable units" over
    # the full 3950-item checklist. The run's own queue versus its
    # own journal is the denominator that matches what the run set
    # out to do.
    try:
        from core.audit.report import run_scope_coverage
        scope = run_scope_coverage(digest.run_dir)
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: run-scope coverage unreadable",
                     exc_info=True)
        scope = None
    if scope is not None:
        reviewed, total = scope
        digest.coverage_scope = "run"
        digest.coverage_reviewed = reviewed
        digest.coverage_total = total
        digest.coverage_percent = 100.0 * reviewed / total
        return
    try:
        from core.coverage.store_summary import (
            coverage_view,
            store_llm_coverage_percent,
        )
        from core.inventory import read_checklist
        run = digest.run_dir
        view = coverage_view(
            [run],
            read_checklist(run) or None,
            run / "coverage.json",
            annotations_base=run / "annotations",
        )
        if view and view.get("llm_reviewable"):
            digest.coverage_percent = store_llm_coverage_percent(view)
            digest.coverage_scope = "checklist"
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: coverage layer unreadable", exc_info=True)


def _read_residue(digest: RunDigest) -> None:
    """Unverified residue for audit-family runs.

    The digest's findings sections read verified / exploitable
    outcomes; a run whose only output is residue (suspicious journal
    rows, low-confidence graded items, errored reviews) used to
    render a bare all-clear line. The counts come from the report
    module's own residue derivation (same sources as the report's
    ``unverified_residue`` block — never a parallel count), the
    per-item preview from the graded export with a journal fallback.
    Artifact-driven: non-audit runs simply have none of the source
    files and stay empty.
    """
    try:
        from core.audit.report import (
            load_unverified_residue,
            residue_top_items,
        )
        residue = load_unverified_residue(digest.run_dir)
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: residue layer unreadable", exc_info=True)
        return
    counts: dict[str, int] = {}
    for key, rec in residue.items():
        if not isinstance(rec, dict):
            continue
        count = rec.get("count")
        if isinstance(count, int) and not isinstance(count, bool) \
                and count > 0:
            counts[str(key)] = count
    if not counts:
        # Zero counts are ambiguous: a clean run AND a present but
        # wholly-undecodable journal both land here. The second must
        # never render as a bare all-clear — the run's evidence was
        # unreadable, not clean. (Any parsable row feeds the counts,
        # so partial corruption stays on the residue path above.)
        try:
            from core.audit.report import journal_present_but_unparsed
            digest.residue_journal_unreadable = \
                journal_present_but_unparsed(digest.run_dir)
        except Exception:  # noqa: BLE001 — layer readers degrade to absent
            logger.debug("digest: journal-parse probe failed",
                         exc_info=True)
        return
    digest.residue_counts = counts
    try:
        digest.residue_top = residue_top_items(digest.run_dir,
                                               limit=_MAX_LISTED)
    except Exception:  # noqa: BLE001 — preview is best-effort, counts still render
        logger.debug("digest: residue preview unreadable", exc_info=True)


def _read_fuzz_census(digest: RunDigest) -> None:
    """Shipped fuzz harnesses on the run's target — one bounded,
    read-only census at digest build.

    Terminal runs only: ``raptor-run-status`` polls this reader on
    LIVE runs, and the census (cheap as it is) must never become a
    per-poll tree scan or a mid-pipeline stage. The target path is
    the one sealed into ``.raptor-run.json`` at start_run — walked
    ONLY when its authorship stamp verifies (the marker is in the
    sandbox write grant; a rewritten path must not steer a host-side
    tree walk). The census only ever READS the tree, and the digest
    line renders counts + engine-name constants — never
    target-derived names.
    """
    if digest.status == "running":
        return
    if not digest.target_path or not digest.target_path_verified:
        return
    target = Path(digest.target_path)
    if not target.is_dir():
        return
    try:
        from packages.fuzzing.harness_census import census_fuzz_harnesses
        census = census_fuzz_harnesses(target)
    except Exception:  # noqa: BLE001 — census failure never degrades the digest
        logger.debug("digest: fuzz census unreadable", exc_info=True)
        return
    digest.fuzz_harness_counts = {
        e.engine: e.count for e in census.engines
    }
    digest.fuzz_harness_counts_partial = bool(census.truncated)


def _read_next_steps(digest: RunDigest) -> None:
    try:
        from core.audit.resume import pipeline_tail_hint
        hint = pipeline_tail_hint(
            digest.run_dir, digest.findings_total or 0)
        if hint:
            digest.next_steps.append(hint)
    except Exception:  # noqa: BLE001 — layer readers degrade to absent
        logger.debug("digest: tail-hint layer unreadable", exc_info=True)
    if digest.exploitable_unverified:
        findings_path = digest.run_dir / "findings.json"
        if findings_path.is_file():
            digest.next_steps.append(
                f"Validate the {len(digest.exploitable_unverified)} "
                f"exploitable-unverified finding(s): /validate "
                f"<target> --findings {findings_path}"
            )
    if digest.suppressed_dropped:
        digest.next_steps.append(
            "Review suppressed findings: jq -c . "
            f"{digest.run_dir / 'suppressions.jsonl'} — overturn one "
            "with: raptor-review verdict <finding-id> tp"
        )


def read_run_digest(run_dir: Path) -> RunDigest:
    """Read every digest layer from ``run_dir``. Never raises — each
    layer degrades to its absent default independently."""
    digest = RunDigest(run_dir=Path(run_dir))
    for layer in (_read_lifecycle, _read_spend, _read_telemetry,
                  _read_findings, _read_suppressions, _read_coverage,
                  _read_residue, _read_fuzz_census, _read_next_steps):
        try:
            layer(digest)
        except Exception:  # noqa: BLE001 — one broken layer must not hide the rest
            logger.debug("digest: %s failed", layer.__name__,
                         exc_info=True)
    return digest


# ── Rendering ────────────────────────────────────────────────────────
#
# Escape-at-render: every run-artifact string (status, error text,
# call classes, finding paths / ids / types, hint text) is rendered
# through sanitise_for_terminal before joining terminal output.

def _line(value: Any, max_len: int = 160) -> str:
    """One sanitised terminal-safe line for a run-artifact value."""
    text = " ".join(str(value if value is not None else "").split())
    return sanitise_for_terminal(text, max_len=max_len)


def _title(status: str) -> str:
    """snake_case status → Title Case for human output."""
    return " ".join(w.capitalize() for w in str(status).split("_")) \
        or _TERMINAL_NONE.capitalize()


def _status_text(digest: RunDigest) -> str:
    """The run status; "Completed" alone is only for a run without gaps."""
    text = _title(digest.status)
    if digest.status == "completed" and digest.nothing_scanned:
        return "Nothing was scanned"
    if digest.status == "completed" and digest.completeness == "partial":
        return f"{text} (partial)"
    if digest.status == "completed" and digest.completeness == "prepared":
        return f"{text} (findings not analysed yet)"
    return text


def _coverage_text(digest: RunDigest) -> str | None:
    """The coverage statement both renderers print (single seam).

    Run-scope figures state their denominator explicitly — "N of M
    queued unit(s) reviewed this run" — so a residual-queue audit is
    measured against its own queue, never against a checklist-wide
    percentage it was not asked to cover.
    """
    if digest.coverage_percent is None:
        return None
    if digest.coverage_scope == "run" and digest.coverage_total:
        return (f"{digest.coverage_reviewed} of {digest.coverage_total}"
                f" queued unit(s) reviewed this run "
                f"({digest.coverage_percent:.1f}%)")
    return f"{digest.coverage_percent:.1f}% of reviewable units"


def _residue_label(key: str) -> str:
    """Operator-facing label for a residue class key — the report
    module's label table, so both surfaces speak the same names."""
    try:
        from core.audit.report import RESIDUE_LABELS
        return str(RESIDUE_LABELS.get(key, key))
    except Exception:  # noqa: BLE001 — label lookup never breaks a render
        return str(key)


def _age(seconds: float | None) -> str:
    if seconds is None:
        return _TERMINAL_NONE
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s // 3600}h{(s % 3600) // 60:02d}m"


def render_run_status(digest: RunDigest) -> str:
    """The live-introspection view (``raptor-run-status``)."""
    lines: list[str] = []
    lines.append(f"Run:       {_line(digest.run_dir, max_len=200)}")
    lines.append(f"Command:   {_line(digest.command, max_len=60)}")
    status_line = f"Status:    {_line(_status_text(digest), max_len=60)}"
    if digest.status == "running":
        status_line += f"  (heartbeat {_age(digest.heartbeat_age_s)} ago)"
    elif digest.duration_seconds is not None:
        status_line += f"  ({_age(digest.duration_seconds)})"
    lines.append(status_line)
    if digest.error:
        lines.append(f"Error:     {_line(digest.error, max_len=300)}")
    if digest.missing:
        lines.append(f"Missing:   {_line(digest.missing, max_len=600)}")
    lines.extend(f"Left out:  {_line(text, max_len=400)}" for text in digest.left_out[:_MAX_LISTED])

    if digest.spend_usd is not None:
        spend = f"Spend:     ${digest.spend_usd:.2f}"
        if digest.max_cost_usd:
            pct = 100.0 * digest.spend_usd / digest.max_cost_usd
            spend += f" of ${digest.max_cost_usd:.2f} cap ({pct:.0f}%)"
            if not digest.max_cost_verified:
                spend += " (cap unverified)"
        if digest.spend_note:
            spend += f"  [{_line(digest.spend_note, max_len=80)}]"
        lines.append(spend)
    elif digest.max_cost_usd:
        cap_line = (f"Spend:     none booked of "
                    f"${digest.max_cost_usd:.2f} cap")
        if not digest.max_cost_verified:
            cap_line += " (cap unverified)"
        lines.append(cap_line)

    if digest.llm_calls or digest.llm_failed_attempts \
            or digest.breaker_trips:
        llm = (f"LLM:       {digest.llm_calls} call(s), "
               f"{digest.llm_failed_attempts} failed attempt(s)")
        if digest.llm_timeouts:
            llm += f" ({digest.llm_timeouts} timeout(s))"
        if digest.breaker_trips:
            llm += f", {digest.breaker_trips} breaker trip(s)"
        lines.append(llm)
        if digest.last_call_class:
            last = (f"Last call: {_line(digest.last_call_class, max_len=60)}")
            if digest.last_call_ts:
                last += f" at {_line(digest.last_call_ts, max_len=40)}"
            lines.append(last)

    if digest.findings_total is not None:
        counts = f"Findings:  {digest.findings_total}"
        if digest.verified:
            counts += f", {len(digest.verified)} verified"
        if digest.exploitable_unverified:
            counts += (f", {len(digest.exploitable_unverified)} "
                       "exploitable-unverified")
        lines.append(counts)
    if digest.suppressed_dropped:
        lines.append(f"Suppressed: {digest.suppressed_dropped} "
                     "finding(s) pre-LLM")
    coverage = _coverage_text(digest)
    if coverage is not None:
        lines.append(f"Coverage:  {coverage}")
    return "\n".join(lines)


def render_run_digest(digest: RunDigest) -> str:
    """The ranked end-of-run "what matters" summary."""
    lines: list[str] = []
    header = (f"What matters — {_line(digest.command, max_len=60)} run, "
              f"{_line(_status_text(digest), max_len=60)}")
    if digest.spend_usd is not None:
        header += f", ${digest.spend_usd:.2f}"
    lines.append(header)

    if digest.missing:
        lines.append("")
        lines.append(("  Not complete: " if digest.completeness == "partial" else "  Still to do: ")
                     + _line(digest.missing, max_len=1000))
        lines.extend(f"    What to do: {_line(step, max_len=400)}"
                     for step in digest.missing_steps[:_MAX_LISTED])
    if digest.left_out:
        lines.append("")
        lines.extend(f"  Left out: {_line(text, max_len=400)}" for text in digest.left_out[:_MAX_LISTED])

    if digest.verified:
        lines.append("")
        lines.append(f"  Verified ({len(digest.verified)}):")
        for v in digest.verified[:_MAX_LISTED]:
            lines.append(
                f"    ✓ {_line(v.get('finding_id'), max_len=60)}  "
                f"{_line(v.get('file'), max_len=90)}  "
                f"[{_line(v.get('oracle'), max_len=30)}"
                + (f", {_line(v.get('cwe_id'), max_len=20)}"
                   if v.get("cwe_id") else "") + "]")
        if len(digest.verified) > _MAX_LISTED:
            lines.append(f"    … {len(digest.verified) - _MAX_LISTED} "
                         "more")

    if digest.exploitable_unverified:
        lines.append("")
        lines.append(f"  Exploitable, unverified "
                     f"({len(digest.exploitable_unverified)}):")
        for row in digest.exploitable_unverified[:_MAX_LISTED]:
            loc = _line(row.get("file"), max_len=90)
            if row.get("line"):
                loc += f":{row['line']}"
            lines.append(
                f"    ⚠️ {_line(row.get('finding_id'), max_len=60)}  {loc}"
                + (f"  {_line(display_rule_id(row['vuln_type'], 60), max_len=80)}"
                   if row.get("vuln_type") else ""))
        if len(digest.exploitable_unverified) > _MAX_LISTED:
            lines.append(
                f"    … {len(digest.exploitable_unverified) - _MAX_LISTED}"
                " more")

    if not digest.verified and not digest.exploitable_unverified:
        lines.append("")
        if digest.residue_counts:
            # Never imply all-clear while residue exists — the
            # qualified line hands off to the residue section below.
            lines.append("  No verified or exploitable-unverified "
                         "findings — but unverified residue remains.")
        elif digest.residue_journal_unreadable:
            # A present but wholly-undecodable review journal parsed
            # to zero entries: the run's evidence was unreadable, not
            # clean — same never-imply-all-clear contract as residue.
            lines.append("  No verified or exploitable-unverified "
                         "findings — but the review journal is "
                         "present and unreadable (cannot confirm "
                         "all-clear).")
        elif digest.missing:
            lines.append("  No verified or exploitable-unverified "
                         "findings so far — the run is not complete, "
                         "so this does not mean clean code.")
        else:
            lines.append("  No verified or exploitable-unverified "
                         "findings.")

    if digest.residue_counts:
        # Ranks below real findings, above silence: everything the
        # run examined but could not fully verify, with a bounded
        # per-item preview and the query surface for the rest.
        lines.append("")
        parts = ", ".join(
            f"{count} {_residue_label(key)}"
            for key, count in digest.residue_counts.items())
        lines.append("  Unverified residue — examined, not fully "
                     f"verified (not all-clear): {_line(parts, max_len=300)}")
        for item in digest.residue_top[:_MAX_LISTED]:
            entry = "    - " + _line(
                item.get("function") or item.get("file"), max_len=60)
            title = _line(item.get("title"), max_len=100)
            if title:
                entry += f"  {title}"
            tag_bits = [str(b) for b in (item.get("status"),
                                         item.get("confidence")) if b]
            if tag_bits:
                entry += f"  [{_line(', '.join(tag_bits), max_len=40)}]"
            lines.append(entry)
        lines.append("    Browse: raptor-review findings --out "
                     f"{_line(digest.run_dir, max_len=200)}")

    if digest.suppressed_dropped:
        lines.append("")
        parts = ", ".join(
            f"{count} {_line(verdict, max_len=50)}"
            for verdict, count in sorted(
                digest.suppression_verdicts.items(),
                key=lambda kv: -kv[1])[:6])
        lines.append(f"  Suppressed pre-LLM: {digest.suppressed_dropped}"
                     f" ({parts})")

    coverage = _coverage_text(digest)
    if coverage is not None:
        lines.append("")
        lines.append(f"  Coverage: {coverage}")

    if digest.fuzz_harness_counts:
        # ONE opportunistic line — engine names are census constants
        # and counts are ints, but the pair rides through a digest
        # dataclass consumers may rebuild from JSON, so the joined
        # text goes through the same escape-at-render seam as every
        # other digest string.
        total = sum(digest.fuzz_harness_counts.values())
        parts = ", ".join(
            f"{count} {engine}"
            for engine, count in digest.fuzz_harness_counts.items())
        partial = (" (counts partial)"
                   if digest.fuzz_harness_counts_partial else "")
        lines.append("")
        lines.append(
            f"  Target ships {total} fuzz harness"
            f"{'es' if total != 1 else ''}{partial}: "
            f"{_line(parts, max_len=200)} — /fuzz can drive them")

    if digest.next_steps:
        lines.append("")
        lines.append("  Next steps:")
        for step in digest.next_steps:
            # Multi-line hints (pipeline_tail_hint) keep their line
            # structure; each LINE is sanitised individually.
            for i, part in enumerate(str(step).splitlines() or [""]):
                prefix = "    - " if i == 0 else "      "
                lines.append(prefix + _line(part, max_len=500))
    return "\n".join(lines)


__all__ = [
    "RunDigest",
    "read_run_digest",
    "render_run_digest",
    "render_run_status",
]
