"""Same-run resume for /audit — ``raptor-audit resume``.

An audit killed by an external supervisor (harness background-shell
cap, SIGTERM, OOM) leaves coherent artifacts: the review journal holds
every completed verdict, ``cost-breakdown.json`` holds the reconciled
spend ledger, and ``checklist.json`` pins the original scope. This
module provides the audit-specific legs that let a later invocation
re-enter that run AS THE SAME RUN:

* ``audit-run-config.json`` — the run's resolved options, persisted at
  ``raptor-audit run`` start so resume recomputes the remaining work
  against the ORIGINAL checklist/scope/pins/budget, not fresh flags;
* eligibility — refuse to resume a completed run (its results are
  final; new work belongs in a new run where cross-run verdict reuse
  imports the priors at $0) or a run whose worker is still alive;
* the staleness gate — compare the journal's recorded per-function
  ``source_hash`` values against the target tree NOW (same hash checks
  as the cross-run fold, ``core.staleness.hash_spans``); any drift
  refuses the resume unless ``--allow-drift``, which instead
  resurfaces each drifted function for a real re-review, loudly;
* the budget math — remaining budget = original cap minus booked
  spend, where the reconciled ledger (``cost-breakdown.json``
  ``totals.total_spend_usd``) is authoritative;
* resume-marker rows — appended to the run's audit log and LLM
  telemetry JSONL so both ledgers record the segment boundary.

The pipeline-agnostic mechanics (config pinning, eligibility, the
span-hash drift compare, spend-evidence clamping, the incremental
spend floor, the budget math) live in :mod:`core.run.resume`; this
module binds them to the audit's journal, ledger, and artifacts.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.json.jsonl import append_jsonl
from core.json.utils import load_json
from core.run.resume import (  # noqa: F401 — re-exported audit surface
    _MAX_SPEND_EVIDENCE_USD,
    EXHAUSTED_BUDGET_EPSILON_USD,
    SPEND_FLOOR_FILENAME,
    SpanDriftRecord,
    max_of_evidence,
    persist_spend_floor,
    remaining_budget_usd,
    spans_drift,
    spend_floor_trusted,
    spend_floor_usd,
    spend_value,
)
from core.run.resume import load_run_config as _load_run_config
from core.run.resume import (
    resume_ineligibility as _resume_ineligibility,
)
from core.run.resume import save_run_config as _save_run_config

logger = logging.getLogger(__name__)

RUN_CONFIG_FILENAME = "audit-run-config.json"

#: The review loop stops when less than this is left (the client's own probe).
RESUME_MINIMUM_USD = 0.10

# Byte budget for loading audit resume evidence (run config, prior
# ledger, pipeline-tail marker). Real payloads are a few KiB; 8 MiB is
# generous headroom while keeping a planted oversize file unread.
_RUN_CONFIG_MAX_BYTES = 8 * 1024 * 1024

#: Staged by a launcher that owns this run's validation at the
#: pipeline level (the /agentic --gap-audit post-pass runs the audit
#: with --no-validate and validates the findings itself). When the
#: audit is interrupted and later resumed, that parent pipeline has
#: long since completed — the marker lets resume tell the operator
#: which tail steps nobody will run automatically.
PIPELINE_TAIL_FILENAME = "pipeline-tail.json"


# ── Run-config persistence ───────────────────────────────────────────

def save_run_config(out_dir: Path, config: dict[str, Any]) -> Path:
    """Atomically persist the run's resolved options.

    Written once at ``raptor-audit run`` start (segment 1). Resume
    reads it back so segment N runs under the ORIGINAL configuration;
    it never re-derives options from fresh CLI flags.
    """
    return _save_run_config(out_dir, config, filename=RUN_CONFIG_FILENAME)


def require_resume_key() -> None:
    """Load the key that signs resume settings, or raise with the remedy.

    To be called before anything launches a sandboxed child: a key that is
    first needed after a launch is refused.
    """
    from core.run import resume_state_provenance as provenance

    reason = "it is missing, unreadable or not private"
    try:
        usable = provenance.key_usable()
    except Exception as error:  # noqa: BLE001 — the key guard's refusals included
        usable, reason = False, str(error) or type(error).__name__
    if not usable:
        from core.security.private_folder import open_key_folder
        folder = open_key_folder(provenance._key_path())
        if folder:
            raise RuntimeError("cannot use the key that signs resume settings: "
                               f"{folder}, then start RAPTOR again")
        raise RuntimeError(
            f"cannot use the key that signs resume settings, {provenance._key_path()}: "
            f"{reason} (it needs mode 600 in a private folder; if another RAPTOR "
            "process was using it, run the audit again)")


def prepare_run_for_resume(out_dir: Path, config: dict[str, Any]) -> None:
    """Sign and write what ``raptor-audit resume`` needs, or raise.

    Called once, before the audit starts any work. The signature covers the
    cost cap (``None`` included): resume treats it as the whole-run budget and
    clamps a value that does not verify. The $0 spend floor lets a later resume
    tell "no spend yet" from "spend evidence destroyed". Both are read back
    and verified, because the writers persist unsigned when they have no key.
    An earlier run's settings are not replaced when its floor is refused.
    """
    from core.run import resume_state_provenance as provenance

    require_resume_key()
    floor = Path(out_dir) / SPEND_FLOOR_FILENAME
    unsigned = (
        f"{floor} was not signed for this folder (continue the earlier audit with "
        f"`raptor-audit resume {out_dir}`, or run the audit again with a new output folder)")
    if (floor.exists() or floor.is_symlink()) and not spend_floor_trusted(out_dir):
        raise RuntimeError(unsigned)
    provenance.stamp_cost_cap(config, out_dir)
    provenance.stamp_codeql_dbs(config, out_dir)
    try:
        path = save_run_config(out_dir, config)
        persist_spend_floor(out_dir, 0.0, segment=1)
    except OSError as error:
        raise RuntimeError(
            f"cannot write the resume settings in {out_dir}: {error} (make the "
            "folder writable, check free space, and run the audit again)") from error
    if not provenance.verify_cost_cap(load_run_config(out_dir) or {}, out_dir):
        raise RuntimeError(f"{path} does not verify after writing (run the audit again)")
    if not spend_floor_trusted(out_dir):
        raise RuntimeError(unsigned)

    # A resume refuses a run without accounting records, because they may have
    # been destroyed. So they begin here, and not only with the first model call.
    from core.run.metadata import RUN_METADATA_FILE

    from .attempt_reservations import AttemptReservations
    if (Path(out_dir) / RUN_METADATA_FILE).is_file():
        gap = AttemptReservations(out_dir, resume=False).gap
        if gap:
            raise RuntimeError(
                f"cannot begin the accounting records in {out_dir}: {gap} "
                "(run the audit again with a new output folder)")
        # A second signed copy, for a settings file that is altered or damaged later.
        from core.coverage import journal_mac

        from .record import append_audit_log
        append_audit_log(out_dir, {
            "action": SPENDING_LIMIT_ACTION, "max_cost_usd": config.get("max_cost_usd"),
            "run_binding": journal_mac.audit_log_run_binding(out_dir)})


#: The signed row with the spending limit that the audit was started with.
SPENDING_LIMIT_ACTION = "audit_spending_limit"


def signed_original_limit(out_dir: Path) -> float | None:
    """The limit the audit was started with, from the audit log; infinite for no limit.

    ``None`` if there is no signed row, as in audits from before it existed. A
    ``--max-cost`` on a resume is not in it. The lowest counts if there are two.
    """
    from core.coverage import journal_mac

    from .record import load_verified_audit_log
    here = journal_mac.audit_log_run_binding(Path(out_dir))
    # 0 is the operator's "no limit", as on the command line.
    return min((spend_value(row["max_cost_usd"]) or math.inf
                for row in load_verified_audit_log(Path(out_dir))
                if row.get("action") == SPENDING_LIMIT_ACTION and row.get("run_binding") == here
                and "max_cost_usd" in row), default=None)


CALL_LIMIT_ACTION = "audit_model_call_limit"


def _original_call_limit(out_dir: Path) -> int:
    limit = (load_run_config(out_dir) or {}).get("unit_model_call_limit", 6)
    return limit if type(limit) is int and limit > 0 else 1


def record_raised_call_limit(out_dir: Path, segment: int, limit: int) -> None:
    """Sign that this segment allows more model calls for a function than the audit did."""
    from core.coverage import journal_mac

    from .record import append_audit_log
    if limit > _original_call_limit(out_dir):
        append_audit_log(out_dir, {
            "action": CALL_LIMIT_ACTION, "run_binding": journal_mac.audit_log_run_binding(out_dir),
            "segment": segment, "unit_model_call_limit": limit})


def highest_call_limit(out_dir: Path) -> int:
    """The most model calls that a function was allowed in any segment so far."""
    from core.coverage import journal_mac

    from .record import load_verified_audit_log
    here = journal_mac.audit_log_run_binding(Path(out_dir))
    return max([_original_call_limit(out_dir)] + [
        row["unit_model_call_limit"] for row in load_verified_audit_log(Path(out_dir))
        if row.get("action") == CALL_LIMIT_ACTION and row.get("run_binding") == here
        and type(row.get("unit_model_call_limit")) is int])


def next_call_limit(out_dir: Path) -> int:
    """A limit that gives each function as many new calls as the audit first allowed."""
    return highest_call_limit(out_dir) + _original_call_limit(out_dir)


def load_run_config(out_dir: Path) -> dict[str, Any] | None:
    """Load ``audit-run-config.json``, or ``None`` when absent/corrupt.

    Bounded load (see :func:`core.run.resume.load_run_config`): an
    oversize or unreadable config degrades to ``None`` like a corrupt
    one. ``_RUN_CONFIG_MAX_BYTES`` is read at call time so tests can
    tighten the budget.
    """
    config = _load_run_config(
        out_dir, filename=RUN_CONFIG_FILENAME,
        max_bytes=_RUN_CONFIG_MAX_BYTES,
    )
    return config if config is not None else _load_run_config_without_limit(out_dir)


def _load_run_config_without_limit(out_dir: Path) -> dict[str, Any] | None:
    """Settings whose spending limit alone is no valid JSON number (``NaN``).

    The limit stays unusable: the resume command replaces it by its own rule.
    """
    path = Path(out_dir) / RUN_CONFIG_FILENAME
    try:
        config = load_json(path, strict=True, max_bytes=_RUN_CONFIG_MAX_BYTES, allow_non_finite=True)
        if config is None:
            return None
        json.dumps({**config, "max_cost_usd": None}, allow_nan=False)
    except (OSError, ValueError, TypeError, RecursionError):
        return None
    return config


_DELTA_NAME = re.compile(r"(\.knowledge-resume-[0-9a-f]+\.delta\.)([0-9]{6})\.jsonl")


def set_aside_cut_off_rows(out_dir: Path) -> list[str]:
    """Move a last row whose write was cut off into ``<name>.cut-off``.

    To be called by the owner of the run lock. A row is written with its line
    end, and its writer goes on only afterwards: nothing was done yet on the
    word of a row without one. Only the end of the newest file of a trail can
    be such a row; everything else is left for the strict readers to refuse.
    Returns the names of the files that lost a row.
    """
    from core.coverage.journal import _MAX_JOURNAL_LINE_BYTES, journal_shard_paths

    from .record import _AUDIT_LOG_MAX_LINE_BYTES, audit_log_paths
    longest = max(_AUDIT_LOG_MAX_LINE_BYTES, _MAX_JOURNAL_LINE_BYTES)
    out_dir = Path(out_dir)
    newest: dict[str, str] = {}
    for name in sorted(os.listdir(out_dir)):
        match = _DELTA_NAME.fullmatch(name)
        if match:
            newest[match[1]] = name
    changed = []
    # A review row too: the next one would be glued to it, and a finished review lost.
    for path in [audit_log_paths(out_dir)[-1], journal_shard_paths(out_dir)[-1],
                 *(out_dir / name for name in newest.values())]:
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            continue  # Missing or not usable: the readers decide.
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                continue
            start = max(0, info.st_size - longest)
            tail = os.pread(fd, info.st_size - start, start)
            cut_off = tail[tail.rfind(b"\n") + 1:]
            if not cut_off or start and len(cut_off) == len(tail):
                continue
            aside = os.open(path.with_name(path.name + ".cut-off"),
                            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                            0o600)
            try:
                if os.write(aside, cut_off + b"\n") != len(cut_off) + 1:
                    raise OSError(f"{path.name}: the cut-off row could not be kept")
                os.fsync(aside)
            finally:
                os.close(aside)
            os.ftruncate(fd, info.st_size - len(cut_off))
            os.fsync(fd)
            changed.append(path.name)
        finally:
            os.close(fd)
    return changed


#: The signed row that names the RAPTOR files a segment uses.
RAPTOR_VERSION_ACTION = "audit_raptor_version"


def progress_not_checkable(out_dir: Path) -> str:
    """Why this version cannot check the progress journal, or ``""``.

    ``"key"``: no row of the audit log verifies, so the signing key is missing
    or another one. ``"version"``: no signed row names the RAPTOR files. An
    older RAPTOR did not write one; its journal is bound to one digest of
    settings, target and those files, and cannot be continued by another
    version. Changes nothing in the run folder.
    """
    from core.coverage import journal_mac

    from .record import load_audit_log_disclosed, load_verified_audit_log
    out_dir = Path(out_dir)
    if not any(_DELTA_NAME.fullmatch(name) and (out_dir / name).stat().st_size
               for name in os.listdir(out_dir)):
        return ""
    here, verified = journal_mac.audit_log_run_binding(out_dir), load_verified_audit_log(out_dir)
    if any(row.get("action") == RAPTOR_VERSION_ACTION and row.get("run_binding") == here for row in verified):
        return ""
    return "version" if verified or not load_audit_log_disclosed(out_dir)[0] else "key"


def reviews_at_once(out_dir: Path) -> int:
    """How many reviews the last segment could be recording at once.

    From the signed row of the newest segment, not from the settings file. A
    segment that stopped before its row recorded no review. Without a signed
    number the answer is 1; the explicit command still helps then.
    """
    from core.coverage import journal_mac

    from .record import load_verified_audit_log
    here, newest, workers = journal_mac.audit_log_run_binding(Path(out_dir)), 0, 1
    for row in load_verified_audit_log(Path(out_dir)):
        if row.get("action") == RAPTOR_VERSION_ACTION and row.get("run_binding") == here:
            segment, value = row.get("segment"), row.get("workers")
            if type(segment) is int and segment >= newest:  # Not a repeated older row.
                newest, workers = segment, value if type(value) is int and value > 0 else 1
    return workers


def moved_run_origin(out_dir: Path) -> Path | None:
    """The folder this run was made in, if its signed records name another one.

    Every accounting row is signed together with the run folder's path, so a
    copy cannot continue, or spend, as the original run. ``None`` when a row
    belongs to *out_dir*, or when no row verifies for the path that it names.
    """
    from core.coverage import journal_mac

    from .attempt_reservations import _ACTION
    from .record import load_audit_log_disclosed
    here = journal_mac.audit_log_run_binding(out_dir)
    for row in load_audit_log_disclosed(Path(out_dir))[0]:
        binding = row.get("run_binding") if isinstance(row, dict) else None
        if (row.get("action") == _ACTION and isinstance(binding, str)
                and journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)):
            return None if binding == here else Path(binding)
    return None


# ── Eligibility ──────────────────────────────────────────────────────

def resume_ineligibility(out_dir: Path, reopen: bool = False) -> str | None:
    """Why *out_dir* may NOT be resumed. ``None`` when eligible.

    The substrate gates (see :func:`core.run.resume.resume_ineligibility`)
    bound to the audit's completion artifact: a genuinely completed
    audit always has an ``audit-report.json`` (the pipeline tail
    writes it before the lifecycle completes), so ``completed``
    WITHOUT a report means the status was stamped by a step that did
    not own the run (observed: a mapping-phase lifecycle complete on
    the audit dir) — ``reopen=True`` flips that contradiction — and
    only that contradiction — back to ``interrupted``.
    """
    return _resume_ineligibility(
        out_dir,
        completion_artifacts=("audit-report.json",),
        reopen=reopen,
        completed_hint=(
            "Start a new run on the same project instead: cross-run "
            "verdict reuse imports this run's verdicts at $0 and "
            "reviews only the remaining gaps."
        ),
        contradiction_example=(
            " (e.g. a mapping-phase lifecycle complete on the audit "
            "dir)"
        ),
    )


# ── Staleness gate ───────────────────────────────────────────────────

@dataclass
class DriftItem:
    """One journaled verdict whose source has changed since review."""

    file: str
    function: str
    stored_hash: str
    current_hash: str  # "" when the file/span is gone or unreadable


def compute_drift(
    out_dir: Path,
    target_path: Path,
) -> tuple[list[DriftItem], int]:
    """Re-verify every hashed journal verdict against the target NOW.

    Returns ``(drifted, checked)`` where *checked* counts the entries
    that carried a verifiable ``source_hash``. Uses the same span
    hashing as the cross-run reuse fold. Tagged source hashes also require
    the producer's full-file digest to match; legacy span records retain
    :func:`core.run.resume.spans_drift` semantics.

    Error verdicts are skipped (they are retried, not reused); entries
    without a recorded hash cannot be verified and are not counted.
    """
    from .context import fallback_span_end
    from core.coverage.journal import _latest_collapse, load_entries
    from .source_anchor import (
        SOURCE_ANCHOR_PREFIX, hash_source_spans, make_source_anchor, parse_source_anchor,
    )
    from .gaps import _review_context_current, answered_follow_ups

    by_file: dict[str, list[Any]] = {}
    # fresh=True: drift decides which prior verdicts a resume may
    # reuse — resume decisions never read the process-local journal
    # load cache. Only then the latest row of each function: a later row
    # that names no source (a failed try, a post-loop finding) must not
    # hide the review that the resume would reuse.
    latest = _latest_collapse(
        entry for entry in load_entries(Path(out_dir), fresh=True)
        if entry.verdict != "error" and entry.source_hash and entry.line_start)
    follow_ups = answered_follow_ups(latest.values(), out_dir)
    for entry in latest.values():
        by_file.setdefault(entry.file, []).append(entry)

    records = [
        SpanDriftRecord(
            file=entry.file,
            label=entry.function,
            stored_hash=entry.source_hash,
            line_start=entry.line_start,
            # A missing line_end means the review — and its stamp
            # (core.audit.record._compute_hash) — covered the
            # fallback read window, not a single line; the drift
            # gate must re-hash the same window or every
            # window-stamped row reads as drifted on every resume.
            line_end=fallback_span_end(
                entry.line_start, entry.line_end or None),
        )
        for _file, entries in sorted(by_file.items())
        for entry in entries
        if not entry.source_hash.startswith(SOURCE_ANCHOR_PREFIX)
    ]
    drifted, checked = spans_drift(Path(target_path), records)
    bound_drifted = []
    for file, entries in sorted(by_file.items()):
        bound = [entry for entry in entries if entry.source_hash.startswith(SOURCE_ANCHOR_PREFIX)]
        if not bound:
            continue
        spans = [(entry.line_start, fallback_span_end(entry.line_start, entry.line_end or None))
                 for entry in bound]
        hashes, digest = hash_source_spans(target_path, file, spans)
        for entry, span_hash in zip(bound, hashes):
            current = make_source_anchor(digest, span_hash) if digest and span_hash else ""
            checked += 1
            if (parse_source_anchor(entry.source_hash) != (digest, span_hash)
                    or not digest or not span_hash
                    or not _review_context_current(entry, Path(target_path), follow_ups=follow_ups)):
                bound_drifted.append(DriftItem(file=entry.file, function=entry.function,
                    stored_hash=entry.source_hash, current_hash=current))
    return (
        [
            DriftItem(
                file=d.file,
                function=d.label,
                stored_hash=d.stored_hash,
                current_hash=d.current_hash,
            )
            for d in drifted
        ] + bound_drifted,
        checked,
    )


# ── Budget math ──────────────────────────────────────────────────────

def load_prior_cost_breakdown(out_dir: Path) -> dict[str, Any] | None:
    """The prior segments' reconciled ledger (``cost-breakdown.json``)."""
    path = Path(out_dir) / "cost-breakdown.json"
    if not path.is_file():
        return None
    data = load_json(path, max_bytes=_RUN_CONFIG_MAX_BYTES)
    return data if isinstance(data, dict) else None


def booked_spend_usd(breakdown: dict[str, Any] | None) -> float:
    """Booked spend from a reconciled ledger dict.

    ``totals.total_spend_usd`` (the authoritative client ledger,
    injected at reconciliation) when present; otherwise the sum of
    what the phases captured. A missing ledger books $0 — a run
    killed before its first reconciliation spent whatever the journal
    entries carry, and those are $-stamped per entry; the honest floor
    for the *ledger* is zero, and the operator-facing resume line
    states which figure was used.
    """
    if not breakdown:
        return 0.0
    totals = breakdown.get("totals") or {}
    spend = spend_value(totals.get("total_spend_usd"))
    if spend is not None:
        return spend
    tracked = 0.0
    for key in ("cost_usd", "failed_attempts_cost_usd"):
        v = spend_value(totals.get(key))
        if v is not None:
            tracked += v
    return tracked


def journal_spend_usd(out_dir: Path) -> float:
    """Booked-spend fallback; incomplete G custody never returns a partial floor.

    Legacy malformed cost DATA keeps its existing compatibility treatment.
    G is different: only the SAME admitted owned clone's closed descriptor can
    supply its exact new-spend increment. A failed extraction is uncertainty,
    never permission to fall back to semantic row cost or a smaller prefix.
    """
    from .journal import load_entries_checked,JournalIncomplete
    from core.coverage.ordinary_commit import has_descriptor,descriptor
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    loaded=load_entries_checked(Path(out_dir),fresh=True)
    if not loaded.complete:
        raise JournalIncomplete(loaded.reason or 'journal spend floor incomplete')
    total=0.0
    for entry in loaded.entries:
        try:
            is_g=has_descriptor(entry)
        except (LLMBudgetExceededError,LLMCallAdmissionRefused):
            raise
        except Exception as error:
            raise JournalIncomplete('journal spend family classification unavailable') from error
        if is_g:
            try:
                data=descriptor(entry)
                if type(data) is not dict:
                    raise ValueError('admitted G descriptor unavailable')
                cost=spend_value(data['new_spend_usd'])
                if cost is None:
                    raise ValueError('admitted G new-spend unavailable')
                total+=cost
            except (LLMBudgetExceededError,LLMCallAdmissionRefused):
                raise
            except Exception as error:
                raise JournalIncomplete('ordinary G spend descriptor unavailable') from error
        else:
            try:
                cost=spend_value(entry.cost_usd)
                if cost is not None:
                    total+=cost
            except (LLMBudgetExceededError,LLMCallAdmissionRefused):
                raise
            except Exception:
                logger.debug('legacy journal cost fallback unavailable',exc_info=True)
    return total


def resolve_prior_spend(out_dir: Path) -> tuple[float, str]:
    """Resolve the whole-run spend booked by all prior segments.

    Returns ``(booked_usd, note)`` where *note* names the winning
    source for the operator-facing resume line. The rule (single
    source of truth for both the remaining-budget math and the amount
    the resumed segment books into its OWN rewritten ledger): the MAX
    of the surviving evidence sources —

    * the reconciled ledger (``cost-breakdown.json``
      ``totals.total_spend_usd``);
    * the review journal's per-entry cost floor — never
      double-counting, since reused verdicts journal at ``cost_usd=0``
      and a healthy cumulative ledger always meets or exceeds it; the
      journal can EXCEED a legacy own-segment-only ledger, where it is
      the best surviving evidence of the chain;
    * the incremental spend floor (``spend-floor.json``) — a
      hard-killed segment (SIGKILL/OOM) never reconciled, but the
      floor was persisted while it ran;
    * the signed accounting rows of the single model calls.

    The resolved figure MUST be what the resumed segment carries
    forward: booking only the prior ledger used to drop every segment
    before the immediately-prior one whenever a segment died
    unreconciled (observed live: segment 4 booked only its own sliver
    of the run's spend — a ~99% under-report in the final ledger).
    """
    out_dir = Path(out_dir)
    breakdown = load_prior_cost_breakdown(out_dir)
    ledger = booked_spend_usd(breakdown)
    journal = journal_spend_usd(out_dir)
    floor = spend_floor_usd(out_dir)
    journal_note = (
        "journal per-entry floor — exceeds the reconciled ledger"
        if breakdown is not None
        else "journal per-entry floor — the run died before its "
             "first ledger reconciliation"
    )
    evidence: list[tuple[float, str]] = []
    if breakdown is not None:
        evidence.append((ledger, "reconciled ledger"))
    evidence.append((journal, journal_note))
    evidence.append((
        floor,
        "incremental spend floor — the prior segment died before "
        "its ledger reconciliation",
    ))
    # Signed per call, so a lowered or deleted floor cannot give the limit back.
    from .attempt_reservations import AttemptReservations
    store = AttemptReservations(out_dir, resume=True)
    if store.gap is None:
        evidence.append((store.known_spend_usd, "signed records of the model calls"))
    return max_of_evidence(evidence)


# ── Resume markers ───────────────────────────────────────────────────

def append_resume_markers(out_dir: Path, segment: int) -> None:
    """Append one resume-marker row to each append-ledger.

    * audit log (``.audit-log.jsonl``): ``{"action": "resume", ...}``;
    * LLM telemetry (``llm-telemetry.jsonl``): an ``event:
      "resume_marker"`` row (consumers aggregate by ``call_class`` and
      tolerate foreign rows).

    Best-effort — a marker failure must never block the resume.
    """
    from datetime import datetime, timezone

    ts = datetime.now(timezone.utc).isoformat()
    try:
        from .record import append_audit_log
        append_audit_log(Path(out_dir), {
            "action": "resume",
            "segment": segment,
            "ts": ts,
        })
    except Exception:
        logger.debug("audit-log resume marker failed", exc_info=True)
    try:
        from core.llm.telemetry import TELEMETRY_FILENAME
        row = {
            "event": "resume_marker",
            "call_class": "resume_marker",
            "segment": segment,
            "ts": ts,
        }
        path = Path(out_dir) / TELEMETRY_FILENAME
        append_jsonl(path, row, compact=True)
    except Exception:
        logger.debug("telemetry resume marker failed", exc_info=True)


def pipeline_tail_hint(out_dir: Path, findings_count: int) -> str | None:
    """Operator instructions for a resumed run's deferred pipeline tail.

    Returns None when no ``pipeline-tail.json`` marker exists, the
    marker is unreadable, or the run produced no findings (nothing to
    validate). Best-effort — never raises.
    """
    marker = Path(out_dir) / PIPELINE_TAIL_FILENAME
    data = load_json(marker, max_bytes=_RUN_CONFIG_MAX_BYTES)
    if not isinstance(data, dict) or findings_count <= 0:
        return None
    deferred = data.get("deferred") or []
    if not deferred:
        return None
    findings = Path(out_dir) / "findings.json"
    lines = [
        "This run was launched by a pipeline that deferred "
        f"{' + '.join(str(d) for d in deferred)} to itself; the parent "
        "run has completed and will not perform them for this resumed "
        "segment. To finish the tail:",
    ]
    if "validate" in deferred:
        lines.append(f"  /validate <target> --findings {findings}")
    if "feedback" in deferred:
        lines.append(
            "  libexec/raptor-audit feedback --validation-report "
            "<validate-out>/findings.json --annotations-dir "
            f"<annotations> --audit-out {Path(out_dir)}"
        )
    return "\n".join(lines)
