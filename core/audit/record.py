"""Source-hash + audit-log helpers for the /audit review loop.

Post-migration surface: ``record_review`` and the ``coverage-audit.json``
writer path were removed as part of the annotation → journal migration
(see ``design/coverage-annotation-redesign-amendment-2026-07-28.md``).
The review journal is the sole authority for LLM review state; the
coverage store imports LLM review existence from the journal, not from
this module.

What remains here:

- :func:`_compute_hash` — source-content hash for staleness detection.
  Called by :func:`core.audit.collector.append_journal_for_outcome`.
- :func:`load_audit_log` / :func:`append_audit_log` — the
  ``.audit-log.jsonl`` event log. Carries non-review events
  (context-load / tool-dispatch / batch-flush) PLUS per-review
  telemetry: Collector.submit still appends one
  ``action="orchestrator_review"`` record per review (status,
  hypothesis, evidence_tool, cost) which strategy_stats aggregates
  for cross-run strategy win rates. The review journal (from
  2026-07-28 onwards) remains the sole AUTHORITY for verdicts —
  these log records are telemetry, not review state.
- :func:`_resolve_annotations_dir` — project-level annotations dir
  resolution, used by consumers that write / read human annotations.
"""

from __future__ import annotations

import logging
import os
import re
import stat as _stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from core.security._journal_refusal import JournalProtectionRefused

logger = logging.getLogger(__name__)

AUDIT_LOG_FILENAME = ".audit-log.jsonl"

#: PER-SHARD read budgets for the audit event log (see
#: load_audit_log). Historically these were whole-log budgets and the
#: comment above them claimed "a legitimate log is a few MB on the
#: largest runs" — falsified in production: a multi-segment run's
#: trail crossed the 64 MiB budget on a mid-sized target, and
#: the loader's refuse-whole arm silently fed [] to every consumer
#: (resume suppression, fail-open deferral, telemetry) for the rest
#: of the run. The writer now rolls to numbered sibling shards below
#: this budget (see _AUDIT_LOG_SHARD_ROLL_BYTES) and the loader reads
#: the contiguous shard set, so the budget is a per-file hostile-input
#: bound again, not a ceiling on legitimate trail growth. Trade-off,
#: both directions: LOWER multiplies shard count (per-shard open/scan
#: overhead) for the same trail; HIGHER grows the single-allocation
#: worst case a planted file can force on every loader.
_AUDIT_LOG_MAX_BYTES = 64 * 1024 * 1024
#: Real rows are a few hundred bytes to a few KiB (review telemetry
#: with hypothesis text); 1 MiB keeps ~3 orders of magnitude of
#: headroom while bounding what one hostile line can make the reader
#: buffer.
_AUDIT_LOG_MAX_LINE_BYTES = 1024 * 1024

#: Retained-row COUNT bound per shard. The byte budget alone does not
#: bound reader memory: parsed-object overhead is per row, so a flood
#: of minimal rows under the byte budget could retain millions of
#: objects. Trade-off, both directions: too low and a legitimately
#: dense shard reads partial (disclosed, over-review direction); too
#: high and the tiny-row flood OOMs the reader. A production
#: multi-segment trail measured ~2 KiB/row — a full 64 MiB shard is
#: ~34k such rows, so 500k is >10x headroom over the densest
#: plausible legitimate shard.
_AUDIT_LOG_MAX_ROWS_PER_SHARD = 500_000

#: Roll threshold for the ACTIVE shard (same 3/4 ratio as the review
#: journal's shards). Trade-off, both directions: LOWER means more
#: shard files for the same trail; HIGHER pushes a full shard toward
#: the per-shard read budget, whose overflow arm degrades that shard
#: to a newest-tail read. 3/4 leaves a full margin for appends that
#: race the roll decision.
_AUDIT_LOG_SHARD_ROLL_BYTES = (_AUDIT_LOG_MAX_BYTES * 3) // 4

#: Shard-count bound. Trade-off, both directions: LOWER stops rolling
#: on a legitimate mega-run (its final shard then grows past the read
#: budget and degrades to a disclosed newest-tail read — bounded
#: remedy: ``raptor-audit audit-log rotate``); HIGHER scales a
#: hostile plant fan-out and the loader's worst-case aggregate work
#: linearly. 64 shards ≈ 3 GiB of trail — about double the largest
#: trail projected for the biggest targets (a production
#: multi-segment run measured ~1.4x ONE read budget on a target
#: roughly 1/16 that size).
_AUDIT_LOG_MAX_SHARDS = 64

_AUDIT_LOG_SHARD_RE = re.compile(r"^\.audit-log\.(\d{3,})\.jsonl$")


def _resolve_annotations_dir(out_dir: Path) -> Path:
    """Resolve annotations directory to project level when possible.

    Project runs have out_dir = project_dir/<run_name>/, so
    out_dir.parent is the project directory. Annotations at the project
    level survive /project clean (which deletes run dirs).

    Detection: a run dir contains .raptor-run.json (written by
    raptor-run-lifecycle start). If present, the parent is the
    project directory.
    """
    # The run pin decides the project level — pre-fix bare
    # out_dir.parent lost the operator's human-grade annotation inputs
    # (Reflexion veto, FP primers) for --out runs, and standalone runs
    # shared a pseudo project dir. Pin-less legacy dirs keep the
    # marker+parent probe.
    try:
        from core.run.pin import pin_project_dir, resolve_run_pin
        pin = resolve_run_pin(out_dir)
        if pin.authoritative:
            project_dir = pin_project_dir(out_dir)
            if project_dir is not None and project_dir != out_dir:
                return project_dir / "annotations"
            return out_dir / "annotations"
    except ImportError:
        pass  # pin subsystem absent — legacy probe below
    except Exception as exc:  # noqa: BLE001 — legacy probe below, loudly
        # Annotations carry operator-authority notes (Reflexion veto,
        # FP primers): a failed pin resolution silently rerouting
        # reads/writes to the legacy location would drop them without
        # a trace, so the downgrade must be operator-visible. The
        # exception message is duck-typed input — escape and bound it;
        # the full traceback stays at DEBUG.
        from core.security.log_sanitisation import sanitise_for_terminal
        logger.warning(
            "annotations-dir pin resolution failed for %s — falling "
            "back to the run-marker probe; project-level annotations "
            "may not be found: %s",
            out_dir,
            sanitise_for_terminal(f"{type(exc).__name__}: {exc}"),
        )
        logger.debug(
            "annotations-dir pin resolution detail", exc_info=True,
        )
    run_marker = out_dir / ".raptor-run.json"
    if run_marker.exists():
        project_dir = out_dir.parent
        if project_dir and project_dir != out_dir:
            return project_dir / "annotations"
    return out_dir / "annotations"


def _audit_log_shard_name(n: int) -> str:
    """On-disk name of shard *n* (1-based; shard 1 is the historical
    single file, so single-shard trails stay byte-identical)."""
    if n == 1:
        return AUDIT_LOG_FILENAME
    return f".audit-log.{n:03d}.jsonl"


def audit_log_paths(out_dir: Path, *, _losses=None) -> list[Path]:
    """The audit log's contiguous shard set, in append order.

    Mirrors ``core.coverage.journal.journal_shard_paths``: always
    starts with ``.audit-log.jsonl`` (whether or not it exists yet)
    and extends through consecutively numbered siblings. Contiguity-
    by-construction: a planted high-numbered file does not extend the
    set (the loader discloses non-contiguous leftovers separately).
    """
    out_dir = Path(out_dir)
    paths = [out_dir / AUDIT_LOG_FILENAME]
    n = 2
    while n <= _AUDIT_LOG_MAX_SHARDS:
        p = out_dir / _audit_log_shard_name(n)
        try:
            os.lstat(p)
        except FileNotFoundError:
            break
        except OSError:
            if _losses is not None:
                _losses["shard_discovery_failed"] = _losses.get("shard_discovery_failed", 0) + 1
            break
        paths.append(p)
        n += 1
    return paths


def _audit_log_orphan_names(out_dir: Path, known: int, *, _losses=None) -> list[str]:
    """Numbered shard files BEYOND the contiguous set — evidence that
    an interior shard was deleted (rows silently invisible), so the
    load must disclose incompleteness rather than pretend the
    survivors are the whole trail."""
    names: list[str] = []
    try:
        candidates = sorted(p.name for p in Path(out_dir).iterdir())
    except OSError:
        if _losses is not None:
            _losses["directory_discovery_failed"] = _losses.get("directory_discovery_failed", 0) + 1
        return names
    for name in candidates:
        m = _AUDIT_LOG_SHARD_RE.match(name)
        if not m:
            continue
        n = int(m.group(1))
        # A name that is not the canonical spelling of its number
        # (wider zero-padding — ``.audit-log.0002.jsonl`` — or the
        # numbered spelling of shard 1) is never generated by the
        # writer and never read by ``audit_log_paths``, whatever its
        # number parses to; it is always a leftover/plant, disclosed
        # rather than silently shadowed by the canonical shard.
        if name != _audit_log_shard_name(n) or n > known:
            names.append(name)
            if len(names) == 8 and type(known) is int:
                return names
    return names[:8]


def audit_log_append_path(out_dir: Path) -> Path:
    """The shard the next append lands in: the last contiguous shard,
    or — once it crosses the roll threshold — the next number.

    Cross-process note (same contract as the journal's
    ``_append_shard_path``): two appenders can both observe the
    threshold crossing and both open the SAME next shard (O_CREAT
    without O_EXCL) — they simply share it, each row staying
    line-atomic via the writer's single O_APPEND write. A shard can
    exceed the threshold by the appends that raced the roll; the
    threshold's margin below the read budget absorbs that.
    """
    paths = audit_log_paths(out_dir)
    last = paths[-1]
    try:
        size = last.stat().st_size
    except OSError:
        size = 0
    if size < _AUDIT_LOG_SHARD_ROLL_BYTES:
        return last
    if len(paths) >= _AUDIT_LOG_MAX_SHARDS:
        logger.warning(
            "audit log: shard bound (%d) reached in %s — appending to "
            "the final shard past its roll threshold; run "
            "`raptor-audit audit-log rotate %s` after the run stops",
            _AUDIT_LOG_MAX_SHARDS, out_dir, out_dir,
        )
        return last
    return Path(out_dir) / _audit_log_shard_name(len(paths) + 1)


@dataclass(frozen=True)
class AuditLogDisclosure:
    """What the loader could NOT give its caller, made visible.

    ``complete`` reports no observed omissions under admitted intake and
    discovery, never undeleted/ordered/full history or a current-epoch proof.
    Presence-only consumers may continue with observed rows and a warning;
    absence-dependent consumers must refuse known intake or filter loss.
    """

    complete: bool = True
    total_bytes: int = 0
    shards: int = 0
    #: Shard names read as a bounded newest tail (over the per-shard
    #: read budget — the pre-rotation legacy single-file shape).
    tail_read_shards: tuple[str, ...] = ()
    #: Shard names whose retained-row count bound bound the read.
    row_capped_shards: tuple[str, ...] = ()
    #: Numbered shard files beyond the contiguous set (interior
    #: shard deleted, or a plant).
    orphan_shards: tuple[str, ...] = field(default=())
    #: Contiguous-set shards whose bytes were not parsed. Two loss
    #: classes: ABSENT while a LATER shard was read (the first shard
    #: deleted out from under a rolled trail — the writer always
    #: creates it before rolling — or a shard vanishing mid-load),
    #: and PRESENT-BUT-UNREADABLE (a symlink or unopenable file at a
    #: shard name — the O_NOFOLLOW read discipline refuses it), which
    #: always counts. Either way the survivors must not masquerade as
    #: the whole trail.
    missing_shards: tuple[str, ...] = ()
    parse_loss_counts: tuple[tuple[str, int], ...] = ()

    @property
    def reason(self) -> str:
        """Human summary of why the load is incomplete ('' when
        complete)."""
        if self.complete:
            return ""
        bits: list[str] = []
        if self.parse_loss_counts:
            bits.append("observed parser/intake loss: " + ", ".join(
                f"{name}={count}" for name, count in self.parse_loss_counts))
        if self.tail_read_shards:
            bits.append(
                "over-budget shard(s) read as bounded newest tail: "
                + ", ".join(self.tail_read_shards))
        if self.row_capped_shards:
            bits.append(
                "row-count bound hit in: "
                + ", ".join(self.row_capped_shards))
        if self.orphan_shards:
            bits.append(
                "non-contiguous shard file(s) not read: "
                + ", ".join(self.orphan_shards))
        if self.missing_shards:
            bits.append(
                "unreadable or deleted shard(s) in the contiguous "
                "set: " + ", ".join(self.missing_shards))
        return "; ".join(bits)


def load_audit_log_disclosed(out_dir: Path, *, original_record_out=None) -> tuple[list[dict[str, Any]], AuditLogDisclosure]:
    """Load the audit event log's contiguous shard set, disclosing
    anything the budgets kept out.

    NEVER silently returns ``[]`` for an over-budget trail: a shard
    past the per-shard read budget (the pre-rotation legacy shape —
    one production multi-segment trail crossed the budget and every
    consumer read [] for the rest of the run) degrades to a bounded
    NEWEST-tail read of that shard, loudly, with the loss recorded in
    the returned :class:`AuditLogDisclosure`. Rows keep append order
    across observed shards. This is not a complete-history, deletion/order
    or latest-at-append proof; absence-sensitive gates must inspect loss.
    """
    from core.json.jsonl import load_jsonl_disclosed
    from core.source.streams import owned_fd

    if original_record_out is not None:
        from core.coverage import journal_mac
        from core.audit._record_input import _original_input_owner
        owner, _scope = _original_input_owner(original_record_out)
        if journal_mac.require_existing_key_verification(out_dir=out_dir) is not owner:
            raise journal_mac.mac_key.ExistingKeyRefused("original audit read association changed")
    rows: list[dict[str, Any]] = []
    parse_losses: dict[str, int] = {}
    total_bytes = 0
    tail_read: list[str] = []
    row_capped: list[str] = []
    paths = audit_log_paths(out_dir, _losses=parse_losses)
    shards_read = 0
    absent: list[str] = []
    unreadable: list[str] = []
    for p in paths:
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            absent.append(p.name)
            continue
        except OSError:
            unreadable.append(p.name)
            continue
        # Present-but-unreadable is a different loss class from
        # absent: an entry EXISTS at a contiguous shard name and its
        # bytes were not parsed, so the load can never be complete —
        # whereas an absent shard 1 with nothing after it is just an
        # empty trail. lstat + O_NOFOLLOW mirror the read discipline
        # of core.json.load_jsonl, which loads a symlinked or
        # unopenable trail as [] (best-effort, debug-level) — without
        # this probe those shards would vanish from the disclosure.
        if not _stat.S_ISREG(st.st_mode):
            unreadable.append(p.name)
            continue
        if original_record_out is None:
            try:
                from core.atomic_fs import open_hardened_read
                probe_fd = open_hardened_read(p)
            except OSError:
                unreadable.append(p.name)
                continue
            with owned_fd(probe_fd, close_fd=os.close):
                size = os.fstat(probe_fd).st_size
        else:
            # Diagnostic size only. Actual parser takes its budget from the
            # SAME admitted opened FD; no unregistered probe/reopen in strict.
            size = st.st_size
        shards_read += 1
        total_bytes += size
        if size > _AUDIT_LOG_MAX_BYTES:
            tail_read.append(p.name)
        # Per-shard budgets: the trail is sandbox-writable run-dir
        # input that carries suppression authority — same intake rule
        # as the journal's per-shard caps. oversize_tail: an
        # over-budget shard degrades to its newest tail instead of
        # []; lost head rows are disclosed for absence-sensitive consumers.
        original_options = ({} if original_record_out is None else
                            {"original_record_out": original_record_out})
        shard_rows, intake = load_jsonl_disclosed(
            p,
            max_total_bytes=_AUDIT_LOG_MAX_BYTES,
            max_line_bytes=_AUDIT_LOG_MAX_LINE_BYTES,
            oversize_tail=True,
            max_records=_AUDIT_LOG_MAX_ROWS_PER_SHARD,
            **original_options,
        )
        for reason, count in intake.loss_counts:
            parse_losses[reason] = parse_losses.get(reason, 0) + count
        if len(shard_rows) >= _AUDIT_LOG_MAX_ROWS_PER_SHARD:
            # At-bound is indistinguishable from over-bound from out
            # here; flagging the exact-full shard too errs toward
            # disclosure (over-review direction).
            row_capped.append(p.name)
        rows.extend(shard_rows)
    orphans = _audit_log_orphan_names(out_dir, len(paths), _losses=parse_losses)
    # An ABSENT shard counts as loss only when some LATER shard was
    # read: the empty dir (no trail yet) reads shard 1 as absent too,
    # and that must stay a complete-empty load. shard 1 absent with
    # shard 2 present means the trail's head was deleted. A
    # present-but-UNREADABLE shard always counts.
    lost = set(unreadable) | (set(absent) if shards_read else set())
    missing = tuple(p.name for p in paths if p.name in lost)
    disclosure = AuditLogDisclosure(
        complete=not (tail_read or row_capped or orphans or missing or parse_losses),
        total_bytes=total_bytes,
        shards=shards_read,
        tail_read_shards=tuple(tail_read),
        row_capped_shards=tuple(row_capped),
        orphan_shards=tuple(orphans),
        missing_shards=missing,
        parse_loss_counts=tuple(sorted(parse_losses.items())),
    )
    if not disclosure.complete:
        logger.warning(
            "audit log at %s loaded INCOMPLETE (%s) — consumers see "
            "the newest rows only; affected functions/sites re-review. "
            "Remedy: `raptor-audit audit-log rotate %s` (run must be "
            "stopped)",
            out_dir, disclosure.reason, out_dir,
        )
    return rows, disclosure


def load_audit_log(out_dir: Path) -> list[dict[str, Any]]:
    """Load the audit event log (one JSON record per line).

    Carries operational events — ``action=context``,
    ``action=tool_dispatch``, ``action=batch_flush``,
    ``action=record_migrated`` stub (one-shot per run for grep
    discoverability) — plus one ``action=orchestrator_review``
    telemetry record per review (written by Collector, consumed by
    strategy_stats). Authoritative review VERDICTS live in
    ``review-journal.jsonl`` in the same directory (since 2026-07-28).

    The trail is sharded like the review journal: the writer rolls
    ``.audit-log.jsonl`` to numbered siblings (``.audit-log.002.jsonl``,
    …) below the per-shard read budget, and this loader returns the
    contiguous shard set in append order. An over-budget shard (the
    pre-rotation legacy single-file shape) degrades to a bounded
    newest-tail read with a loud warning — never a silent ``[]``.
    Callers that must SEE the degradation use
    :func:`load_audit_log_disclosed`.

    Row contract: rows written by this install carry the per-purpose,
    run-bound ``integrity`` stamp (see :func:`stamp_audit_log_row`)
    and are returned WITH it — consumers read fields and must
    tolerate the stamp like any additive key. Authority-bearing
    consumers (resume suppression, fail-open deferral, the re-log
    join, cmd_record's gates, the G3 feed) route through
    :func:`load_verified_audit_log` instead, where the stamp decides;
    this tolerant loader serves the telemetry tier only. The consumer
    census test pins which readers sit on which side.
    """
    rows, _disclosure = load_audit_log_disclosed(out_dir)
    return rows


def load_verified_audit_log(out_dir: Path) -> list[dict[str, Any]]:
    """Compatibility per-row view; absence is not proof of no prior record."""
    verified, _disclosure, _dropped = _load_verified_audit_log_disclosed(out_dir)
    return verified


def stamp_audit_log_row(
    entry: dict[str, Any], out_dir: Path, *, expected_data_home: Path | None = None,
) -> dict[str, Any]:
    """The entry with its integrity token minted (a copy).

    The log lives in the target-writable run dir, and one row class
    (``action=record`` / ``orchestrator_review``) grants resume
    review-SUPPRESSION authority — the same forged-clean-row lever
    the journal MAC closed, so the same per-purpose key mechanism
    stamps this lane (``core.coverage.journal_mac``, audit-log
    domain), run-bound to *out_dir* so a row copied from a sibling
    run's log never verifies here. No usable key = persist unstamped:
    the row keeps its telemetry value and simply never suppresses.
    """
    from core.coverage import journal_mac
    stamped = {
        k: v for k, v in entry.items() if k != journal_mac.TOKEN_KEY
    }
    token = (journal_mac.mint_audit_log_row(
        stamped, journal_mac.audit_log_run_binding(out_dir))
        if expected_data_home is None else journal_mac.mint_audit_log_row(
            stamped, journal_mac.audit_log_run_binding(out_dir),
            expected_data_home=expected_data_home))
    if token:
        stamped[journal_mac.TOKEN_KEY] = token
    return stamped


def append_audit_log(out_dir: Path, entry: dict[str, Any], *,
                     expected_data_home: Path | None = None) -> None:
    """Append an entry to the audit event log.

    Uses the shared ``core.json.jsonl`` byte writer so the trail gets the
    same O_APPEND line-atomicity and O_NOFOLLOW symlink refusal as
    every other JSONL trail writer, and stamped with the audit-log
    integrity token (see :func:`stamp_audit_log_row`) — the row
    lands on disk with the ``integrity`` key appended and otherwise
    byte-identical to *entry* (compact separators).

    The append target is shard-resolved (:func:`audit_log_append_path`):
    once the active shard crosses the roll threshold, appends move to
    the next numbered sibling, keeping every shard under the reader's
    per-shard budget. The integrity stamp is per-row and run-bound —
    it does not bind the row to a file name — so rows verify
    unchanged whichever shard they land in.
    """
    if expected_data_home is None:
        return _append_audit_log_body(out_dir, entry)
    from core.security._journal_refusal import original_journal_protection_check
    from core.startup._journal_initial_origin import require_initial_journal_origin
    from core.security.mac_key import _original_normal_custody, _original_parent_data_exclusion
    # Genuine association precedes config metadata, mkdir, material and every
    # artifact lock. No returned observation owns this lexical lifetime.
    with original_journal_protection_check():
        require_initial_journal_origin(expected_data_home)
        with _original_normal_custody(), _original_parent_data_exclusion():
            return _append_audit_log_body(out_dir, entry, expected_data_home=expected_data_home)


def _append_audit_log_body(out_dir: Path, entry: dict[str, Any], *,
                     expected_data_home: Path | None = None) -> None:
    """Append an entry to the audit event log.

    Uses the shared ``core.json.jsonl`` byte writer so the trail gets the
    same O_APPEND line-atomicity and O_NOFOLLOW symlink refusal as
    every other JSONL trail writer, and stamped with the audit-log
    integrity token (see :func:`stamp_audit_log_row`) — the row
    lands on disk with the ``integrity`` key appended and otherwise
    byte-identical to *entry* (compact separators).

    The append target is shard-resolved (:func:`audit_log_append_path`):
    once the active shard crosses the roll threshold, appends move to
    the next numbered sibling, keeping every shard under the reader's
    per-shard budget. The integrity stamp is per-row and run-bound —
    it does not bind the row to a file name — so rows verify
    unchanged whichever shard they land in.
    """
    import json

    from core.security._private_key_store import require_original_artifact_directory
    require_original_artifact_directory(out_dir)

    from core.json.jsonl import _append_jsonl_bytes
    stamped = (stamp_audit_log_row(entry, out_dir) if expected_data_home is None else
               stamp_audit_log_row(entry, out_dir, expected_data_home=expected_data_home))
    original_destination = None
    if expected_data_home is not None:
        from core.security._journal_writer_destination import prepare_original_writer_destination
        original_destination = prepare_original_writer_destination(expected_data_home)
    # Write/read parity for the per-line budget: the reader skips a
    # line over _AUDIT_LOG_MAX_LINE_BYTES as malformed, so a row that
    # big is invisible to every consumer from the moment it lands.
    # The trail is append-only — the row is still written (silently
    # dropping audit data would be worse) — but the writer flags it
    # at creation time, where the offending call site is
    # identifiable, instead of leaving the loss to surface as a
    # reader-side skip long after.
    # Measure and write the SAME bytes instead of encoding the row twice.
    line = (json.dumps(
        stamped, separators=(",", ":"), allow_nan=False,
    ) + "\n").encode("utf-8")
    line_bytes = len(line)
    if line_bytes > _AUDIT_LOG_MAX_LINE_BYTES:
        logger.warning(
            "audit log append at %s: row is %d bytes — over the "
            "reader's per-line budget (%d bytes), so every reader "
            "will skip it. Trim the row's payload at the call site.",
            out_dir, line_bytes, _AUDIT_LOG_MAX_LINE_BYTES,
        )
    if original_destination is None:
        _append_jsonl_bytes(audit_log_append_path(out_dir), line)
    else:
        _append_jsonl_bytes(
            audit_log_append_path(out_dir), line,
            _original_destination=original_destination)


def _compute_hash(
    target_path: Path,
    file_path: str,
    line_start: int,
    line_end: int | None,
    *, expected_data_home: Path | None = None, out_dir: Path | None = None,
) -> str | None:
    """Compute source hash for staleness detection.

    The legacy unowned branch returns None for missing or failed input.
    Strict selected-root input instead propagates custody, decoding, size,
    read and retirement failures; none become a missing hash or success.
    Its complete bounded text is hashed only after reader retirement.
    Neither branch proves complete history or current epoch at append.
    """
    full_path = target_path / file_path
    if expected_data_home is not None:
        # Strict custody/input faults must never enter the legacy best-effort
        # catch below. Hash only text from the same admitted opened object.
        from core.coverage import journal_mac
        from core.security.mac_key import ExistingKeyRefused
        from core.audit._record_input import read_original_record_text
        from core.staleness import hash_spans_text
        from .context import fallback_span_end
        if out_dir is None:
            raise ExistingKeyRefused("strict source hash requires original run binding")
        if journal_mac._verification_context_if_present() is not None:
            raise ExistingKeyRefused("strict source hash requires its own reader scope")
        with journal_mac.existing_key_verification(
            expected_data_home=expected_data_home, out_dir=out_dir,
            require_material_custody=True,
        ):
            text = read_original_record_text(full_path, out_dir=out_dir)
        end = fallback_span_end(line_start, line_end)
        return hash_spans_text(text, [(line_start, end)])[0]
    if not full_path.exists():
        return None

    try:
        from core.annotations.storage import compute_function_hash

        from .context import fallback_span_end

        # A missing line_end means the review covered the fallback
        # read window (core.audit.context._read_source), so the hash
        # must cover the SAME window: hashing only the header line
        # left every body edit below it invisible to staleness and
        # reuse gating (changed code silently reused as reviewed).
        end = fallback_span_end(line_start, line_end)
        return compute_function_hash(full_path, line_start, end)
    except Exception:  # noqa: BLE001 — best-effort: missing hash only widens review
        logger.debug("hash computation failed for %s:%d", file_path, line_start)
        return None


def binary_item_hash(file_entry: dict, item: dict) -> str | None:
    """Staleness anchor for a binary checklist item.

    Binds the review to the BINARY's full content digest (the file entry's
    sha256, stamped at checklist build). Older truncated anchors no longer
    match a full-digest checklist anchor. This identity is not build closure
    or extraction correspondence. It also binds the function's
    address/size — a rebuilt binary or a moved/resized function
    invalidates the review instead of silently suppressing it.
    Self-describing ``bin:`` prefix so the journal fold can route it.
    """
    sha = file_entry.get("sha256") or ""
    addr = item.get("address")
    if addr is None:
        addr = (item.get("metadata") or {}).get("address")
    if not sha or addr is None:
        return None
    size = item.get("size") or (item.get("metadata") or {}).get("size") or 0
    # Checklists round-trip through JSON and other producers may spell
    # addresses as hex strings — coerce so both forms hash identically;
    # unparsable values return None (missing hash only widens review)
    # instead of raising out of the caller's checklist walk.
    addr = _as_int(addr)
    size = _as_int(size)
    if addr is None or size is None:
        return None
    return f"bin:{sha}:{addr:x}:{size:x}"


def _as_int(value: Any) -> int | None:
    """``value`` as an int; accepts hex/octal/binary string spellings
    (``int(x, 0)``). None when unparsable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def binary_source_hash(
    out_dir: Path, file_path: str, function_name: str,
    *, expected_data_home: Path | None = None,
) -> str | None:
    """Write-time twin of :func:`binary_item_hash` — resolves the
    item from the run's checklist."""
    if expected_data_home is not None:
        from core.coverage import journal_mac
        from core.security.mac_key import ExistingKeyRefused
        from core.inventory import read_checklist
        if journal_mac._verification_context_if_present() is not None:
            raise ExistingKeyRefused("strict binary hash requires its own reader scope")
        with journal_mac.existing_key_verification(
            expected_data_home=expected_data_home, out_dir=out_dir,
            require_material_custody=True,
        ):
            cl = read_checklist(out_dir, original_record_out=out_dir)
        # The original digest/addr/size classifier runs only after all input
        # descriptors and owning reader resources have retired.
        for fe in (cl or {}).get("files", []):
            if fe.get("path") != file_path:
                continue
            items = fe.get("items", fe.get("functions", [])) or []
            for item in items:
                if item.get("name") == function_name:
                    return binary_item_hash(fe, item)
        return None
    try:
        from pathlib import Path as _Path

        from core.audit.gaps import load_checklist
        cl = load_checklist(_Path(out_dir))
        for fe in (cl or {}).get("files", []):
            if fe.get("path") != file_path:
                continue
            items = fe.get("items", fe.get("functions", [])) or []
            for item in items:
                if item.get("name") == function_name:
                    return binary_item_hash(fe, item)
    except Exception:  # noqa: BLE001 — missing hash only widens review
        logger.debug(
            "binary source hash failed for %s:%s",
            file_path, function_name, exc_info=True,
        )
    return None




def _load_verified_audit_log_disclosed(out_dir: Path, *, original_record_out=None):
    """Rows of the audit event log whose run-bound integrity token
    verifies — the loader for AUTHORITY-bearing consumers.

    The log lives in the target-writable run dir; any consumer whose
    read SUPPRESSES work or relaxes a gate (resume dedup, fail_open
    census-site deferral, the end-of-run re-log join, cmd_record's
    mechanical gates) must judge only rows this install minted for
    THIS run directory, or a planted row steers the decision
    (``core.coverage.journal_mac``, audit-log domain, run-bound).
    Unstamped (pre-MAC legacy or forged), tampered, and cross-run-
    replayed rows are dropped here and thereby fail toward
    NOT-suppressing — the same tolerant-reader compromise as the
    journal's unstamped tier. Telemetry consumers (strategy stats,
    critique, gate-engagement summaries) keep reading
    :func:`load_audit_log` directly: dropped rows keep their
    telemetry value, they just never carry authority. The consumer
    census test pins which readers sit on which side.
    """
    from core.coverage import journal_mac
    binding = journal_mac.audit_log_run_binding(out_dir)
    verified: list[dict[str, Any]] = []
    dropped = 0
    rows, disclosure = (load_audit_log_disclosed(out_dir) if original_record_out is None else
                        load_audit_log_disclosed(out_dir, original_record_out=original_record_out))
    if not disclosure.complete:
        # Per-row authenticity does not make absence authoritative. G3 is
        # non-monotone under missing records; strict record intake below
        # refuses known loss. Compatibility presence consumers retain rows.
        logger.warning(
            "audit log: authority-bearing read at %s is operating on "
            "an INCOMPLETE trail (%s); absence cannot establish complete "
            "history or a no-prior-record gate", out_dir, disclosure.reason,
        )
    for row in rows:
        if not isinstance(row, dict):
            dropped += 1
            continue
        if journal_mac.verify_audit_log_row(
            row, row.get(journal_mac.TOKEN_KEY), binding,
        ):
            verified.append(row)
        else:
            dropped += 1
    if dropped:
        logger.warning(
            "audit log: %d row(s) without a verifying integrity token "
            "excluded from an authority-bearing read (telemetry "
            "consumers still see them; affected functions/sites "
            "re-review)", dropped,
        )
    return verified, disclosure, dropped


def load_existing_verified_audit_log(
    out_dir: Path, *, expected_data_home: Path,
) -> list[dict[str, Any]]:
    """Read authenticated rows using an existing key and an owning scope.

    The caller selects the trusted data home and supplies any required writer
    exclusion. No key is created. Key-custody and cleanup failures propagate;
    they are not converted into an empty authoritative result. The return
    occurs after postvalidation and descriptor cleanup have completed.

    An already-active scope is refused: nested readers must use
    load_verified_audit_log within their owner's lifetime and defer their
    final success acknowledgement until that owner exits.
    """
    from core.coverage import journal_mac
    from core.security.mac_key import ExistingKeyRefused

    if journal_mac._verification_context_if_present() is not None:
        raise ExistingKeyRefused("audit log read requires its own verification scope")
    with journal_mac.existing_key_verification(
        expected_data_home=expected_data_home, out_dir=out_dir,
    ):
        verified = load_verified_audit_log(out_dir)
    return verified


class AuditLogGateInputRefused(JournalProtectionRefused):
    """Known input loss cannot justify absence-dependent original gates."""


def load_existing_record_gate_audit_log(out_dir: Path, *, expected_data_home: Path):
    """Original authenticated read refusing observed loss before G3.

    No known loss does NOT attest undeleted, ordered history. This API only
    prevents parser/filter/budget losses from masquerading as complete input.
    Security acceptance of observable-list G3 remains a separate condition.
    """
    from core.coverage import journal_mac
    from core.security.mac_key import ExistingKeyRefused

    if journal_mac._verification_context_if_present() is not None:
        raise ExistingKeyRefused("record gate read requires its own verification scope")
    with journal_mac.existing_key_verification(
        expected_data_home=expected_data_home, out_dir=out_dir,
        require_material_custody=True,
    ):
        verified, disclosure, dropped = _load_verified_audit_log_disclosed(
            out_dir, original_record_out=out_dir)
        if not disclosure.complete or dropped:
            raise AuditLogGateInputRefused(
                "record gate input has known loss; preserve and inspect the original trail",
            )
    return verified


def load_existing_record_intake(
    out_dir: Path, *, expected_data_home: Path, body_file=None, hypothesis_file=None,
):
    """File intake and authenticated rows under one original reader scope.

    No known loss does NOT attest undeleted, ordered history. This API only
    prevents parser/filter/budget losses from masquerading as complete input.
    Security acceptance of observable-list G3 remains a separate condition.
    """
    from core.coverage import journal_mac
    from core.security.mac_key import ExistingKeyRefused

    from core.audit._record_input import RecordInputRefused, read_original_record_text

    if body_file == "-" or hypothesis_file == "-":
        raise RecordInputRefused("owning record does not accept stdin; provide a regular --body-file path")
    if journal_mac._verification_context_if_present() is not None:
        raise ExistingKeyRefused("record gate read requires its own verification scope")
    with journal_mac.existing_key_verification(
        expected_data_home=expected_data_home, out_dir=out_dir,
        require_material_custody=True,
    ):
        body = (None if body_file is None else
                read_original_record_text(body_file, out_dir=out_dir))
        hypothesis = (None if hypothesis_file is None else
                      read_original_record_text(hypothesis_file, out_dir=out_dir).strip())
        verified, disclosure, dropped = _load_verified_audit_log_disclosed(
            out_dir, original_record_out=out_dir)
        if not disclosure.complete or dropped:
            raise AuditLogGateInputRefused(
                "record gate input has known loss; preserve and inspect the original trail",
            )
    return body, hypothesis, verified


