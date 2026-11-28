"""Storage layer for LabeledAttempt records.

Three-tier pool:

  Bundled demo corpus      packages/llm_analysis/exploit_engine/eval/bundled_corpus/
                            ships with each RAPTOR release; immutable per release
  Per-project (default)    <project>/labeled_attempts/<finding_signature>/<oracle>-<ts>.json
                            operator-owned, per-engagement, default writable
  Cross-project global     ~/.raptor/labeled_attempts/<finding_sig>/...
                            opt-in via ``/project corpus enable``

Reader always pulls from per-project + bundled by default; global is
opt-in via the ``include_global`` flag (which the operator gates via
project config — see ``read_all()`` for the resolution order).

Writes are append-only. Each record gets a unique filename derived from
``(oracle, timestamp)``; no in-place updates. If a duplicate would land
at the same filename (timestamp collision), we append a millisecond
suffix.

Filename layout chosen for grep-ability:

    <project>/labeled_attempts/
        <finding_signature>/                # stable hash, not finding_id
            sandbox-20260603T140532Z.json
            codeql-20260603T140601Z.json
            web-20260603T140645Z.json

Keying by ``finding_signature`` (not ``finding_id``) lets a finding
that's been re-scanned with a new id still group with its prior
attempts. The ``finding_id`` of the most recent record is retrievable
by reading the latest record in the directory.
"""

from __future__ import annotations

import contextlib
import logging
import os
import secrets
import time
from datetime import datetime
from pathlib import Path

from core.json import dumps_artifact, load_json

from .types import LabeledAttempt
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

_log = logging.getLogger(__name__)

__all__ = [
    "bundled_corpus_path",
    "find_by_cwe",
    "find_by_failure_mode",
    "find_by_finding_signature",
    "global_pool_path",
    "project_pool_path",
    "read_all",
    "write",
]


# --------------------------------------------------------------------------
# Path helpers
# --------------------------------------------------------------------------


def bundled_corpus_path() -> Path:
    """Where the RAPTOR-bundled demo corpus lives.

    Relative to RAPTOR's source tree, not the operator's filesystem.
    The bundled corpus is read-only at runtime (ships with each
    release).

    Resolves ``RAPTOR_DIR`` (set by the RAPTOR launcher). Hard-fail
    on missing — matches the CLAUDE.md rule "never add anything to
    ``sys.path`` except ``os.environ['RAPTOR_DIR']``. Use the hard
    lookup." A ``parents[N]`` fallback would silently point at a
    foreign directory if this module is ever imported from a
    namespace shadow.
    """
    raptor_dir = Path(os.environ["RAPTOR_DIR"])
    return (
        raptor_dir
        / "packages" / "llm_analysis" / "exploit_engine"
        / "eval" / "bundled_corpus"
    )


def global_pool_path() -> Path:
    """Where cross-project shared records live.

    Operator opts in per-project via ``/project corpus enable``.
    """
    return Path.home() / ".raptor" / "labeled_attempts"


def project_pool_path(project_dir: Path) -> Path:
    """Per-project store under the project's output directory."""
    return Path(project_dir) / "labeled_attempts"


# --------------------------------------------------------------------------
# Write
# --------------------------------------------------------------------------


def _record_filename(attempt: LabeledAttempt) -> str:
    """Filename derived from oracle + timestamp + random suffix.

    The random suffix avoids collisions when multiple writers land in
    the same millisecond (concurrent /exploit runs, batched ingest).
    The atomic-create-with-retry loop in ``_write_atomic`` handles
    the rare collision case.

    LabeledAttempt's __post_init__ validates the timestamp is ISO-
    parseable, so the fromisoformat() call below cannot raise here.
    """
    ts = datetime.fromisoformat(attempt.timestamp)
    stamp = ts.strftime("%Y%m%dT%H%M%S") + f".{ts.microsecond // 1000:03d}"
    # 6 hex chars = 24 bits of randomness → 16M-way collision space
    # within the same millisecond. Plenty.
    suffix = secrets.token_hex(3)
    return f"{attempt.oracle}-{stamp}Z-{suffix}.json"


def _mkdir_private(path: Path) -> None:
    """Create *path* (and any missing parents) owner-only (0o700).

    Records can carry target details and exploit payloads, so pool
    directories should not be group/world-readable. ``mkdir(mode=...)``
    is masked by the process umask, so each component this call
    actually creates gets an explicit ``chmod`` for determinism.
    Pre-existing directories keep their modes — only new creations
    change.
    """
    missing: list[Path] = []
    probe = Path(path)
    while not probe.exists():
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    Path(path).mkdir(mode=0o700, parents=True, exist_ok=True)
    for created in missing:
        # A concurrent writer may have created (or pruned) the same
        # component; the chmod is best-effort on our own creations.
        with contextlib.suppress(OSError):
            os.chmod(created, 0o700)


# Reaper freshness threshold for crash-orphaned staging tempfiles.
# Too low and a concurrent writer's in-flight staging file gets
# unlinked mid-write (the write loop + fsync completes in milliseconds
# even on slow storage, so 60s is a generous in-flight window); too
# high and crash orphans linger across sessions eating pool quota for
# no benefit (they are pure hygiene — never read). Matches the shared
# JSON cache reaper's window.
_TMP_REAP_FRESHNESS_S = 60.0


def _reap_stale_tmp(directory: Path) -> None:
    """Best-effort unlink of crash-orphaned staging tempfiles.

    A writer killed between staging-file creation and its ``finally``
    cleanup leaves ``.<name>.<pid>.<hex>.tmp`` orphans that nothing
    else reaps. Called per write against the single signature
    directory being written (small by construction), so no sentinel /
    rate limit is needed. Fresh tempfiles are left alone — they may
    be another live writer's in-flight staging file.
    """
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return
    now = time.time()
    for entry in entries:
        name = entry.name
        if not (name.startswith(".") and name.endswith(".tmp")):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            if now - entry.stat(follow_symlinks=False).st_mtime \
                    < _TMP_REAP_FRESHNESS_S:
                continue
            os.unlink(entry.path)
        except OSError:
            continue


def _write_atomic(path: Path, payload: str, *, max_retries: int = 5) -> Path:
    """Write ``payload`` to ``path`` with O_EXCL semantics so a
    racing writer can't silently clobber us. On collision (same
    filename produced by two writers in the same millisecond with
    the same random suffix — extremely unlikely but possible),
    re-roll the suffix and retry.

    Returns the path actually written (may differ from the input
    ``path`` if a retry happened — caller cares about success, not
    the original name).
    """
    from core.source.streams import owned_fd

    # O_NOFOLLOW: if the target path is a symlink we refuse to follow
    # it — defends against a planted symlink at the filename pointing
    # somewhere outside the pool (e.g. /etc/passwd). With O_NOFOLLOW
    # the open fails with ELOOP rather than silently writing through.
    # O_CREAT | O_EXCL: create new; fail if exists.
    # 0o600: records can carry target details and exploit payloads —
    # keep new files owner-only. Existing records are not migrated.
    #
    # Stage-then-link: the payload is written COMPLETELY to a private
    # tmp name first (write-until-done loop — os.write may return
    # short), then published under the final name with os.link, which
    # fails with EEXIST instead of clobbering (rename would replace a
    # racing writer's finished record). Readers therefore never see a
    # truncated record at the final name, and a short write can no
    # longer silently persist a partial JSON document.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    data = payload.encode("utf-8")
    tmp = path.with_name(
        f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    )
    # Cleanup ownership starts only after exclusive creation succeeds.
    fd = os.open(tmp, flags, 0o600)
    try:
        with owned_fd(fd, close_fd=os.close):
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:  # defensive: only ever 0 on regular files
                    msg = f"short write to {tmp} (os.write returned {n})"
                    raise OSError(msg)
                view = view[n:]
            # Flush to stable storage BEFORE publishing: os.link makes
            # the record visible under its final name, and without the
            # fsync a crash after publish could surface a truncated
            # record at the final name — exactly what stage-then-link
            # exists to prevent (same ordering as core.atomic_fs).
            os.fsync(fd)
        for _attempt_n in range(max_retries):
            try:
                os.link(tmp, path)
                return path
            except FileExistsError:
                # Re-roll the random suffix and try again. Format is
                # "<base>-<suffix>.json" — replace the suffix.
                stem = path.stem  # e.g. "sandbox-2026...123Z-abc123"
                base = "-".join(stem.split("-")[:-1])
                new_suffix = secrets.token_hex(3)
                path = path.with_name(f"{base}-{new_suffix}.json")
                continue
        msg = (
            f"could not create unique filename after {max_retries} "
            f"retries (this should never happen — bug?)"
        )
        raise OSError(msg)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def write(
    attempt: LabeledAttempt,
    *,
    project_dir: Path,
    also_global: bool = False,
) -> list[Path]:
    """Persist a record to the per-project store and optionally to the
    global pool.

    Returns the list of paths written (1 element if project-only,
    2 if also_global=True).

    Dual-pool ordering (accepted divergence): the project pool is
    authoritative and written FIRST; the global pool is an opt-in
    advisory corpus. A global-pool failure after a committed project
    record therefore raises with the authoritative copy safely
    persisted, and the pools diverge by that one advisory record. A
    caller retry mints a duplicate project record under a fresh
    random suffix — harmless in an append-only pool whose readers
    aggregate per signature. Writing global-first would invert the
    risk onto the authoritative copy, which is strictly worse.
    """
    paths: list[Path] = []

    # Pre-serialise once so both writes get the same blob.
    payload = dumps_artifact(attempt.to_dict())

    project_dir_root = project_pool_path(project_dir) / attempt.finding_signature
    _mkdir_private(project_dir_root)
    _reap_stale_tmp(project_dir_root)
    project_file = _write_atomic(
        project_dir_root / _record_filename(attempt), payload,
    )
    paths.append(project_file)

    if also_global:
        global_root = global_pool_path() / attempt.finding_signature
        _mkdir_private(global_root)
        _reap_stale_tmp(global_root)
        global_file = _write_atomic(
            global_root / _record_filename(attempt), payload,
        )
        paths.append(global_file)

    return paths


# --------------------------------------------------------------------------
# Read
# --------------------------------------------------------------------------


def _read_record(record_file: Path) -> LabeledAttempt | None:
    """Load one record file; ``None`` for corrupt / outdated /
    unreadable records (retrieval is best-effort over the rest of the
    corpus)."""
    try:
        data = load_json(
            record_file, strict=True, max_bytes=8 * 1024 * 1024,
        )
        return LabeledAttempt.from_dict(data)
    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        # OSError covers e.g. a permission-denied file in a shared
        # pool; AttributeError covers valid JSON of the wrong shape
        # (top-level array, non-dict sub-object).
        _log.debug(
            "skipping unreadable record %s", record_file,
            exc_info=True,
        )
        return None


def _iter_records_in_signature_dir(sig_dir: Path) -> Iterable[LabeledAttempt]:
    """Yield every readable record in one ``<pool>/<signature>/`` dir."""
    if not sig_dir.is_dir():
        return
    for record_file in sorted(sig_dir.glob("*.json")):
        attempt = _read_record(record_file)
        if attempt is not None:
            yield attempt


def _iter_records_in_dir(root: Path) -> Iterable[LabeledAttempt]:
    """Yield every readable record under ``root``. Unreadable files
    are skipped silently (an old schema with a missing required
    field shouldn't break retrieval over the rest of the corpus)."""
    if not root.exists():
        return
    for finding_dir in sorted(root.iterdir()):
        if not finding_dir.is_dir():
            continue
        yield from _iter_records_in_signature_dir(finding_dir)


def read_all(
    *,
    project_dir: Path | None = None,
    include_bundled: bool = True,
    include_global: bool = False,
) -> Iterable[LabeledAttempt]:
    """Stream all readable records across the requested pools.

    Pool resolution order:

        L3 pool = current_project
                  ∪ bundled_demo_corpus      (include_bundled, default True)
                  ∪ global_pool              (include_global, opt-in)

    Order is intentional: bundled first (cheapest to read, always-on
    baseline), project second (most relevant to current work),
    global last (richest but only when opted in). Consumers that want
    a stable ordering can sort.
    """
    if include_bundled:
        yield from _iter_records_in_dir(bundled_corpus_path())

    if project_dir is not None:
        yield from _iter_records_in_dir(project_pool_path(project_dir))

    if include_global:
        yield from _iter_records_in_dir(global_pool_path())


def _canon_cwe(raw: str) -> str:
    """Canonical CWE key for filtering. Delegates to
    :func:`core.cve.cwe.canonicalize_cwe` for the CWE-N shape.

    Non-CWE-shaped input (legacy free-form tags like ``"legacy-heap"``)
    falls back to ``raw.strip().upper()`` — NOT full CWE canonicalisation.
    So ``"legacy-heap"`` and ``"LEGACY-HEAP"`` match, but callers should
    not expect ``"legacy heap"`` (space) to match either. Only the
    canonicaliser normalises separators; the fallback is identity-modulo-
    whitespace/case.
    """
    from core.cve.cwe import canonicalize_cwe
    return canonicalize_cwe(raw) or raw.strip().upper()


def find_by_cwe(
    cwe: str,
    *,
    project_dir: Path | None = None,
    include_bundled: bool = True,
    include_global: bool = False,
) -> Iterable[LabeledAttempt]:
    """Filter ``read_all`` to a specific CWE class.

    For L3 retrieval the common case is "find me the verified
    successes for CWE-X" — this is the convenience wrapper. CWE
    comparison is canonicalised so ``"cwe121"`` matches
    ``"CWE-121"``.
    """
    cwe_norm = _canon_cwe(cwe)
    for attempt in read_all(
        project_dir=project_dir,
        include_bundled=include_bundled,
        include_global=include_global,
    ):
        if _canon_cwe(attempt.cwe) == cwe_norm:
            yield attempt


def find_by_failure_mode(
    failure_mode_value: str,
    *,
    project_dir: Path | None = None,
    include_bundled: bool = True,
    include_global: bool = False,
    exclude_cwe: str | None = None,
) -> Iterable[LabeledAttempt]:
    """Filter ``read_all`` to records with a specific failure_mode.

    ``failure_mode_value`` matches ``LabeledAttempt.failure_mode.value``
    (the raw enum string, e.g. ``"trigger_fired_no_controlled_effect"``).
    Records with ``failure_mode is None`` are skipped.

    ``exclude_cwe`` (canonicalised via ``core.cwe``) drops records
    tagged with that CWE — used by extract_lesson's cross-CWE
    fallback to enumerate adjacent-CWE evidence when the same-CWE
    pool is thin.
    """
    exclude_norm = _canon_cwe(exclude_cwe) if exclude_cwe else None
    for attempt in read_all(
        project_dir=project_dir,
        include_bundled=include_bundled,
        include_global=include_global,
    ):
        if attempt.failure_mode is None:
            continue
        if attempt.failure_mode.value != failure_mode_value:
            continue
        if exclude_norm and _canon_cwe(attempt.cwe) == exclude_norm:
            continue
        yield attempt


def find_by_finding_signature(
    signature: str,
    *,
    project_dir: Path | None = None,
    include_bundled: bool = True,
    include_global: bool = False,
) -> Iterable[LabeledAttempt]:
    """All attempts on a specific finding, via direct directory lookup.

    Records are laid out ``<pool>/<finding_signature>/*.json``, so the
    lookup reads only that directory per enabled pool instead of
    re-parsing every record in every pool (the pre-fix ``read_all``
    scan). A ``signature`` that is not a legal finding signature
    (types._VALID_SIGNATURE — also what makes the path join safe)
    cannot exist in the store; yield nothing.

    Useful for "show me everything we've tried on this bug" reports.
    Returns records in arbitrary order; caller sorts by timestamp
    if needed.
    """
    from core.labeled_attempts.types import _VALID_SIGNATURE
    if not _VALID_SIGNATURE.match(signature):
        return
    pools: list[Path] = []
    if include_bundled:
        pools.append(bundled_corpus_path())
    if project_dir is not None:
        pools.append(project_pool_path(project_dir))
    if include_global:
        pools.append(global_pool_path())
    for pool in pools:
        for attempt in _iter_records_in_signature_dir(pool / signature):
            # A hand-moved record can disagree with its directory
            # name; keep the pre-fix exact-match semantics.
            if attempt.finding_signature == signature:
                yield attempt
