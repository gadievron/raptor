"""Merge findings and SARIF across multiple run directories.

Combines findings.json, SARIF files, and artefacts from multiple runs
into a single output directory. Deduplicates findings by (file, function, line),
latest wins.
"""

import hashlib as _hashlib
import re
import os
import stat
import shutil
from pathlib import Path
from typing import Any

from core.json import save_json
from core.logging import get_logger
from core.project.findings_utils import count_vulns as _count_vulns
from core.project.findings_utils import dedup_key as _dedup_key
from core.project.findings_utils import (
    load_findings_from_dir as _load_findings_from_dir,
)
from core.project.findings_utils import run_is_imported as _run_is_imported
from core.run.findings import is_canonical_ref_shape as _is_canonical_ref_shape
from core.sarif.parser import merge_sarif
from .export import _is_transient_artefact
from .relocate import _regular_copier
from .merge_transaction import publish_merge

logger = get_logger()

# Files that the merge logic knows how to handle directly.
KNOWN_FILES = {
    "findings.json",
    ".raptor-run.json",
    ".raptor-imported.json",
    "checklist.json",
    "validation-report.md",
    "agentic-report.md",
    "summary.txt",
    "diagrams.md",
    "scan_metrics.json",
    "scan-manifest.json",
    "verification.json",
    "orchestrated_report.json",
    "raptor_agentic_report.json",
    # Standalone /openant runs: the findings feed merge_findings via
    # load_findings_from_dir's openant fallback; the per-run report
    # pair is handled like its raptor_agentic_report.json sibling.
    "openant_findings.json",
    "raptor_openant_report.json",
    "openant-report.md",
    "scan-report.md", "codeql-report.md", "project-report.md",
    "report-context.json", "report-document.json", "reporting-manifest.json",
    "summary.json", "summary.md",
}

# Patterns for known file types (matched by extension).
KNOWN_EXTENSIONS = {".sarif", ".exit", ".stderr.log"}


def _is_known_file(name: str) -> bool:
    """Check if a filename is in the known set or matches known extensions."""
    if name in KNOWN_FILES:
        return True
    return any(name.endswith(ext) for ext in KNOWN_EXTENSIONS)


def _extract_date_from_dir(run_dir: Path) -> str:
    """Extract a date-like suffix from a run directory name for collision renaming.

    Fallback: when no date pattern matches, derive a short
    deterministic suffix from a SHA-256 of the dir name. Pre-fix
    the fallback returned `run_dir.name` verbatim, which:

    * could be arbitrarily long
      (`scan_libxml_v2_attempt_3_postfix_with_extra_notes`) — when
      composed into a `<finding-id>__<suffix>` collision-renamed
      key, the resulting filename blew past `NAME_MAX` (255 on
      ext4) and the rename failed
    * leaked free-form operator notes from the run dir name into
      collision-renamed file paths, where they showed up in
      report listings the operator didn't expect
    * collided across two runs whose dir names happened to start
      with the same prefix once the date-pattern fallback was
      missed (rare but possible with hand-named dirs)

    The 12-char hash is deterministic (same input → same output,
    so collision-renamed files stay stable across re-merges) and
    short enough to not bloat downstream filenames.
    """
    # `re.ASCII` so `\d` matches only ASCII digits: Unicode-default
    # `\d` admits Devanagari / Arabic-Indic / fullwidth digits, which
    # would break the deterministic timestamp-from-name extraction
    # if a tool re-encoded glyphs in the path. Anchoring to ASCII
    # keeps the merge-time collision suffix stable across passes.
    match = re.search(r'(\d{8}[-_]\d{6})', run_dir.name, re.ASCII)
    if match:
        return match.group(1)
    match = re.search(r'(\d{8})', run_dir.name, re.ASCII)
    if match:
        return match.group(1)
    return _content_suffix(run_dir.name)


def _content_suffix(name: str) -> str:
    """Short SHA-256 prefix for collision-rename suffixes."""
    return _hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest()[:12]


def _uniquify(parent: Path, stem: str, date_tag: str, suffix: str) -> Path:
    """Build a non-colliding path under ``parent`` of shape
    ``<stem>-<date_tag><suffix>``, appending a numeric counter
    if the date-tagged path already exists.

    Caller has already checked the bare path collides and computed
    the date-tag. We add a `.N` counter (1-indexed) before the
    suffix on second+ collision so neither file ``shutil.copy2``
    nor dir ``shutil.copytree`` silently overwrites/skips the
    earlier-renamed entry.
    """
    base = f"{stem}-{date_tag}"
    candidate = parent / _collision_name(parent, stem, date_tag, "", suffix)
    if not os.path.lexists(candidate):
        return candidate
    n = 1
    while True:
        candidate = parent / _collision_name(parent, stem, date_tag, f".{n}", suffix)
        if not os.path.lexists(candidate):
            return candidate
        n += 1
        if n > 1000:
            # Pathological: 1000 collisions on the same stem+date
            # almost certainly indicates a bug in caller. Fail loud
            # rather than spinning.
            msg = f"_uniquify: 1000 collisions on {base!r} — refusing to spin"
            raise RuntimeError(msg)


def _trim_component(text: str, budget: int) -> str:
    pieces = []
    used = 0
    for character in text:
        size = len(os.fsencode(character))
        if used + size > budget:
            break
        pieces.append(character)
        used += size
    return ''.join(pieces)


def _collision_name(parent, stem, date, counter, suffix):
    """Fit encoded filename bytes while retaining a deterministic identity."""
    try:
        limit = os.pathconf(parent, 'PC_NAME_MAX')
    except (OSError, ValueError):
        limit = 255
    if limit <= 0:
        limit = 255
    candidate = f'{stem}-{date}{counter}{suffix}'
    if len(os.fsencode(candidate)) <= limit:
        return candidate
    digest = _hashlib.sha256(os.fsencode(candidate)).hexdigest()[:12]
    tail = f'-{date}{counter}-{digest}' + _trim_component(suffix, limit // 4)
    available = limit - len(os.fsencode(tail))
    if available < 1:
        raise ValueError('filesystem filename limit is too small for merge collision names')
    return _trim_component(stem, available) + tail


def _ignore_copy_nodes(directory, names):
    """Keep symbolic links, but omit special nodes and disposable lock/temp files."""
    ignored = []
    for name in names:
        item = Path(directory) / name
        mode = item.lstat().st_mode
        if (not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode))
                or (stat.S_ISREG(mode) and _is_transient_artefact(item))):
            ignored.append(name)
    return ignored


def _resolves_inside(item: Path, run_root: Path) -> bool:
    """Check that ``item`` resolves to a path inside ``run_root``.

    Direct symlink children are already skipped by the caller; this
    guards the remaining case where a link in an intermediate path
    component makes a plain-looking entry resolve outside the run
    directory being merged. Unresolvable entries (dangling target,
    permission error mid-path) are treated as outside.
    """
    try:
        resolved = item.resolve(strict=True)
    except OSError:
        return False
    return resolved.is_relative_to(run_root)


def _finding_key(finding: dict[str, Any]) -> tuple:
    """Dedup key for a finding: (file, function, line, vuln_type).

    Aligns with `count_vulns` (which groups by `(file, function, vuln_type)`)
    so the merged-list raw count and the vuln count agree on the
    "are these the same finding?" question:

    * Two findings at the same `(file, function, line)` with
      DIFFERENT `vuln_type` are now treated as distinct entries
      (raw=2). Pre-fix they collided on the line-only dedup key
      so one of the two was overwritten by `_status_rank` tie-
      break — and `count_vulns` then reported `1 vuln` against
      a `1 finding` raw count, hiding the second vulnerability
      class entirely.
    * Two findings with the same `vuln_type` at different lines
      stay distinct in the raw count (different lines), and
      `count_vulns` groups them as one logical vuln — so the
      operator sees `2 findings (1 vuln)`, which correctly
      reflects "one logical issue manifesting at two
      locations".

    The `_dedup_key` helper in `findings_utils` keeps its
    line-only signature for consumers that want strict
    location-based dedup; merge has its own slightly stricter
    key that keeps vuln-class information visible.
    """
    from core.project.findings_utils import _key_str
    base = _dedup_key(finding)
    # _key_str: a hostile row's dict-valued vuln_type made the tuple
    # unhashable and one row wedged the whole merge (see findings_utils).
    return base + (_key_str(finding.get("vuln_type", "")),)


# Status progression: higher rank = more information about the finding.
# When merging across runs, prefer the finding with the highest-ranked status
# so that a correct ruling from one run isn't overwritten by stale data from
# another run (e.g. one that hit a pipeline bug or where the LLM got it wrong).
_STATUS_RANK = {
    "exploitable": 7,
    "confirmed_constrained": 6,
    "confirmed_blocked": 6,
    "confirmed_unverified": 5,
    "confirmed": 5,
    "ruled_out": 4,
    "disproven": 4,
    "false_positive": 4,
    "test_code": 4,
    "dead_code": 4,
    "mitigated": 4,
    "unreachable": 4,
    "poc_success": 3,
    "not_disproven": 2,
}


def _status_rank(finding: dict[str, Any]) -> int:
    """Return a rank for how far a finding has progressed through validation."""
    status = finding.get("final_status") or finding.get("status") or ""
    return _STATUS_RANK.get(status, 0)


def merge_findings(run_dirs: list[Path], *, records_by_run=None, origins_by_run=None, decisions=None, grouping_keys=None) -> list[dict[str, Any]]:
    """Merge findings from multiple runs. Deduplicate by (file, function, line).

    When the same finding appears in multiple runs, prefer the version with the
    most progressed status (e.g. "confirmed" beats "not_disproven"). Among equal
    statuses, the latest run wins.

    **Origin preference:** runs restored by ``/project import`` carry a
    persisted marker (:func:`core.project.findings_utils.run_is_imported`)
    because their archives are unsigned — every status they carry is an
    attacker-selectable claim. A locally-produced representation of a
    finding therefore ALWAYS beats an imported one, regardless of how
    "progressed" the imported status looks; the status race only breaks
    ties within the same origin class.

    **Provenance preservation:** the winning representation's
    ``provenance_refs`` becomes the UNION (insertion-order preserved) of
    every losing source's ``provenance_refs``. So a finding seen in runs
    A → B → D where B "won" the status race still surfaces the A and D
    refs on the merged record — the cross-run trail survives the
    deduplication. Pre-stamping findings (no ``provenance_refs`` field)
    merge cleanly; they just don't contribute to the union.

    **Stamp-aware dedup:** refs that verify as the canonical stamp shape
    (:func:`core.run.findings.is_canonical_ref_shape`) dedup on their
    full tuple; everything else keeps the historical first-wins-per-
    ``run_id`` fold. Pre-fix the whole union deduped by ``run_id``
    FIRST-WINS, so a forged ref that merely claimed a run's id — which
    the stamping path deliberately leaves in place, appending the
    canonical stamp AFTER it (see ``core/run/findings.py``) — displaced
    the genuine stamp and the merged view silently dropped the run's
    canonical back-link. Now the canonical stamp always survives the
    merge; forged refs are retained as extras but can never displace it.

    Args:
        run_dirs: Ordered list of run directories (later entries override earlier).

    Returns:
        Deduplicated list of findings.
    """
    merged: dict[tuple, dict[str, Any]] = {}
    # Winning candidate's (origin, status) rank per key — local origin
    # outranks imported before status is even consulted.
    rank_by_key: dict[tuple, tuple[int, int]] = {}
    # Parallel structure tracking the provenance union per key. Kept in
    # insertion order via a dict-of-dicts indexed by a per-ref dedup key
    # so re-additions of the same run (e.g. a /project clean + rerun on
    # the same dir) don't multiply the refs.
    refs_by_key: dict[tuple, dict[tuple, dict[str, Any]]] = {}

    for run_dir in run_dirs:
        findings = records_by_run[str(run_dir)] if records_by_run is not None else _load_findings_from_dir(Path(run_dir))
        imported = origins_by_run[str(run_dir)] if origins_by_run is not None else _run_is_imported(Path(run_dir))
        origin_rank = 0 if imported else 1
        for finding_index, finding in enumerate(findings):
            key = (grouping_keys or {}).get((str(run_dir), finding_index), _finding_key(finding))
            # Accumulate this finding's refs (if any) into the union for the
            # key — independent of who wins the status race.
            ref_acc = refs_by_key.setdefault(key, {})
            for r in finding.get("provenance_refs", []) or ():
                if not isinstance(r, dict):
                    continue
                run_id = r.get("run_id")
                if not isinstance(run_id, str):
                    continue
                # Stamp-aware dedup: a ref that verifies as the
                # canonical stamp shape dedups on its full tuple, so
                # a forged ref that merely CLAIMS a run_id (the shape
                # the stamping path leaves in place, appending the
                # canonical stamp after it) can never displace the
                # run's genuine back-link. Non-canonical refs keep
                # the historical first-wins-per-run_id fold so junk
                # refs don't multiply across sources.
                if _is_canonical_ref_shape(r):
                    acc_key = ("stamp", run_id,
                               r["manifest_path"], r.get("ts"))
                else:
                    acc_key = ("ref", run_id)  # type: ignore[assignment]
                if acc_key not in ref_acc:
                    ref_acc[acc_key] = r
            candidate_rank = (origin_rank, _status_rank(finding))
            if key not in merged or candidate_rank >= rank_by_key[key]:
                merged[key] = finding
                rank_by_key[key] = candidate_rank
                if decisions is not None:
                    decisions[key] = {"run": str(run_dir), "origin": "imported claim" if imported else "local",
                                      "status_rank": candidate_rank[1], "policy": "origin-status-recency/v1", "group_key": list(key)}

    # Inject the union back onto each winning representation. If the key has
    # no refs at all (all sources were pre-stamping), leave the field absent
    # rather than synthesising an empty list — preserves the "no provenance
    # available" signal.
    out: list[dict[str, Any]] = []
    for key, winner in merged.items():
        if decisions is not None:
            decisions[_finding_key(winner)] = decisions[key]
        union = list(refs_by_key.get(key, {}).values())
        if union:
            # Shallow-copy so we don't mutate the source-run finding dict.
            winner = dict(winner)
            winner["provenance_refs"] = union
        out.append(winner)
    return out


def _verify_merge(merged_findings: list, source_findings_count: int,
                 unique_count: int) -> bool:
    """Sanity-check the merged findings count from both directions.

    Every unique key must survive the merge (``>= unique_count``) and
    dedup can only ever reduce, never invent, findings
    (``<= source_findings_count``). Pre-fix the source count was an
    unused parameter, so the docstring's promise to verify against the
    total across all source runs was never exercised.

    Args:
        merged_findings: The merged findings list.
        source_findings_count: Total findings across all source runs.
        unique_count: Expected number of unique finding IDs.

    Returns:
        True if the merge looks valid.
    """
    return unique_count <= len(merged_findings) <= source_findings_count


def merge_runs(run_dirs: list[Path], output_dir: Path) -> dict[str, Any]:
    """Merge findings and artefacts from multiple run directories.

    Args:
        run_dirs: Ordered list of run directories to merge.
        output_dir: Destination directory for merged output.

    Returns:
        Stats dict with merge summary.
    """
    # A repeated path or alias is one source, not another full artifact copy.
    sources = []
    seen = set()
    for directory in run_dirs:
        path = Path(directory)
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError) as exc:
            raise ValueError(f'Source run directory cannot be resolved: {path}') from exc
        if not resolved.is_dir():
            raise ValueError(f'Source run must be an existing directory: {path}')
        if resolved not in seen:
            sources.append(path)
            seen.add(resolved)
    return publish_merge(sources, Path(output_dir), _merge_runs)


def _merge_runs(run_dirs: list[Path], output_dir: Path) -> dict[str, Any]:
    """Build under caller-owned private staging; public callers use merge_runs."""
    output_dir.mkdir(parents=True)

    # --- Merge findings ---
    from core.run.metadata import load_run_metadata

    total_findings = 0
    all_keys: set = set()
    records_by_run = {}
    origins_by_run = {}
    metadata_by_run = {}
    for run_dir in run_dirs:
        key = str(run_dir)
        findings = _load_findings_from_dir(run_dir, strict=True)
        records_by_run[key] = findings
        origins_by_run[key] = _run_is_imported(run_dir)
        metadata = load_run_metadata(run_dir)
        metadata_by_run[key] = metadata if isinstance(metadata, dict) else {}
        total_findings += len(findings)
        for f in findings:
            all_keys.add(_finding_key(f))

    merged = merge_findings(run_dirs, records_by_run=records_by_run,
                            origins_by_run=origins_by_run)
    unique_count = len(all_keys)

    if not _verify_merge(merged, total_findings, unique_count):
        logger.warning(
            "Merge verification warning: %s merged findings < %s unique IDs", len(merged), unique_count
        )

    if merged:
        save_json(output_dir / "findings.json", {"findings": merged})

    # --- Re-adjudication queue ---
    # The status race above deliberately lets a recorded disproof
    # outrank a newer claim at the same key — correct for the merged
    # VIEW, but it destroys the contradiction signal at exactly the
    # moment it matters (a later independent scanner re-asserting a
    # site someone ruled out). Emit the queue IN ADDITION to the fold;
    # nothing about the merge result changes, and no verdict is ever
    # overturned here — adjudication is a validation-lane task.
    # Best-effort: an additive signal must never break the merge.
    # Per-run queue files from source runs are NOT in KNOWN_FILES, so
    # the artefact-copy legs below carry them into the merged output
    # (collision-renamed against the fresh queue written here). That
    # is deliberate: /project merge deletes the source runs afterwards,
    # and an import-time queue records contradictions against a prior
    # container this recomputation can no longer see — the renamed
    # copies are the only surviving per-run trail.
    readjudication_queued = 0
    try:
        from core.project.readjudication import (
            detect_project_contradictions,
            queued_count,
            suppressed_count,
            write_queue,
        )
        readj_records = detect_project_contradictions(
            run_dirs, records_by_run=records_by_run, origins_by_run=origins_by_run,
            metadata_by_run=metadata_by_run,
        )
        readjudication_queued = queued_count(readj_records)
        queue_path = write_queue(output_dir, readj_records)
        if readjudication_queued and queue_path is not None:
            n_suppressed = suppressed_count(readj_records)
            # A capped queue must never read as complete.
            capped = (f" (+{n_suppressed} further not recorded — "
                      f"record caps)" if n_suppressed else "")
            logger.info(
                "%d cross-adjudication contradiction(s) queued for "
                "re-adjudication%s → %s",
                readjudication_queued, capped, queue_path,
            )
    except Exception:  # noqa: BLE001 — additive trail, never merge-fatal
        logger.warning("re-adjudication detection failed", exc_info=True)

    # --- Re-stamp the imported-origin marker ---
    # A merged output that folds ANY imported (unsigned-archive) source
    # must itself carry the marker: the merge CLI deletes the source
    # runs afterwards, so without the re-stamp the imported findings'
    # statuses would be laundered into local origin rank permanently
    # for every later fold.
    imported_sources = [d.name for d in run_dirs if origins_by_run[str(d)]]
    if imported_sources:
        from datetime import datetime, timezone

        from core.project.findings_utils import IMPORTED_RUN_MARKER_FILE
        save_json(output_dir / IMPORTED_RUN_MARKER_FILE, {
            "imported": True,
            "imported_at": datetime.now(timezone.utc).isoformat(),
            "source": "merge",
            "merged_from_imported": imported_sources,
        })

    # --- Merge SARIF ---
    # Top-level *.sarif are the code-scan outputs; SCA writes its SARIF
    # to the sca/ subdir (<run>/sca/findings.sarif), so include that too
    # or merged.sarif would silently omit dependency findings.
    # Same symlink-skip + containment policy as the artefact legs
    # below: run dirs are agent-writable, and merge_sarif READS every
    # path it is given — a symlinked *.sarif (or a link in the sca/
    # path component) would pull out-of-run content into merged.sarif.
    sarif_paths: list[str] = []
    for run_dir in run_dirs:
        run_root = run_dir.resolve()
        candidates = list(run_dir.glob("*.sarif"))
        sca_dir = run_dir / "sca"
        if sca_dir.is_dir() and not sca_dir.is_symlink():
            candidates.extend(sca_dir.glob("*.sarif"))
        for sarif_file in candidates:
            if not stat.S_ISREG(sarif_file.lstat().st_mode):
                logger.debug("Skipping non-regular SARIF in merge: %s",
                             sarif_file)
                continue
            if not _resolves_inside(sarif_file, run_root):
                logger.debug(
                    "Skipping SARIF resolving outside run dir: %s",
                    sarif_file,
                )
                continue
            sarif_paths.append(str(sarif_file))

    sarif_files_merged = len(sarif_paths)
    if sarif_paths:
        merged_sarif = merge_sarif(sarif_paths)
        save_json(output_dir / "merged.sarif", merged_sarif)

    # --- Copy unknown artefacts ---
    # Run directories are agent-writable, so symlinks are skipped
    # rather than dereferenced — matching the export policy
    # (core/project/export.py) so merge cannot pull content from
    # outside the run directory into the merged output.
    artefacts_preserved = 0
    copy_file = _regular_copier()
    # Preserve frozen report histories separately from merged-domain evidence.
    # Root mirrors cannot identify which source snapshot they belong to, and
    # copying them over one another would destroy the only regeneration input.
    for run_dir in run_dirs:
        history = run_dir / ".reporting"
        if not history.is_dir() or history.is_symlink():
            continue
        key = _hashlib.sha256(str(run_dir.resolve()).encode()).hexdigest()[:20]
        bundle = output_dir / "report-histories" / key
        if bundle.exists():
            continue
        bundle.mkdir(parents=True)
        shutil.copytree(history, bundle / ".reporting", symlinks=True,
                        copy_function=copy_file, ignore=_ignore_copy_nodes)
        for name in ("reporting-manifest.json", ".raptor-imported.json"):
            source = run_dir / name
            if source.is_file() and not source.is_symlink():
                copy_file(source, bundle / name)
        save_json(bundle / "source.json", {"source_run": str(run_dir), "imported": origins_by_run[str(run_dir)],
                                           "note": "Copied report claims; digests do not authenticate verdicts"})
        artefacts_preserved += 1
    for run_dir in run_dirs:
        if not run_dir.is_dir():
            continue
        run_root = run_dir.resolve()
        for item in run_dir.iterdir():
            if item.is_symlink():
                logger.debug("Skipping symlink in merge: %s", item)
                continue
            if not stat.S_ISREG(item.lstat().st_mode):
                continue
            if _is_transient_artefact(item):
                continue
            if _is_known_file(item.name):
                continue
            if item.name.startswith("raptor-rootfs-") and \
                    item.name.endswith(".tar"):
                # Orphaned image-export staging tar (multi-GB; a crash
                # mid-export leaves it, the exporter's finally removes
                # it on every normal path) — never merge-duplicate it.
                logger.debug("Skipping rootfs staging tar in merge: %s",
                             item)
                continue
            if not _resolves_inside(item, run_root):
                logger.debug(
                    "Skipping artefact resolving outside run dir: %s", item
                )
                continue

            dest = output_dir / item.name
            if os.path.lexists(dest):
                # Rename on collision: append source date, then a
                # numeric counter if the date-tagged path itself
                # collides. Pre-fix the date-only rename collided
                # silently when two source runs shared the same
                # date_tag (two runs the same day, or two runs
                # sharing a content-derived hash from
                # `_extract_date_from_dir`'s fallback) — `shutil.copy2`
                # then OVERWROTE the earlier-renamed file without
                # warning, losing the first run's artefact.
                stem = item.stem
                suffix = item.suffix
                date_tag = _extract_date_from_dir(run_dir)
                dest = _uniquify(output_dir, stem, date_tag, suffix)

            copy_file(item, dest)
            artefacts_preserved += 1

    # Copy unknown subdirectories
    for run_dir in run_dirs:
        if not run_dir.is_dir():
            continue
        run_root = run_dir.resolve()
        for item in run_dir.iterdir():
            if item.is_symlink():
                logger.debug("Skipping symlink in merge: %s", item)
                continue
            if not item.is_dir():
                continue
            if item.name.startswith("."):
                continue
            if item.name == "afl-rootfs":
                # An operator-kept env-build rootfs (--keep-env-rootfs)
                # is a multi-GB exported image tree — campaign
                # substrate, not an analysis artefact.
                logger.debug("Skipping kept env rootfs in merge: %s",
                             item)
                continue
            if not _resolves_inside(item, run_root):
                logger.debug(
                    "Skipping artefact resolving outside run dir: %s", item
                )
                continue
            dest = output_dir / item.name
            if os.path.lexists(dest):
                # Rename on collision: same date-tag-then-counter
                # uniquifier as the file path above. Pre-fix the
                # date-only rename collided with the previous
                # iteration's renamed dir; the `if not dest.exists()`
                # guard then SILENTLY DROPPED the copy — the source
                # dir's content disappeared from the merged output
                # entirely.
                date_tag = _extract_date_from_dir(run_dir)
                dest = _uniquify(output_dir, item.name, date_tag, "")
            # symlinks=True preserves symlinks inside the tree as
            # symlinks instead of dereferencing them into regular-file
            # copies of out-of-run content; ignore_dangling_symlinks
            # keeps a broken link from aborting the whole merge.
            shutil.copytree(
                str(item), str(dest),
                symlinks=True, ignore_dangling_symlinks=True,
                copy_function=copy_file, ignore=_ignore_copy_nodes,
            )
            artefacts_preserved += 1

    vuln_count = _count_vulns(merged)

    stats = {
        "runs_merged": len(run_dirs),
        "total_findings": total_findings,
        "unique_findings": len(merged),
        "unique_vulns": vuln_count,
        "sarif_files_merged": sarif_files_merged,
        "artefacts_preserved": artefacts_preserved,
        "readjudication_queued": readjudication_queued,
    }

    # Documented convention (_finding_key docstring): "N findings (M
    # vulns)". Pre-fix the override relabelled the LOGICAL-vuln count
    # as "findings", contradicting the actual merged count.
    findings_label = f"{len(merged)} findings"
    if vuln_count != len(merged):
        findings_label = f"{len(merged)} findings ({vuln_count} vulns)"

    logger.info(
        "Merged %s runs: %s, %s SARIF files, %s artefacts", len(run_dirs), findings_label, sarif_files_merged, artefacts_preserved
    )

    return stats
