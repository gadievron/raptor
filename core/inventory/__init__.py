"""Shared source inventory for RAPTOR analysis skills.

Provides language-aware file enumeration, code item extraction (functions,
globals, macros, classes), SHA-256 checksumming, SLOC counting, and
cumulative coverage tracking.

Usage:
    from core.inventory import build_inventory, get_coverage_stats

    inventory = build_inventory("/path/to/repo", "/path/to/output")
    stats = get_coverage_stats(inventory)
"""

from .builder import build_inventory
from .coverage import format_coverage_summary, get_coverage_stats, update_coverage
from .diff import compare_inventories
from .exclusions import (
    DEFAULT_EXCLUDES,
    GENERATED_MARKERS,
    binary_probe_verdict,
    is_binary_file,
    is_generated_file,
    match_exclusion_reason,
    should_exclude,
)
from .extractors import (
    _REGEX_EXTRACTORS as EXTRACTORS,  # Backward compat
)
from .extractors import (
    KIND_CLASS,
    KIND_CONSTANT_MACRO,
    KIND_DECLARATION,
    KIND_FUNCTION,
    KIND_GLOBAL,
    KIND_MACRO,
    CExtractor,
    CodeItem,
    FunctionInfo,
    FunctionMetadata,
    GenericExtractor,
    GoExtractor,
    JavaExtractor,
    JavaScriptExtractor,
    PythonExtractor,
    _get_ts_languages,
    count_sloc,
    extract_functions,
    extract_items,
)
from .languages import LANGUAGE_MAP, detect_language
from .lookup import lookup_function, normalise_path
import errno
import logging
from core.atomic_fs import rename_without_replace
from core.atomic_fs.fs_lock import release_flock_fd
import os
import re
from collections.abc import Callable, Iterator
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# Public re-export surface. Each name below is imported above purely
# to make `from core.inventory import X` work for downstream callers
# (packages/exploitability_validation, the validation tests, the
# CodeQL prefilter). Without `__all__`, ruff F401 flags them all as
# "unused import"; with it, ruff recognises the re-export intent and
# `from core.inventory import *` exposes exactly this list.
# Sorted (RUF022); the import statements above show which submodule
# each name comes from. `save_checklist` / `read_checklist` /
# `update_checklist` / `get_items` are module-level functions defined
# below — included here because they're part of the public surface too.
__all__ = [
    "DEFAULT_EXCLUDES",
    "EXTRACTORS",
    "GENERATED_MARKERS",
    "KIND_CLASS",
    "KIND_CONSTANT_MACRO",
    "KIND_DECLARATION",
    "KIND_FUNCTION",
    "KIND_GLOBAL",
    "KIND_MACRO",
    "LANGUAGE_MAP",
    "CExtractor",
    "ChecklistBudgetExceededError",
    "ChecklistIntegrityError",
    "CodeItem",
    "FunctionInfo",
    "FunctionMetadata",
    "GenericExtractor",
    "GoExtractor",
    "JavaExtractor",
    "JavaScriptExtractor",
    "PythonExtractor",
    "_get_ts_languages",
    "build_inventory",
    "checklist_exists",
    "compare_inventories",
    "count_sloc",
    "detect_language",
    "ensure_runlocal_checklist",
    "extract_functions",
    "extract_items",
    "format_coverage_summary",
    "get_coverage_stats",
    "get_items",
    "binary_probe_verdict",
    "is_binary_file",
    "is_generated_file",
    "iter_checklist_items",
    "lookup_function",
    "match_exclusion_reason",
    "normalise_path",
    "read_checklist",
    "read_checklist_meta",
    "save_checklist",
    "should_exclude",
    "update_checklist",
    "update_coverage",
]



def get_items(file_entry):
    """Read code items from a file entry. Handles both old and new format.

    Old format: file_entry["functions"] (list of function dicts)
    New format: file_entry["items"] (list of CodeItem dicts with "kind" field)
    """
    return file_entry.get("items", file_entry.get("functions", [])) or []


def iter_checklist_items(
    checklist: Any,
    *, require_complete: bool = False,
) -> "Iterator[tuple[str, dict, dict]]":
    """Single authority for walking ``checklist["files"][*]`` items.

    Yields ``(file_path, file_entry, item)`` for every code item in a
    checklist/inventory dict — the shape ``build_inventory`` emits and
    ``read_checklist`` returns (``{"files": [{"path": ..., "items":
    [...]}]}``). File records carry ``path`` with a ``file`` fallback
    for older artifacts; item lists live under ``items`` with a
    ``functions`` fallback (via :func:`get_items`). Non-dict file
    records and items are skipped: every consumer immediately calls
    ``.get`` on both, so yielding junk rows only converts a walk into
    a crash.

    *checklist* may also be an output DIRECTORY (str / PathLike): the
    walk then streams the on-disk checklist with at most ONE shard's
    file entries in memory at a time when the directory holds the
    sharded ``checklist/`` layout (single-file checklists load whole,
    exactly like ``read_checklist``). The streaming path holds the
    checklist flock for the duration of the walk — do not read or
    write the same checklist through the accessors from inside the
    loop (flock self-deadlock). With ``require_complete=True``, an
    unreadable/refused disk frame or shard raises ChecklistIntegrityError
    instead of ending a partial walk. Consumers must finish traversal
    successfully before publishing totals; already yielded rows are not
    a complete inventory when an error follows. Default behaviour is unchanged.

    Consumers joining on the checklist shape must walk through this
    function rather than hand-rolling the two-level read — flat
    top-level ``items`` reads silently see nothing on real artifacts.
    """
    if isinstance(checklist, (str, os.PathLike)):
        yield from _iter_checklist_items_from_dir(checklist, require_complete=require_complete)  # type: ignore[arg-type]
        return
    yield from _iter_items_of(checklist)


def _iter_items_of(checklist: Any) -> "Iterator[tuple[str, dict, dict]]":
    """The in-memory two-level walk shared by both iterator inputs."""
    if not isinstance(checklist, dict):
        return
    for file_entry in checklist.get("files", []) or []:
        if not isinstance(file_entry, dict):
            continue
        file_path = file_entry.get("path", file_entry.get("file", ""))
        for item in get_items(file_entry):
            if not isinstance(item, dict):
                continue
            yield file_path, file_entry, item  # type: ignore[misc]


# checklist.json is read-modify-written many times per run and
# tracks target size (measured 11.6-35.9 MB on big targets) — the
# checklist budget class.
_MAX_CHECKLIST_BYTES = 256 * 1024 * 1024

# ── Sharded checklist layout ─────────────────────────────────────────
#
# Inventories whose single-file serialisation exceeds the reader
# budget are stored as a ``checklist/`` DIRECTORY next to the
# ``checklist.json`` slot: an ``index.json`` manifest (schema version,
# top-level metadata, totals, per-shard {path, file_count, item_count,
# sloc, sha256, bytes}) plus one ``shard-*.json`` file per shard, each
# holding ``{"files": [...]}``. The in-memory shape is unchanged —
# ``read_checklist`` returns the same merged dict either way, and the
# single-file form stays valid forever. ``index.json`` presence is the
# ONLY discriminator between the two forms.
#
# Integrity contract: every shard's recorded sha256 is verified on
# load; shard paths from the index are constrained dir-local (name
# charset only — no separators, never ``..``); index and shard opens
# go through ``core.source.open_regular`` (O_NOFOLLOW + regular-file
# check on the opened fd), and the accessors' flock covers sharded
# reads and writes exactly like single-file ones.
#
# Frame authentication: BOTH on-disk forms carry an HMAC frame token
# (``index.json`` top level for sharded, document top level for
# single-file) minted at the write chokepoint and verified by every
# accessor read — see ``core.inventory.checklist_frame_mac`` for the tier
# semantics (verified / tampered fails closed / unstamped and
# relocated demote to the legacy tier).

CHECKLIST_DIR_NAME = "checklist"
CHECKLIST_INDEX_NAME = "index.json"

# Index schema. Version 1: additive changes keep 1; breaking changes
# bump. Readers refuse unknown versions loudly.
CHECKLIST_INDEX_SCHEMA_VERSION = 1

# The index is per-shard rows plus the checklist's top-level metadata
# (which can carry sizeable enrichment blocks); 64 MiB is orders of
# magnitude above any real index while keeping a planted one bounded.
_MAX_CHECKLIST_INDEX_BYTES = 64 * 1024 * 1024

# Per-shard read cap: one shard is what the streaming iterator holds
# in memory, so it inherits the single-file reader budget.
_MAX_CHECKLIST_SHARD_BYTES = _MAX_CHECKLIST_BYTES

# Aggregate cap across a sharded checklist's declared shard bytes.
# Trade-off, both directions: LOWER re-creates the wall sharding
# exists to remove (a measured kernel-scale full-tree inventory was
# ~2.8 GB); HIGHER hands a hostile index a bigger whole-load OOM
# lever for the consumers that still merge the full dict
# (read_checklist — walk-shaped consumers stream instead). 16x the
# single-file budget (4 GiB) covers the largest observed artifact
# with headroom.
_MAX_CHECKLIST_TOTAL_BYTES = 16 * _MAX_CHECKLIST_BYTES

# Shard-count bound for a loadable index. Real sharded inventories at
# the 64 MiB writer target need ~1 shard per 64 MiB — the total-bytes
# cap above implies at most 64 full shards, so 1024 tolerates very
# uneven packing while bounding a hostile index's fan-out.
_MAX_CHECKLIST_SHARDS = 1024

# Dir-local shard names only: fixed prefix/suffix, conservative
# charset (no path separators, so ``..`` cannot form a traversal),
# bounded length. Same validation class as the annotations store.
_CHECKLIST_SHARD_NAME_RE = re.compile(
    r"^shard-[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.json$"
)


class ChecklistIntegrityError(ValueError):
    """A sharded checklist failed its integrity contract — unreadable
    or unvalidatable index, non-dir-local shard path, shard byte-size
    mismatch, or sha256 mismatch. Read-only consumers degrade to
    ``{}`` (loudly); read-modify-write refuses (a transform over a
    partial or forged view must never replace the stored artifact)."""


def _sharded_dir_for(checklist_path: "Path") -> "Path":
    """The sharded layout directory for a resolved checklist.json slot."""
    return checklist_path.parent / CHECKLIST_DIR_NAME


def _sharded_index_path(checklist_path: "Path") -> "Path":
    return _sharded_dir_for(checklist_path) / CHECKLIST_INDEX_NAME


def _read_file_hardened(
    path: "Path", max_bytes: int, what: str, *, original_record_out=None,
) -> bytes:
    """Bounded O_NOFOLLOW read of an index/shard file.

    Raises :class:`ChecklistIntegrityError` on refusal (missing,
    non-regular, symlink, over *max_bytes*) — sharded components are
    referenced by the index, so an unreadable one is an integrity
    failure, not an absent optional file.
    """
    if original_record_out is not None:
        from core.audit._record_input import read_original_record_bytes
        return read_original_record_bytes(
            path, out_dir=original_record_out, max_bytes=max_bytes, nofollow=True,
        )
    from core.source import read_bytes_capped

    read = read_bytes_capped(path, max_bytes)
    if read is None:
        raise ChecklistIntegrityError(
            f"{what} at {path} is missing or refused the hardened "
            f"read (non-regular file or symlink)"
        )
    data, truncated = read
    if truncated:
        raise ChecklistIntegrityError(
            f"{what} at {path} exceeds its {max_bytes}-byte budget"
        )
    return data


def _load_checklist_index(
    index_path: "Path",
    *, frame_sink: "Callable[[str], None] | None" = None, original_record_out=None,
) -> dict[str, Any]:
    """Load + validate ``checklist/index.json``.

    Raises :class:`ChecklistIntegrityError` on any violation of the
    index contract (see the layout note above). ``frame_sink``
    receives the frame provenance tier once computed (reported even
    for a TAMPERED frame, just before the refusal raises) — same
    contract as :func:`_single_file_frame_gate`.
    """
    from core.json import loads

    raw = (_read_file_hardened(
        index_path, _MAX_CHECKLIST_INDEX_BYTES, "checklist index",

    ) if original_record_out is None else _read_file_hardened(
        index_path, _MAX_CHECKLIST_INDEX_BYTES, "checklist index",
        original_record_out=original_record_out,
    ))
    try:
        index = loads(raw)
    except Exception as exc:  # noqa: BLE001 — intake containment boundary
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} failed to parse: {exc}"
        ) from exc
    if not isinstance(index, dict):
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} is not a JSON object"
        )
    version = index.get("schema_version")
    if (not isinstance(version, int) or isinstance(version, bool)
            or version != CHECKLIST_INDEX_SCHEMA_VERSION):
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} has unknown "
            f"schema_version={version!r}; this reader supports "
            f"{CHECKLIST_INDEX_SCHEMA_VERSION} only"
        )
    shards = index.get("shards")
    if not isinstance(shards, list) or not shards:
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} carries no shard list"
        )
    if len(shards) > _MAX_CHECKLIST_SHARDS:
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} declares {len(shards)} "
            f"shards (over the {_MAX_CHECKLIST_SHARDS}-shard bound)"
        )
    if not isinstance(index.get("meta"), dict):
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} has no metadata object"
        )
    seen: set[str] = set()
    total_declared = 0
    for row in shards:
        if not isinstance(row, dict):
            raise ChecklistIntegrityError(
                f"checklist index at {index_path}: non-object shard row"
            )
        name = row.get("path")
        if (not isinstance(name, str)
                or not _CHECKLIST_SHARD_NAME_RE.match(name)):
            raise ChecklistIntegrityError(
                f"checklist index at {index_path}: shard path "
                f"{name!r} is not a dir-local shard name"
            )
        if name in seen:
            raise ChecklistIntegrityError(
                f"checklist index at {index_path}: duplicate shard "
                f"path {name!r}"
            )
        seen.add(name)
        size = row.get("bytes")
        if (not isinstance(size, int) or isinstance(size, bool)
                or not (0 < size <= _MAX_CHECKLIST_SHARD_BYTES)):
            raise ChecklistIntegrityError(
                f"checklist index at {index_path}: shard {name} "
                f"declares invalid byte size {size!r}"
            )
        total_declared += size
        digest = row.get("sha256")
        if not (isinstance(digest, str)
                and re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ChecklistIntegrityError(
                f"checklist index at {index_path}: shard {name} "
                f"carries no valid sha256"
            )
    if total_declared > _MAX_CHECKLIST_TOTAL_BYTES:
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} declares "
            f"{total_declared} total shard bytes (over the "
            f"{_MAX_CHECKLIST_TOTAL_BYTES}-byte aggregate budget)"
        )
    # Frame authentication (every sharded read routes through here).
    # The slot binding is DERIVED from the reader's own resolved
    # location (<slot>/checklist/index.json), never read from the
    # artifact. Tampered fails closed; unstamped/relocated demote to
    # the legacy tier with a warning.
    from . import checklist_frame_mac

    provenance = (checklist_frame_mac.frame_provenance(
        index, checklist_frame_mac.frame_binding(index_path.parent.parent),
        checklist_frame_mac.FORM_SHARDED) if original_record_out is None else
        checklist_frame_mac.frame_provenance(
            index, _record_frame_binding(index_path.parent.parent, original_record_out),
            checklist_frame_mac.FORM_SHARDED, original_record_out=original_record_out))
    if frame_sink is not None:
        frame_sink(provenance)
    if provenance == checklist_frame_mac.FRAME_TAMPERED:
        raise ChecklistIntegrityError(
            f"checklist index at {index_path} FAILED frame "
            f"authentication — its integrity token does not match the "
            f"manifest (in-place edit or forged frame); rebuild the "
            f"inventory to restore it"
        )
    if provenance in (checklist_frame_mac.FRAME_UNSTAMPED,
                      checklist_frame_mac.FRAME_RELOCATED):
        checklist_frame_mac.warn_demoted_frame(
            index_path, provenance, "checklist index")
    return index


def _read_shard_files(
    shard_dir: "Path", row: dict[str, Any], *, original_record_out=None,
) -> list[Any]:
    """Read + verify one shard, returning its ``files`` list.

    The declared byte size and sha256 are verified against the exact
    bytes read; any mismatch raises :class:`ChecklistIntegrityError`.
    """
    import hashlib

    from core.json import loads

    name = row["path"]
    declared = row["bytes"]
    data = (_read_file_hardened(
        shard_dir / name, declared, f"checklist shard {name}",

    ) if original_record_out is None else _read_file_hardened(
        shard_dir / name, declared, f"checklist shard {name}",
        original_record_out=original_record_out,
    ))
    if len(data) != declared:
        raise ChecklistIntegrityError(
            f"checklist shard {name}: {len(data)} bytes on disk, "
            f"index declares {declared}"
        )
    digest = hashlib.sha256(data).hexdigest()
    if digest != row["sha256"]:
        raise ChecklistIntegrityError(
            f"checklist shard {name}: sha256 mismatch (index "
            f"{row['sha256'][:12]}…, on-disk {digest[:12]}…)"
        )
    try:
        doc = loads(data)
    except Exception as exc:  # noqa: BLE001 — intake containment boundary
        raise ChecklistIntegrityError(
            f"checklist shard {name} failed to parse: {exc}"
        ) from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), list):
        raise ChecklistIntegrityError(
            f"checklist shard {name} is not a "
            '{"files": [...]}-shaped document'
        )
    return doc["files"]


def _load_sharded_checklist(
    checklist_path: "Path",
    *, frame_sink: "Callable[[str], None] | None" = None, original_record_out=None,
) -> dict[str, Any]:
    """Merge a sharded checklist back into the single in-memory dict.

    Raises :class:`ChecklistIntegrityError` on any contract violation.
    Callers hold the checklist flock. ``frame_sink``: see
    :func:`_load_checklist_index`.
    """
    shard_dir = _sharded_dir_for(checklist_path)
    index = (_load_checklist_index(
        shard_dir / CHECKLIST_INDEX_NAME, frame_sink=frame_sink,
        ) if original_record_out is None else _load_checklist_index(
        shard_dir / CHECKLIST_INDEX_NAME, frame_sink=frame_sink,
        original_record_out=original_record_out))
    merged: dict[str, Any] = dict(index["meta"])
    files: list[Any] = []
    for row in index["shards"]:
        files.extend((_read_shard_files(shard_dir, row, ) if original_record_out is None else _read_shard_files(shard_dir, row, original_record_out=original_record_out)))
    merged["files"] = files
    return merged


# ── Sharded writer ───────────────────────────────────────────────────

def _entry_path_of(entry: Any) -> str:
    if isinstance(entry, dict):
        value = entry.get("path", entry.get("file", ""))
        return value if isinstance(value, str) else ""
    return ""


def _compact_bytes(obj: Any) -> int:
    from core.json import dumps_artifact
    return len(dumps_artifact(obj, indent=None).encode("utf-8"))


def _plan_checklist_shards(
    files: list[Any], budget: int,
) -> list[tuple[str, list[int]]]:
    """Greedy bin-packing of file entries into per-shard index lists.

    Shard key is MEASURED size, not fixed directory depth: units start
    at directory subtrees and split one path level deeper whenever a
    subtree exceeds the budget — as deep as the data demands. A
    degenerate single directory whose DIRECT entries still exceed the
    budget is hash-suffix split. Units are then first-fit-decreasing
    packed so many small subtrees share a shard. Returns
    ``[(label, entry_indices), ...]`` — labels stay path-derived for
    inspectability; the index manifest is the authority.

    Raises :class:`ChecklistBudgetExceededError` for a single entry
    whose own serialisation exceeds the per-shard reader budget: no
    split can make it loadable, so failing fast at the write site
    (where excluding or scoping the offending file is cheap advice)
    beats emitting a shard every reader refuses.
    """
    import hashlib

    sizes = [_compact_bytes(e) + 1 for e in files]  # +1 comma/framing
    for i, size in enumerate(sizes):
        if size > _MAX_CHECKLIST_SHARD_BYTES - 64:
            raise ChecklistBudgetExceededError(
                f"checklist entry for {_entry_path_of(files[i])!r} "
                f"serialises to {size} bytes — over the "
                f"{_MAX_CHECKLIST_SHARD_BYTES}-byte per-shard reader "
                f"budget, so no sharding can store it. Exclude the "
                f"file from the inventory (builder exclude patterns) "
                f"or scope the build past it."
            )

    def _component(path: str, depth: int) -> str:
        parts = [p for p in path.split("/") if p]
        # Entries AT this depth (or path-less rows) fall into the
        # leaf bucket "" — they cannot descend further.
        return parts[depth] if depth < len(parts) - 1 else ""

    def _split(idxs: list[int], depth: int,
               prefix: str) -> list[tuple[str, list[int], int]]:
        total = sum(sizes[i] for i in idxs)
        if total <= budget:
            return [(prefix or "root", idxs, total)]
        groups: dict[str, list[int]] = {}
        for i in idxs:
            groups.setdefault(
                _component(_entry_path_of(files[i]), depth), []
            ).append(i)
        units: list[tuple[str, list[int], int]] = []
        for key in sorted(groups):
            members = groups[key]
            label = f"{prefix}/{key}" if prefix and key else (key or prefix)
            subtotal = sum(sizes[i] for i in members)
            if subtotal <= budget:
                units.append((label or "root", members, subtotal))
            elif key:
                units.extend(_split(members, depth + 1, label))
            else:
                # Degenerate single directory: its direct entries
                # alone exceed the budget — hash-suffix split.
                units.extend(_hash_split(members, label or "root"))
        return units

    def _hash_split(idxs: list[int],
                    label: str) -> list[tuple[str, list[int], int]]:
        ordered = sorted(idxs, key=lambda i: (
            hashlib.sha256(
                _entry_path_of(files[i]).encode(
                    "utf-8", "surrogateescape")).hexdigest(), i))
        out: list[tuple[str, list[int], int]] = []
        bucket: list[int] = []
        bucket_size = 0
        for i in ordered:
            if bucket and bucket_size + sizes[i] > budget:
                out.append((f"{label}-h{len(out):02d}", bucket, bucket_size))
                bucket, bucket_size = [], 0
            bucket.append(i)
            bucket_size += sizes[i]
        if bucket:
            out.append((f"{label}-h{len(out):02d}", bucket, bucket_size))
        return out

    units = _split(list(range(len(files))), 0, "")
    # First-fit-decreasing pack: many small subtrees share a shard.
    bins: list[list[tuple[str, list[int], int]]] = []
    bin_sizes: list[int] = []
    for unit in sorted(units, key=lambda u: (-u[2], u[0])):
        for b, used in enumerate(bin_sizes):
            if used + unit[2] <= budget:
                bins[b].append(unit)
                bin_sizes[b] += unit[2]
                break
        else:
            bins.append([unit])
            bin_sizes.append(unit[2])
    plan: list[tuple[str, list[int]]] = []
    for contents in bins:
        # Largest unit names the bin; entries keep build order.
        label = contents[0][0]
        idxs = sorted(i for _, members, _ in contents for i in members)
        plan.append((label, idxs))
    plan.sort(key=lambda p: (p[1][0] if p[1] else 0))
    return plan


def _shard_file_name(label: str, seq: int) -> str:
    """Path-derived, dir-local shard file name (index is authority)."""
    sanitized = re.sub(r"[^A-Za-z0-9_-]+", "_", label).strip("_")[:48]
    if not sanitized or not sanitized[0].isalnum():
        sanitized = f"x{sanitized}" if sanitized else "root"
    return f"shard-{sanitized}-{seq:03d}.json"


def _remove_retired_entry(path: "Path") -> bool:
    """Reclaim an owned retired entry without following symlinks."""
    import stat
    from core.atomic_fs import rmtree_hardened

    try:
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            removed = rmtree_hardened(path)
        else:
            path.unlink()
            removed = True
    except FileNotFoundError:
        return True
    except OSError:
        logger.warning("checklist cleanup failed for %s", path, exc_info=True)
        return False
    if not removed:
        logger.warning("checklist cleanup incomplete for %s", path)
    return removed


def _sweep_retired_dirs(parent: "Path") -> None:
    """Reclaim up to 16 old swap entries under the held checklist lock.

    Age starts at retirement (ctime), with a one-hour recovery grace.
    Fresh entries and failed removals do not consume the reclaim quota.
    """
    import math
    import time

    now = time.time()
    if not math.isfinite(now):
        return
    cutoff = now - 3600
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    retired = []
    for path in entries:
        if not path.name.startswith((".checklist-tmp-", ".checklist-stale-")):
            continue
        try:
            age = path.lstat().st_ctime
        except OSError:
            continue
        if math.isfinite(age) and age <= cutoff:
            retired.append((age, path.name, path))
    removed = 0
    for _, _, path in sorted(retired):
        if _remove_retired_entry(path):
            removed += 1
            if removed >= 16:
                break


def _retired_name(parent: "Path", kind: str) -> "Path":
    import time
    return parent / (
        f".checklist-{kind}-{os.getpid()}-{time.monotonic_ns():x}")


def _publish_checklist_form(
    checklist_path: "Path", staged: "Path", *, sharded: bool,
) -> None:
    """Publish a staged form, restoring the old directory on failure.

    Readers and writers hold the same lock across the retirement and
    publication renames. Cleanup after publication is best-effort: residue
    must not turn a committed checklist into a reported write failure.
    """
    final_dir = _sharded_dir_for(checklist_path)
    stale = None
    previous_identity = None
    try:
        if os.path.lexists(final_dir):
            previous = final_dir.lstat()
            previous_identity = (previous.st_dev, previous.st_ino)
            stale = _retired_name(checklist_path.parent, "stale")
            rename_without_replace(final_dir, stale)
        if sharded:
            rename_without_replace(staged, final_dir)
        else:
            os.replace(staged, checklist_path)
    except BaseException:
        if stale is not None and previous_identity is not None:
            try:
                retired = stale.lstat()
            except FileNotFoundError:
                pass  # Retirement did not complete.
            except BaseException:
                logger.warning("could not inspect previous checklist at %s", stale, exc_info=True)
            else:
                if (retired.st_dev, retired.st_ino) == previous_identity:
                    try:
                        rename_without_replace(stale, final_dir)
                    except BaseException:
                        logger.warning("could not restore previous checklist at %s", stale, exc_info=True)
                else:
                    logger.warning("refusing unrelated checklist recovery entry at %s", stale)
        raise
    if sharded:
        try:
            checklist_path.unlink(missing_ok=True)
        except OSError:
            logger.warning("could not remove superseded checklist file %s",
                           checklist_path, exc_info=True)
    if stale is not None:
        _remove_retired_entry(stale)


def _write_sharded_checklist(
    checklist_path: "Path", data: dict[str, Any],
) -> None:
    """Emit the sharded ``checklist/`` layout, atomically.

    Shards and index are staged in a temp directory beside the slot,
    then swapped in with directory renames (existing dir renamed
    aside first, staged dir renamed in, single-file form removed —
    ``index.json`` presence flips the discriminator to the NEW data
    the instant the staged dir lands). Callers hold the flock.
    """
    import hashlib
    from core.run.scratch import scratch_dir
    from datetime import datetime, timezone

    from core.artifacts.provenance import stamp_provenance
    from core.atomic_fs import write_text_atomically
    from core.json import dumps_artifact

    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, list):
        raise ChecklistBudgetExceededError(
            f"refusing to write {checklist_path}: the serialised "
            f"checklist exceeds the {_MAX_CHECKLIST_BYTES}-byte "
            f"single-file budget and carries no 'files' list to shard."
        )
    from . import checklist_frame_mac

    # The frame token never rides into the index meta: a stale
    # single-file token surviving a single-file→sharded transition
    # would sit inside the MAC-covered manifest looking like a live
    # stamp. The sharded form's own token is minted over the index
    # document below.
    meta = {k: v for k, v in data.items()
            if k not in ("files", checklist_frame_mac.FRAME_TOKEN_KEY)}
    plan = _plan_checklist_shards(files, _CHECKLIST_SHARD_TARGET_BYTES)

    parent = checklist_path.parent
    with scratch_dir(".checklist-tmp-", dir=parent, keepalive=True) as workspace:
        tmp_dir = workspace / "next"
        tmp_dir.mkdir()
        rows: list[dict[str, Any]] = []
        for seq, (label, idxs) in enumerate(plan):
            shard_files = [files[i] for i in idxs]
            content = (
                dumps_artifact({"files": shard_files}, indent=None) + "\n"
            ).encode("utf-8")
            name = _shard_file_name(label, seq)
            write_text_atomically(
                tmp_dir / name, content.decode("utf-8"),
                tmp_prefix=".~shard-",
            )
            rows.append({
                "path": name,
                "file_count": len(shard_files),
                "item_count": sum(
                    len(get_items(e)) for e in shard_files
                    if isinstance(e, dict)),
                "sloc": sum(
                    e.get("sloc", 0) for e in shard_files
                    if isinstance(e, dict)
                    and isinstance(e.get("sloc"), int)),
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            })
        index_doc: dict[str, Any] = {
            "schema_version": CHECKLIST_INDEX_SCHEMA_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "meta": meta,
            "totals": {
                "files": sum(r["file_count"] for r in rows),
                "items": sum(r["item_count"] for r in rows),
                "sloc": sum(r["sloc"] for r in rows),
                "bytes": sum(r["bytes"] for r in rows),
            },
            "shards": rows,
        }
        stamp_provenance(index_doc, "core-inventory", untrusted=False,
                         overwrite_generator=False)
        # Frame token over the finished manifest (provenance stamp
        # included): shard-content authenticity chains through the
        # MAC-covered per-shard sha256 rows. mint None (no usable
        # key) persists unstamped — readers then apply legacy tier.
        token = checklist_frame_mac.mint_frame(
            index_doc, checklist_frame_mac.frame_binding(checklist_path.parent),
            checklist_frame_mac.FORM_SHARDED)
        if token is not None:
            index_doc[checklist_frame_mac.FRAME_TOKEN_KEY] = token
        index_content = dumps_artifact(index_doc) + "\n"
        if len(index_content.encode("utf-8")) > _MAX_CHECKLIST_INDEX_BYTES:
            raise ChecklistBudgetExceededError(
                f"refusing to write {checklist_path}: the checklist's "
                f"top-level metadata alone serialises past the "
                f"{_MAX_CHECKLIST_INDEX_BYTES}-byte index budget — "
                f"shed or shrink the metadata payloads."
            )
        write_text_atomically(
            tmp_dir / CHECKLIST_INDEX_NAME, index_content,
            tmp_prefix=".~shard-",
        )

        _publish_checklist_form(checklist_path, tmp_dir, sharded=True)
    _sweep_retired_dirs(parent)


def _write_checklist_locked(
    checklist_path: "Path", data: Any,
) -> None:
    """Single write chokepoint under the held flock: measure, then
    store single-file (within the reader budget) or sharded (above
    it). Both forms land atomically; whichever form is superseded is
    retired so ``index.json`` presence stays an unambiguous
    discriminator.
    """
    import stat

    from core.atomic_fs import write_text_atomically
    from core.json import dumps_artifact

    from . import checklist_frame_mac

    token: dict[str, str] | None = None
    if isinstance(data, dict):
        # Strip any stale or planted frame token FIRST: a token
        # riding in on the input document must never be re-serialised
        # as if this chokepoint had freshly minted it.
        data.pop(checklist_frame_mac.FRAME_TOKEN_KEY, None)
        token = checklist_frame_mac.mint_frame(
            data, checklist_frame_mac.frame_binding(checklist_path.parent),
            checklist_frame_mac.FORM_SINGLE)
    try:
        if token is not None:
            data[checklist_frame_mac.FRAME_TOKEN_KEY] = token
        content = dumps_artifact(data) + "\n"
    finally:
        # The token is serialisation-local: the caller's dict must
        # read back equal to what it saved (readers pop the token),
        # and the sharded writer below mints its own sharded-form
        # token over the index instead.
        if token is not None:
            data.pop(checklist_frame_mac.FRAME_TOKEN_KEY, None)
    size = len(content.encode("utf-8"))
    # Switch-over point is the reader budget itself: lower would
    # shard artifacts every reader loads fine (more moving parts for
    # nothing), higher would write single files the readers refuse at
    # their fstat gate.
    if size > _MAX_CHECKLIST_BYTES:
        _write_sharded_checklist(checklist_path, data)
        return
    # Within budget: the measured serialisation IS save_json's exact
    # output (same encoder arms + newline), so write it directly —
    # no second serialisation pass.
    shard_dir = _sharded_dir_for(checklist_path)
    if os.path.lexists(shard_dir):
        from core.run.scratch import scratch_dir
        try:
            previous = checklist_path.lstat()
        except FileNotFoundError:
            previous = None
        mode = (stat.S_IMODE(previous.st_mode) if previous is not None
                and stat.S_ISREG(previous.st_mode) else None)
        with scratch_dir(".checklist-tmp-", dir=checklist_path.parent, keepalive=True) as scratch:
            staged = scratch / "checklist.json"
            write_text_atomically(staged, content, mode=mode,
                                  tmp_prefix=".~savejson-")
            _publish_checklist_form(checklist_path, staged, sharded=False)
    else:
        write_text_atomically(checklist_path, content,
                              tmp_prefix=".~savejson-")
    _sweep_retired_dirs(checklist_path.parent)


class ChecklistBudgetExceededError(RuntimeError):
    """The checklist cannot be stored within the reader budgets.

    An over-budget single-file serialisation normally switches the
    writer to the sharded ``checklist/`` layout instead of raising.
    This remains the fail-fast for the cases sharding cannot help: a
    SINGLE file entry whose own serialisation exceeds the per-shard
    reader budget (no split can make it loadable), or an over-budget
    document with no ``files`` list to shard.
    """


# Per-shard packing target for the sharded writer. Trade-off, both
# directions: LOWER means more shards (index overhead, more
# open/verify syscalls per read); HIGHER pushes the one-shard-in-
# memory cost of every streaming consumer back toward the whole-file
# problem sharding exists to remove. 64 MiB matches the tightest
# checklist reader lane in the tree and keeps a kernel-scale
# inventory (~2.8 GB measured) under ~50 shards.
_CHECKLIST_SHARD_TARGET_BYTES = 64 * 1024 * 1024


class ChecklistPathError(PermissionError):
    """A checklist.json symlink resolved outside its containment set.

    The only symlink shape the run lifecycle creates at the checklist
    slot is the one-level project link ``../checklist.json``
    (core/run/metadata.py). Anything else at that name was planted:
    the write accessors replace the RESOLVED target via atomic
    rename, so an uncontained link turns a checklist save into an
    arbitrary-file clobber under the run's identity, and the read
    accessors would launder arbitrary host files into checklist
    consumers.
    """


def _checklist_target_contained(
    output_dir: "str | Path", resolved: "Path",
) -> bool:
    """True when a checklist symlink's resolved target is contained.

    Containment set: the run's own output dir, or exactly the
    one-level project slot ``<output_dir>/../checklist.json`` that
    project mode links to. Absolute plants onto victim files, sibling
    project slots, and deeper ``../..`` hops all fall outside it.
    """
    from pathlib import Path

    out_resolved = Path(output_dir).resolve()
    if resolved == out_resolved.parent / "checklist.json":
        return True
    return resolved.is_relative_to(out_resolved)


def _resolve_checklist_path(output_dir: "str | Path") -> "Path":
    """Resolve checklist.json path, following contained symlinks.

    Raises :class:`ChecklistPathError` (before any side effect — the
    parent mkdir must not create victim-adjacent directories) when
    the slot holds a symlink whose resolved target escapes the
    containment set.
    """
    from pathlib import Path

    from core.security.log_sanitisation import sanitise_for_terminal

    checklist_path = Path(output_dir) / "checklist.json"
    if checklist_path.is_symlink():
        resolved = checklist_path.resolve()
        if not _checklist_target_contained(output_dir, resolved):
            msg = (
                f"refusing checklist access: {checklist_path} is a "
                f"symlink resolving to "
                f"{sanitise_for_terminal(str(resolved))}, outside the "
                f"run output dir and the project checklist slot"
            )
            raise ChecklistPathError(msg)
        checklist_path = resolved
    checklist_path.parent.mkdir(parents=True, exist_ok=True)
    return checklist_path


class _checklist_lock:
    """Context manager that holds an exclusive flock on checklist.lock.

    Used by both save_checklist (write-only) and update_checklist
    (read-modify-write) so the lock covers the entire critical section.

    ``create=False`` is the READ-side mode: a pure read must not
    O_CREAT the lock file — creating an entry in the run dir bumps the
    directory mtime, and mtime consumers (the understand bridge's
    newest-candidate ranking) then read every READ as recency. With no
    lock file present the reader proceeds lockless: no writer has ever
    locked that dir, which is exactly the pre-accessor exposure (a
    FIRST concurrent writer racing the lockless read), in the safe
    direction — the writers' create-mode lock is untouched. A lock file
    that may only be read is opened for reading and locked as shared, which
    excludes writers as well.
    """

    __slots__ = ("_lock_fd", "_lock_path", "_create")

    def __init__(self, checklist_path: "Path", *,
                 create: bool = True) -> None:
        self._lock_path = checklist_path.with_suffix(".lock")
        self._lock_fd = None
        self._create = create

    def __enter__(self):
        if self._lock_fd is not None:
            raise RuntimeError("checklist lock context is already entered")
        # O_NONBLOCK: a planted reader-less FIFO at the predictable
        # lock path would wedge the blocking O_WRONLY open FOREVER —
        # before the bounded acquisition below ever runs. With
        # O_NONBLOCK that open fails fast (ENXIO), and a FIFO that
        # does have a reader still opens — which the regularity check
        # in validate_lock_fd below then refuses.
        flags = (os.O_WRONLY | os.O_NOFOLLOW
                 | getattr(os, "O_CLOEXEC", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        if self._create:
            flags |= os.O_CREAT | os.O_TRUNC
        read_only = False
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except FileNotFoundError:
            if self._create:
                raise
            # Reader mode, no lock file: lockless read (see class
            # docstring).
            return self
        except OSError as error:
            if self._create or error.errno not in (errno.EROFS, errno.EACCES):
                raise
            # The run of another process, which this one may only read. A
            # shared lock needs no write access.
            read_only = True
            fd = os.open(self._lock_path,
                         flags & ~os.O_WRONLY | os.O_RDONLY)
        self._lock_fd = fd
        try:
            # Regularity + foreign-uid refusal, then bounded
            # announce-once acquisition (shared helpers): the lock
            # file sits in the run dir, so a pre-created foreign lock
            # file must not be adopted — its holder would park every
            # checklist writer forever — and a wedged holder fails
            # the update loudly after the generous deadline instead
            # of blocking it silently and unboundedly.
            from core.atomic_fs.fs_lock import (
                acquire_flock_bounded,
                validate_lock_fd,
            )
            validate_lock_fd(fd, self._lock_path)
            if not acquire_flock_bounded(
                    fd, self._lock_path,
                    subject="inventory checklist",
                    stamp=not read_only, shared=read_only):
                msg = (
                    f"checklist lock {self._lock_path} still held "
                    "past the bounded wait — refusing to proceed "
                    "unserialised"
                )
                raise OSError(msg)
        except BaseException:
            self._lock_fd = None
            release_flock_fd(fd, False, failed=True)
            raise
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> Literal[False]:
        fd, self._lock_fd = self._lock_fd, None
        if fd is not None:
            release_flock_fd(fd, True, failed=exc_type is not None)
        return False


def ensure_runlocal_checklist(output_dir: "str | Path") -> bool:
    """Detach a project-linked checklist slot so writes land run-local.

    Scope-collision rule: a SCOPED (partial) inventory build must
    never overwrite the project-level checklist slot. In project mode
    the run dir's ``checklist.json`` is a symlink to the project-level
    file, so a scoped rebuild through the write accessors would
    replace the shared full-tree inventory with a partial one — every
    sibling run's coverage, gap selection, and reporting would then
    silently run against the reduced file set. Unlinking the symlink
    (under the project slot's flock) makes this run's checklist
    run-local; the project-level slot only ever holds the full-tree
    form.

    Returns True when a project link was detached. Loud when the
    project slot already holds an inventory the scoped build now
    diverges from.
    """
    from pathlib import Path

    base = Path(output_dir) / "checklist.json"
    if not base.is_symlink():
        return False
    resolved = base.resolve()
    if not _checklist_target_contained(output_dir, resolved):
        # Uncontained plant: detach it, but WITHOUT the project-slot
        # flock below — taking it would O_CREAT a checklist.lock
        # beside the attacker-chosen target.
        from core.security.log_sanitisation import sanitise_for_terminal
        logger.warning(
            "scoped inventory build: %s is a symlink resolving to %s, "
            "outside the run output dir and the project checklist "
            "slot — detaching the planted link without touching the "
            "target", base, sanitise_for_terminal(str(resolved)),
        )
        base.unlink()
        return True
    project_has_inventory = (
        resolved.is_file() or _sharded_index_path(resolved).is_file()
    )
    with _checklist_lock(resolved):
        try:
            base.unlink()
        except OSError as exc:
            logger.warning(
                "scoped inventory build: failed to detach %s from the "
                "project-level checklist slot (%s) — REFUSE writing a "
                "scoped inventory through the link", base, exc,
            )
            raise
    if project_has_inventory:
        logger.warning(
            "scoped inventory build: %s detached from the project-level "
            "checklist slot %s — the scoped inventory DIVERGES from the "
            "existing project-level inventory and is kept run-local; "
            "the project slot keeps the full-tree form",
            base, resolved,
        )
    else:
        logger.info(
            "scoped inventory build: %s detached from the (empty) "
            "project-level checklist slot %s — scoped inventories are "
            "run-local", base, resolved,
        )
    return True


def save_checklist(output_dir: "str | Path", data: Any) -> None:
    """Save the checklist, resolving symlinks and using file locking.

    In project mode, output_dir/checklist.json is a symlink to the
    project-level checklist. This function resolves the symlink before
    writing so the symlink is preserved. Uses fcntl.flock for safe
    concurrent writes.

    In standalone mode, writes directly to output_dir/checklist.json.

    Inventories whose single-file serialisation exceeds the reader
    budget are stored in the sharded ``checklist/`` layout instead
    (see the layout note above) — same in-memory shape on read.
    """
    from core.artifacts.provenance import stamp_provenance

    # Provenance chokepoint for checklist.json. The mechanical
    # inventory writer path contains no LLM-derived content, so the
    # default stamp is untrusted:false; callers persisting LLM-enriched
    # checklists (e.g. understand_bridge.enrich_checklist) pre-stamp
    # untrusted:true, which stamp_provenance never downgrades.
    if isinstance(data, dict):
        stamp_provenance(data, "core-inventory", untrusted=False,
                         overwrite_generator=False)

    checklist_path = _resolve_checklist_path(output_dir)
    with _checklist_lock(checklist_path):
        _write_checklist_locked(checklist_path, data)


def _checklist_slot_present(output_dir: "str | Path") -> bool:
    """True when the output dir's checklist slot holds ANYTHING —
    single-file, run-local sharded dir, or a (possibly dangling, in
    project mode once the project slot went sharded) symlink."""
    from pathlib import Path

    base = Path(output_dir) / "checklist.json"
    if base.exists() or base.is_symlink():
        return True
    return (
        Path(output_dir) / CHECKLIST_DIR_NAME / CHECKLIST_INDEX_NAME
    ).is_file()


def checklist_exists(output_dir: "str | Path") -> bool:
    """True when *output_dir* holds a readable checklist in EITHER
    on-disk form.

    Existence-probe counterpart of :func:`read_checklist` — a bare
    ``(dir / "checklist.json").exists()`` misses the sharded
    ``checklist/`` layout, and it misses the project-mode case where
    the run's symlink dangles because the project slot is sharded.
    """
    from pathlib import Path

    base = Path(output_dir) / "checklist.json"
    if base.is_symlink():
        # Resolve BEFORE the is_file() probe: an uncontained plant
        # must read as "no checklist here", not report a victim
        # file's existence.
        resolved = base.resolve()
        if not _checklist_target_contained(output_dir, resolved):
            from core.security.log_sanitisation import (
                sanitise_for_terminal,
            )
            logger.warning(
                "checklist_exists: %s is a symlink resolving to %s, "
                "outside the run output dir and the project "
                "checklist slot — treating as absent",
                base, sanitise_for_terminal(str(resolved)),
            )
            return False
        if resolved.is_file():
            return True
        # Dangling symlink: the target single-file is gone, but the
        # sharded dir beside the TARGET may hold the inventory.
        return _sharded_index_path(resolved).is_file()
    if base.is_file():
        return True
    if (Path(output_dir) / CHECKLIST_DIR_NAME
            / CHECKLIST_INDEX_NAME).is_file():
        return True
    return False


def _single_file_frame_gate(
    data: dict[str, Any], checklist_path: "Path", what: str,
    *, frame_sink: "Callable[[str], None] | None" = None, original_record_out=None,
) -> bool:
    """Frame-authentication gate for a loaded single-file checklist.

    Returns True when the document is readable — verified, or demoted
    to the legacy tier (unstamped/relocated, warned once) — popping
    the frame token so both on-disk forms hand consumers the same
    in-memory shape. Returns False when the frame is TAMPERED (token
    present but invalid): the caller must refuse the document in its
    own degrade direction. Logs the loud refusal here so every
    refusing caller names the file the same way.

    ``frame_sink`` receives the computed provenance tier
    (``core.inventory.checklist_frame_mac`` vocabulary) so callers
    that gate DOWNSTREAM authority on the frame — e.g. whether
    checklist-derived call edges may mint verified mechanical store
    rows — can distinguish a verified frame from a demoted one, which
    this gate's boolean deliberately does not.
    """
    from . import checklist_frame_mac

    provenance = (checklist_frame_mac.frame_provenance(
        data, checklist_frame_mac.frame_binding(checklist_path.parent),
        checklist_frame_mac.FORM_SINGLE) if original_record_out is None else
        checklist_frame_mac.frame_provenance(
            data, _record_frame_binding(checklist_path.parent, original_record_out),
            checklist_frame_mac.FORM_SINGLE, original_record_out=original_record_out))
    if frame_sink is not None:
        frame_sink(provenance)
    if provenance == checklist_frame_mac.FRAME_TAMPERED:
        logger.warning(
            "%s: checklist at %s FAILED frame authentication — its "
            "integrity token does not match the document (in-place "
            "edit or forged frame). Refusing the frame; rebuild the "
            "inventory to restore it.", what, checklist_path,
        )
        return False
    if provenance in (checklist_frame_mac.FRAME_UNSTAMPED,
                      checklist_frame_mac.FRAME_RELOCATED):
        checklist_frame_mac.warn_demoted_frame(checklist_path, provenance, what)
    data.pop(checklist_frame_mac.FRAME_TOKEN_KEY, None)
    return True


def read_checklist(
    output_dir: "str | Path",
    *, frame_sink: "Callable[[str], None] | None" = None, original_record_out=None,
) -> dict[str, Any]:
    """Read the checklist under the writers' flock + symlink resolution.

    Read-side counterpart of :func:`save_checklist` /
    :func:`update_checklist`. A raw ``json.load`` on
    ``output_dir/checklist.json`` bypasses three properties the
    accessors guarantee:

    - **project-symlink resolution** — in project mode the run-dir
      checklist is a symlink to the project-level file; reading the
      resolved path keeps read and write sides pointed at the same
      inode;
    - **flock over the read** — a concurrent :func:`update_checklist`
      holds the lock across its whole read-modify-write, so taking the
      same lock here prevents torn/mid-write reads;
    - **sharded-layout support** — an inventory too large for the
      single-file reader budget is stored as a ``checklist/`` dir
      (see the layout note above); this reader merges it back into
      the same in-memory dict, verifying each shard's sha256.

    Returns ``{}`` when the checklist is missing, malformed, not a
    JSON object (a non-dict checklist is corrupt for every consumer
    that calls ``.get`` on it), a sharded layout that fails its
    integrity contract, or a frame in EITHER form that fails its
    frame authentication (loud warning; see
    ``core.inventory.checklist_frame_mac``).

    ``frame_sink``, when given, receives the frame provenance tier of
    whichever on-disk form was examined (nothing is reported for a
    missing slot or a non-dict document). The accepting boolean gate
    deliberately flattens verified and demoted frames into one
    readable tier; callers whose DOWNSTREAM authority depends on the
    distinction — e.g. whether checklist-derived call edges may be
    minted as verified mechanical graph-store rows — recover it here
    instead of re-deriving the frame themselves.
    """
    from core.json import load_json
    if original_record_out is not None:
        from core.audit._record_input import _original_input_owner
        _original_input_owner(original_record_out)

    # Missing slot → {} without side effects (_resolve_checklist_path
    # would mkdir the output dir, which a pure read must not do).
    if original_record_out is None:
        if not _checklist_slot_present(output_dir):
            return {}
        checklist_path = _resolve_checklist_path(output_dir)
        original_sharded = None
    else:
        plan = _original_checklist_read_plan(output_dir, original_record_out)
        if plan is None:
            return {}
        checklist_path, original_sharded = plan
    with _record_metadata_read_lock(checklist_path, original_record_out):
        if (_sharded_index_path(checklist_path).is_file() if original_record_out is None else original_sharded):
            try:
                return (_load_sharded_checklist(
                    checklist_path, frame_sink=frame_sink,
                    ) if original_record_out is None else _load_sharded_checklist(
                    checklist_path, frame_sink=frame_sink,
                    original_record_out=original_record_out))
            except ChecklistIntegrityError as exc:
                logger.warning(
                    "read_checklist: sharded checklist at %s refused "
                    "(%s) — reading as empty",
                    _sharded_dir_for(checklist_path), exc,
                )
                return {}
        data = (load_json(checklist_path, max_bytes=_MAX_CHECKLIST_BYTES,
                         ) if original_record_out is None else load_json(checklist_path, max_bytes=_MAX_CHECKLIST_BYTES,
                         original_record_out=original_record_out, original_record_required=True))
    if not isinstance(data, dict):
        return {}
    if not (_single_file_frame_gate(
            data, checklist_path, "read_checklist", frame_sink=frame_sink)
            if original_record_out is None else _single_file_frame_gate(
                data, checklist_path, "read_checklist", frame_sink=frame_sink,
                original_record_out=original_record_out)):
        return {}
    return data


def read_checklist_meta(output_dir: "str | Path", *, original_record_out=None) -> dict[str, Any]:
    """The checklist's top-level metadata (every key except ``files``).

    For a sharded checklist this reads ONLY the index manifest — the
    cheap path for consumers that need ``target_path`` /
    ``target_kind`` / summary fields without loading a multi-GB file
    inventory. Single-file checklists load whole (their metadata is
    not separable on disk) and strip ``files``. Returns ``{}`` on
    missing/refused, like :func:`read_checklist`.
    """
    if original_record_out is not None:
        from core.audit._record_input import _original_input_owner
        _original_input_owner(original_record_out)
    if original_record_out is None:
        if not _checklist_slot_present(output_dir):
            return {}
        checklist_path = _resolve_checklist_path(output_dir)
        original_sharded = None
    else:
        plan = _original_checklist_read_plan(output_dir, original_record_out)
        if plan is None:
            return {}
        checklist_path, original_sharded = plan
    with _record_metadata_read_lock(checklist_path, original_record_out):
        if (_sharded_index_path(checklist_path).is_file() if original_record_out is None else original_sharded):
            try:
                index = (_load_checklist_index(
                    _sharded_index_path(checklist_path),
                    ) if original_record_out is None else _load_checklist_index(
                    _sharded_index_path(checklist_path),
                    original_record_out=original_record_out))
            except ChecklistIntegrityError as exc:
                logger.warning(
                    "read_checklist_meta: sharded checklist at %s "
                    "refused (%s) — reading as empty",
                    _sharded_dir_for(checklist_path), exc,
                )
                return {}
            # Strip a crafted ``files`` key: the contract is
            # "every key except files", and a forged index must not
            # make the CHEAP reader hand out an unverified file
            # inventory no other reader would produce.
            return {k: v for k, v in index["meta"].items()
                    if k != "files"}
        from core.json import load_json
        data = (load_json(checklist_path, max_bytes=_MAX_CHECKLIST_BYTES,
                         ) if original_record_out is None else load_json(checklist_path, max_bytes=_MAX_CHECKLIST_BYTES,
                         original_record_out=original_record_out, original_record_required=True))
    if not isinstance(data, dict):
        return {}
    if not (_single_file_frame_gate(data, checklist_path,
                                    "read_checklist_meta")
            if original_record_out is None else _single_file_frame_gate(
                data, checklist_path, "read_checklist_meta",
                original_record_out=original_record_out)):
        return {}
    return {k: v for k, v in data.items() if k != "files"}


def _iter_checklist_items_from_dir(
    output_dir: "str | Path",
    *, require_complete: bool = False,
) -> "Iterator[tuple[str, dict, dict]]":
    """Stream checklist items from an output dir, one shard in memory.

    Sharded layouts yield shard by shard (peak memory = one shard's
    file entries); single-file checklists load whole, exactly like
    :func:`read_checklist`. Holds the checklist flock for the whole
    walk (see :func:`iter_checklist_items`). Integrity failures warn
    and end the walk with whatever was already yielded — the same
    degrade direction as ``read_checklist``'s ``{}``.
    """
    from core.json import load_json

    if not _checklist_slot_present(output_dir):
        if require_complete:
            raise ChecklistIntegrityError("checklist slot missing")
        return
    checklist_path = _resolve_checklist_path(output_dir)
    with _checklist_lock(checklist_path, create=False):
        if _sharded_index_path(checklist_path).is_file():
            shard_dir = _sharded_dir_for(checklist_path)
            try:
                index = _load_checklist_index(
                    shard_dir / CHECKLIST_INDEX_NAME)
                for row in index["shards"]:
                    files = _read_shard_files(shard_dir, row)
                    yield from _iter_items_of({"files": files})
            except ChecklistIntegrityError as exc:
                if require_complete:
                    raise
                logger.warning(
                    "iter_checklist_items: sharded checklist at %s "
                    "refused (%s) — walk truncated",
                    shard_dir, exc,
                )
            return
        data = load_json(checklist_path, max_bytes=_MAX_CHECKLIST_BYTES)
    if require_complete and not isinstance(data, dict):
        raise ChecklistIntegrityError("checklist frame is unreadable or not an object")
    if isinstance(data, dict) and not _single_file_frame_gate(
            data, checklist_path, "iter_checklist_items"):
        if require_complete:
            raise ChecklistIntegrityError("checklist frame authentication refused")
        # Same degrade direction as the sharded refusal above: the
        # walk ends having yielded nothing from the refused frame.
        return
    yield from _iter_items_of(data)


def update_checklist(
    output_dir: "str | Path",
    transform_fn: "Callable[[dict[str, Any]], dict[str, Any]]",
) -> None:
    """Atomically read-modify-write checklist.json.

    Holds the flock across the entire read-modify-write cycle so
    concurrent callers cannot interleave (preventing last-writer-wins
    data loss). ``transform_fn`` receives the current checklist dict
    (or empty dict if the file does not exist) and must return the
    updated dict to write.

    Use this instead of separate load + save_checklist when modifying
    an existing checklist.

    Raises ``ValueError`` when an EXISTING checklist fails to load
    (malformed, oversize, unreadable, a sharded layout that fails
    its integrity contract, or a frame in either form that fails its
    frame authentication — the refusal also keeps this re-stamping
    write from laundering a tampered frame): proceeding with ``{}``
    would hand the
    transform an empty dict and then OVERWRITE the real artifact with
    a fresh provenance-stamped near-empty checklist — corruption must
    surface, never destroy the data needed to diagnose it. A genuinely
    missing checklist still starts from ``{}``.
    """
    from core.json import load_json

    checklist_path = _resolve_checklist_path(output_dir)
    with _checklist_lock(checklist_path):
        current = None
        if _sharded_index_path(checklist_path).is_file():
            try:
                current = _load_sharded_checklist(checklist_path)
            except ChecklistIntegrityError as exc:
                msg = (
                    f"refusing checklist read-modify-write: sharded "
                    f"checklist at {_sharded_dir_for(checklist_path)} "
                    f"failed its integrity contract ({exc}) — writing "
                    f"would replace it with a near-empty checklist"
                )
                raise ValueError(msg) from exc
        elif checklist_path.is_file():
            current = load_json(
                checklist_path, max_bytes=_MAX_CHECKLIST_BYTES,
            )
            if not isinstance(current, dict):
                msg = (
                    f"refusing checklist read-modify-write: existing "
                    f"{checklist_path} failed to load as a JSON object "
                    f"(malformed, oversize, or unreadable) — writing "
                    f"would replace it with a near-empty checklist"
                )
                raise ValueError(msg)
            if not _single_file_frame_gate(current, checklist_path,
                                           "update_checklist"):
                msg = (
                    f"refusing checklist read-modify-write: "
                    f"{checklist_path} failed frame authentication "
                    f"(its integrity token does not match the "
                    f"document) — re-writing would launder the "
                    f"tampered frame under a fresh stamp"
                )
                raise ValueError(msg)
        if current is None:
            current = {}
        updated = transform_fn(current)
        if isinstance(updated, dict):
            # Same provenance policy as save_checklist above.
            from core.artifacts.provenance import stamp_provenance
            stamp_provenance(updated, "core-inventory", untrusted=False,
                             overwrite_generator=False)
        _write_checklist_locked(checklist_path, updated)


def _record_frame_binding(slot_dir, original_record_out):
    if original_record_out is None:
        from .checklist_frame_mac import frame_binding
        return frame_binding(slot_dir)
    from core.audit._record_input import original_record_resolve
    return str(original_record_resolve(slot_dir, out_dir=original_record_out))

def _original_checklist_read_plan(output_dir, original_record_out):
    """Choose a strict read form once; never create directories or hide faults.

    A selected file is required through its later open. Genuine absence and
    contained dangling project links without either form remain optional.
    This plan is not a filesystem snapshot or a payload-admission token.
    """
    from pathlib import Path
    import stat
    from core.audit._record_input import (
        original_record_path_status, original_record_resolve, original_record_resolved_status,
    )
    base = Path(output_dir) / "checklist.json"
    info = original_record_path_status(base, out_dir=original_record_out, follow_symlinks=False)
    selected = base
    if info is not None and stat.S_ISLNK(info.st_mode):
        selected, info = original_record_resolved_status(base, out_dir=original_record_out)
        output = original_record_resolve(output_dir, out_dir=original_record_out)
        if not (selected == output.parent / "checklist.json" or selected.is_relative_to(output)):
            raise ChecklistPathError("original checklist symlink escapes the permitted slots")
    index = original_record_path_status(
        _sharded_index_path(selected), out_dir=original_record_out,
        follow_symlinks=False,
    )
    if index is not None:
        if not stat.S_ISREG(index.st_mode):
            raise ChecklistPathError("original checklist index must be a regular file")
        return selected, True
    if info is None:
        return None
    return selected, False

def _record_metadata_read_lock(checklist_path, original_record_out):
    if original_record_out is None:
        return _checklist_lock(checklist_path, create=False)
    from core.audit._record_input import original_record_checklist_read_lock
    return original_record_checklist_read_lock(checklist_path, out_dir=original_record_out)
