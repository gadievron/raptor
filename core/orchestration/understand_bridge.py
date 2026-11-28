"""Bridge between /understand output and /validate input.
This is the start of the full automation vision where our idea is that an analyst can run
/understand to get a head start on mapping the attack surface and then seamlessly pick up
that context in /validate without manual exports or imports.

Handles three things automatically so the analyst doesn't have to:

  1. Populate attack-surface.json from context-map.json, the schemas share the
     same required keys (sources/sinks/trust_boundaries), so this is a selective
     copy plus merge when the file already exists.

  2. Import flow-trace-*.json into attack-paths.json — steps[], proximity, and
     blockers[] are shared schema between trace and attack-paths, so traces slot
     straight in as starting paths for Stage B.

  3. Enrich checklist.json with priority markers, functions that appear as entry
     points or sinks in the context map are tagged high-priority so Stage B attacks
     the most important code first rather than working through a flat list.

Usage (from Stage 0 in /validate):

    from core.orchestration.understand_bridge import find_understand_output, load_understand_context, enrich_checklist

    understand_dir, stale_files = find_understand_output(validate_dir, target_path=target)
    if understand_dir:
        bridge = load_understand_context(understand_dir, validate_dir, stale_files)
        if bridge["context_map_loaded"]:
            enrich_checklist(checklist, bridge["context_map"], str(validate_dir))

The three-tier search in find_understand_output() covers:
  1. Shared --out directory (context-map.json co-located)
  2. Project sibling directories (same project, different run)
  3. Global out/ scan (match by checklist target_path — no project needed)
"""

import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.artifacts.provenance import (
    CONTEXT_MAP_TEXT_SCHEMA,
    provenance_of,
    sanitise_artifact_text,
    sanitise_free_text,
    stamp_provenance,
)
from core.json import load_json, save_json
from core.paths import confine
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

# Provenance generator id stamped on artifacts (re)written by this
# bridge. Content originates from LLM-authored /understand output, so
# everything the bridge writes is stamped untrusted per docs/security.md
# I2-(b).
_BRIDGE_GENERATOR = "understand-bridge"

# Label used in attack-paths to mark entries imported from /understand traces.
# Stage B uses this to distinguish its own paths from pre-loaded ones.
TRACE_SOURCE_LABEL = "understand:trace"

# Bound on ids this bridge mints itself (the flow-trace filename-stem
# fallback below). Mirrors ``packages/diagram/sanitize.ID_MAX_LEN``
# (=128) — core must not import from packages, so the value is
# mirrored, not imported; keep the two equal. The same mirror lives in
# ``core/understand_graph/queries.py`` for the graph-path compound
# mint. Churn-prone limit — rationale in both directions:
#
# * Not smaller: attack-path ids legally embed compound producer
#   forms (``graph-path-<ep>-<sink>``, ``binary-handoff:<escaped>``
#   at up to ~116 chars); 128 keeps every observed honest id passing
#   through the clamp byte-identical.
# * Not larger: the minted id persists byte-exact into
#   attack-paths.json and lands in unquoted Mermaid node positions,
#   where the diagram sanitizer truncates at ITS 128 — a wider mint
#   bound would let two distinct long ids silently collapse into one
#   rendered node there.
_ELEMENT_ID_MAX_LEN = 128

# len("-" + sha256[:8]) — the suffix _clamp_element_id appends.
_CLAMP_SUFFIX_LEN = 9


def _clamp_element_id(raw: str) -> str:
    """Bound a bridge-minted id to ``_ELEMENT_ID_MAX_LEN``.

    Ids at or under the bound pass through byte-identical — the clamp
    is behavior-invisible for the observed honest vocabulary. Over the
    bound, the id is truncated and suffixed with ``-<sha256[:8]>`` of
    the FULL raw id, so:

    * distinct long ids stay distinct (the hash differs even when the
      truncated prefixes are identical),
    * the mapping is deterministic (dedup keys and persisted ids
      computed independently always agree), and
    * the mapping is idempotent (a clamped id is under the bound, so
      re-clamping is the identity).

    Length-bounding only — no charset rewriting and no refusal: no row
    is ever dropped or renamed away from its short honest form.
    """
    if len(raw) <= _ELEMENT_ID_MAX_LEN:
        return raw
    # backslashreplace: filename stems decoded with surrogateescape can
    # carry lone surrogates that a plain .encode() would refuse.
    digest = hashlib.sha256(
        raw.encode("utf-8", "backslashreplace")).hexdigest()[:8]
    return raw[:_ELEMENT_ID_MAX_LEN - _CLAMP_SUFFIX_LEN] + "-" + digest


# BVProfile name shorthands accepted on the optional ``path_profile`` field
# of a flow trace.  Mirrors the names accepted by ``raptor-smt-validate-path``
# so Stage E can pass the value through without translation.
_VALID_PROFILE_NAMES = frozenset({
    "uint8", "int8", "uint16", "int16",
    "uint32", "int32", "uint64", "int64",
})


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _is_url_target(target: str | None) -> bool:
    """Web targets are URLs, not paths — no resolve(), no disk hashing."""
    return bool(target) and "://" in str(target)


def _normalize_url_target(target: str) -> str:
    """Comparison form of a URL target: scheme and host case-folded,
    scheme-default port dropped, trailing slash stripped — so
    https://X:443/ and https://x match the way a filesystem
    Path.resolve() comparison would have."""
    from urllib.parse import urlsplit

    parts = urlsplit(target.strip())
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    default_port = {"http": ":80", "https": ":443"}.get(scheme)
    if default_port and netloc.endswith(default_port):
        netloc = netloc[: -len(default_port)]
    normalized = f"{scheme}://{netloc}{parts.path}".rstrip("/")
    if parts.query:
        normalized += f"?{parts.query}"
    return normalized


def find_understand_output(
    validate_dir: Path,
    target_path: str | None = None,
) -> tuple[Path | None, set[str]]:
    """Find the best /understand output for a validate run.

    Three-tier search eliminates the need for --out alignment:

    1. **Local**: context-map.json already in validate_dir (shared --out case)
    2. **Project siblings**: sibling run dirs in the same project
    3. **Global out/**: scan out/ for understand runs matching the same target_path

    When multiple candidates exist across tiers 2+3, they are ranked by
    hash freshness first (files unchanged since understand ran) then by
    modification time. A stale candidate is only selected if no fresh one
    exists.

    Freshness is determined by hashing current files on disk and comparing
    against the understand run's checklist — not against the validate
    checklist, which may share a symlinked file in project mode.

    Args:
        validate_dir: The validate run's output directory.
        target_path: The target being validated (used for target-path match,
            global out/ search, and on-disk hash freshness checks).

    Returns:
        (path, stale_files) — path to the understand output directory and
        set of relative file paths whose hashes no longer match disk.
        Returns (None, set()) when no understand output is found.
        When tier 1 matches, returns (validate_dir, empty set) since
        co-located data is assumed fresh.
    """
    validate_dir = Path(validate_dir)
    empty: set[str] = set()
    # ARCHIVE targets never match anything as-is: runs on an archive
    # extract to the content-addressed _sources/<name>-<sha>/ cache
    # and their checklists record THAT tree as target_path, and the
    # freshness check hashes files under target_path (nothing hashes
    # under a file). Normalise once, up front, to the cached
    # extraction when one exists — fail-soft to the original path
    # (discovery simply keeps not matching, exactly the pre-fix
    # behaviour) when the cache is absent or the probe errors.
    target_path = _normalize_archive_target(validate_dir, target_path)

    # Tier 1: context-map.json (or binary-context-map.json) co-located.
    # Staleness can't be checked here — the validate rebuild overwrites
    # the understand checklist before the bridge runs.  The caller
    # (validation helper) snapshots the pre-rebuild checklist and handles
    # tier 1 staleness separately.
    if (validate_dir / "context-map.json").exists():
        logger.debug("understand output: tier 1 (local) — %s", validate_dir)
        return validate_dir, empty
    if (validate_dir / "binary-context-map.json").exists():
        logger.debug("understand output: tier 1 (local, binary) — %s", validate_dir)
        return validate_dir, empty

    # Collect candidates from tiers 2 and 3
    candidates = _collect_candidates(validate_dir, target_path)
    if not candidates:
        return None, empty

    # Rank: fresh hashes beat stale, then newest wins
    result = _rank_candidates(candidates, target_path)
    if result is None:
        return None, empty
    best_dir, stale_files = result
    logger.debug("understand output: selected %s", best_dir)
    return best_dir, stale_files


def _normalize_archive_target(
    validate_dir: Path, target_path: str | None,
) -> str | None:
    """Map an ARCHIVE target to its content-addressed extraction dir.

    The cache layout mirrors ``raptor.py:_unpack_archive_target``:
    ``<out_dir.parent>/_sources/<safe-name>-<sha>/`` — probed beside
    THIS validate run first (project runs and shared --out siblings),
    then under the global out root (standalone runs). The dir name
    embeds the archive's sha256, so a hit is bound to exactly the
    bytes being validated; a replaced archive hashes to a different
    name and misses. Non-archive / URL / missing targets pass through
    untouched, and any probe failure returns the original path — the
    same no-match outcome as before this equivalence existed.
    """
    if not target_path or _is_url_target(target_path):
        return target_path
    try:
        p = Path(target_path)
        if not p.is_file():
            return target_path
        from core.archive import is_archive, safe_cache_name
        if not is_archive(p):
            return target_path
        from core.run.provenance import archive_snapshot
        snap = archive_snapshot(p)
        if snap is None:
            return target_path
        cache_name = safe_cache_name(
            snap["archive_name"], snap["archive_sha256"])
        roots = [Path(validate_dir).resolve().parent]
        try:
            from core.config import RaptorConfig
            roots.append(RaptorConfig.get_out_dir())
        except Exception:  # noqa: BLE001 — out-root probe is best-effort
            pass
        from core.archive.cache import is_cached_extraction
        for root in roots:
            candidate = root / "_sources" / cache_name
            # lstat-gated probe: a follow-class is_dir() would accept a
            # symlink planted at the predictable cache-slot name and
            # redirect the whole validate run at the link's target.
            if is_cached_extraction(candidate):
                logger.debug(
                    "understand_bridge: archive target normalised to "
                    "cached extraction %s", candidate)
                return str(candidate)
    except Exception:  # noqa: BLE001 — normalisation must never break discovery
        logger.debug("understand_bridge: archive-target normalisation "
                     "failed", exc_info=True)
    return target_path


def _collect_candidates(
    validate_dir: Path, target_path: str | None = None,
) -> list[Path]:
    """Gather understand run directories from tiers 2 and 3."""
    seen: set = set()
    results: list[Path] = []

    # Tier 0: the session RUN LEDGER — the exact runs this session
    # produced (project AND standalone), the natural cache scope for
    # the /understand → /validate handoff, and immune to picking up a
    # neighbour session's in-flight run. Hints only: the existing
    # target-path and freshness gates below still decide.
    try:
        from core.project.sessions import ledger_runs
        for record in ledger_runs():
            d = Path(record["run_dir"])
            try:
                resolved = d.resolve()
            except OSError:
                continue
            if (resolved == validate_dir.resolve() or resolved in seen
                    or not d.is_dir()):
                continue
            if _search_understand_dirs(d.parent, exclude=None,
                                       require_target=target_path,
                                       only=d):
                seen.add(resolved)
                results.append(d)
    except Exception:  # noqa: BLE001 — tier 0 is an aid, never a gate
        logger.debug("understand bridge: ledger tier failed",
                     exc_info=True)

    # Tier 2: project sibling directories
    parent = validate_dir.parent  # e.g. out/projects/myapp/
    for d in _search_understand_dirs(parent, exclude=validate_dir,
                                     require_target=target_path):
        resolved = d.resolve()
        if resolved not in seen:
            seen.add(resolved)
            results.append(d)

    # Tier 3: global out/ search (only dirs matching target_path)
    if target_path:
        from core.config import RaptorConfig
        out_root = RaptorConfig.get_out_dir()
        for d in _search_understand_dirs(out_root, exclude=validate_dir,
                                         require_target=target_path):
            resolved = d.resolve()
            if resolved not in seen:
                seen.add(resolved)
                results.append(d)

    return results


def _rank_candidates(
    candidates: list[Path],
    target_path: str | None = None,
) -> tuple[Path, set[str]] | None:
    """Pick the best candidate: fresh hashes > stale, then newest first.

    Freshness is checked by hashing the current files on disk under
    target_path and comparing against the understand run's checklist.
    This avoids the symlink problem where project-mode checklists
    share a single file and the validate rebuild overwrites understand
    hashes.

    Returns (path, stale_files) or None if candidates is empty or no
    candidate has a readable checklist (freshness unverifiable).
    """
    if not candidates:
        return None

    # Guarded stat helper: candidate run dirs can disappear between
    # the enumeration that built `candidates` and this ranking pass
    # (operator runs `/project clean`, a parallel pruner unlinks an
    # old run, the dir was on a flaky NFS mount). Pre-fix `d.stat()`
    # raised FileNotFoundError mid-sort and the whole bridge stage
    # crashed, taking down /validate's understand-import with it.
    # Treat unstattable candidates as if they had mtime=0 so they
    # sort to the bottom, log so the operator sees the disappearance.
    def _safe_mtime_ns(d: Path) -> int:
        try:
            return d.stat().st_mtime_ns
        except OSError as exc:
            logger.warning(
                "understand_bridge: candidate %s vanished during ranking (%s)"
                " — sorting last", d.name, exc,
            )
            return 0

    if not target_path or _is_url_target(target_path):
        # No target, or a URL target (web scan) — file-hash freshness is
        # unknowable (nothing on disk to hash; a live site has no
        # checklist SHA), so just pick newest rather than marking every
        # web candidate maximally stale.
        # Use mtime_ns for sub-second resolution; directory name breaks ties.
        candidates.sort(key=lambda d: (_safe_mtime_ns(d), d.name), reverse=True)
        return candidates[0], set()

    # Shared cache: hash each disk path at most once across all
    # candidate runs. The disk doesn't change between candidates in
    # a single ranking call, so re-hashing the same content M times
    # was pure waste. See `_find_stale_files` docstring.
    disk_hash_cache: dict[str, str | None] = {}
    scored: list[tuple[int, int, Path, set[str]]] = []
    from core.inventory import read_checklist
    for d in candidates:
        # Accessor read: flock + symlink resolution + the sharded
        # checklist/ layout, one budget class. Missing, malformed,
        # non-object (an array-shaped checklist.json pre-fix crashed
        # _extract_hashes and took down three-tier discovery for
        # every later run), and integrity-refused sharded layouts all
        # read as {} — fully stale (can't verify any file). Drop the
        # candidate entirely: a fully-stale run has nothing verifiably
        # importable. Pre-fix it was scored as "1 stale file" with an
        # EMPTY stale set, so it could out-rank a readable candidate
        # with two stale files and then — because _filter_context_map
        # treats an empty stale set as "nothing stale" — import EVERY
        # entry unfiltered, the opposite of fully stale. Skipping fails
        # toward importing less unverified context, never more.
        u_checklist = read_checklist(d)
        if not u_checklist:
            logger.warning(
                "understand_bridge: candidate %s has no readable checklist"
                " — freshness unverifiable, candidate skipped", d.name,
            )
            continue
        u_hashes = _extract_hashes(u_checklist)
        stale = _find_stale_files(u_hashes, target_path, disk_hash_cache)
        # fresh = 0 stale files → sort key 0 (best)
        scored.append((len(stale), _safe_mtime_ns(d), d, stale))

    # Every candidate's checklist was unreadable — nothing verifiable
    # to import (same outcome as having no candidates at all).
    if not scored:
        return None

    # Sort descending: fewest stale (negated), then newest mtime_ns, then
    # directory name (timestamp-based names sort chronologically).
    scored.sort(key=lambda t: (-t[0], t[1], t[2].name), reverse=True)
    best_stale_count, _, best_dir, best_stale_files = scored[0]

    if best_stale_count > 0:
        logger.warning(
            "understand_bridge: best candidate %s has %d stale file(s)"
            " — data for these files will be excluded: %s",
            best_dir.name, best_stale_count,
            ", ".join(escape_nonprintable(f) for f in sorted(best_stale_files)),
        )

    return best_dir, best_stale_files


def _extract_hashes(checklist: dict[str, Any]) -> dict[str, str]:
    """Build {relative_path: sha256} from a checklist.

    Pre-fix the comprehension subscripted ``f["path"]`` directly,
    which raised KeyError if a checklist entry had ``sha256`` but
    no ``path`` key (older /understand outputs that recorded
    hash-only entries for synthesised pseudo-files, hand-edited
    checklists, partial writes from a killed Stage 0). One missing
    key took down the whole bridge stage. Use ``.get`` and skip
    entries without both fields, plus an isinstance guard so a
    non-dict entry (corrupt list element) doesn't AttributeError on
    `.get`.
    """
    out: dict[str, str] = {}
    for f in _list_at(checklist, "files"):
        if not isinstance(f, dict):
            continue
        path = f.get("path")
        sha = f.get("sha256")
        if isinstance(path, str) and isinstance(sha, str) and path and sha:
            out[path] = sha
    return out


def _find_stale_files(
    understand_hashes: dict[str, str],
    target_path: str,
    disk_hash_cache: dict[str, str | None] | None = None,
) -> set[str]:
    """Return relative paths whose on-disk SHA-256 differs from the understand checklist.

    Hashes the actual files under target_path rather than comparing against
    another checklist. This is immune to the project-mode symlink problem
    where both runs share one checklist.json file.

    `disk_hash_cache` (optional) is a caller-supplied dict that
    memoises ``rel_path -> on-disk sha256 (or None if missing)``.
    Pre-fix the function hashed each path independently for every
    invocation. Callers like ``_rank_candidates`` invoke this once
    per candidate run dir — for M candidates and N target files
    that's M*N hashes of identical on-disk content (the disk
    doesn't change between candidates in a single _rank_candidates
    call). With four candidates against a 50k-file target the
    redundant SHA-256 work multiplied wallclock by ~4x. Passing a
    shared dict collapses repeats to one hash per disk path.
    """
    from core.hash import sha256_file
    from core.inventory.binary_builder import BINARY_PATH_PREFIX

    target = Path(target_path)
    target_resolved = target.resolve()
    target_is_file = target.is_file()
    # Lazy once-per-call hash of the target file itself, shared by
    # every binary-prefixed row below. The `disk_hash_cache` is keyed
    # by rel_path (cross-candidate reuse in `_rank_candidates` depends
    # on those entries), so K distinct ``binary:<stem>`` rows would
    # otherwise hash the same target bytes K times per call.
    target_hash: str | None = None
    target_hash_computed = False
    stale: set[str] = set()
    for rel_path, u_hash in understand_hashes.items():
        if target_is_file and rel_path.startswith(BINARY_PATH_PREFIX):
            # Binary checklist rows record the real binary's hash under
            # a ``binary:<stem>`` pseudo-path that never exists on disk
            # — verify freshness against the operator-declared target
            # file itself (no join, no containment check: nothing here
            # is attacker-steerable, we hash only the target).
            if disk_hash_cache is not None and rel_path in disk_hash_cache:
                disk_hash = disk_hash_cache[rel_path]
            else:
                if not target_hash_computed:
                    target_hash_computed = True
                    # Guarded hash: the target can vanish or turn
                    # unreadable (ENOENT, EACCES, EIO) between the
                    # entry `is_file()` check and this open — same
                    # doctrine as `_safe_mtime_ns`'s vanished-mid-
                    # ranking guard: degrade to "cannot verify →
                    # stale" rather than letting the OSError escape
                    # and crash the caller's whole bridge stage.
                    try:
                        target_hash = sha256_file(target)
                    except OSError as exc:
                        logger.warning(
                            "understand_bridge: target %s unreadable"
                            " during staleness check (%s) — binary"
                            " rows read stale",
                            target.name, exc,
                        )
                        target_hash = None
                disk_hash = target_hash
                if disk_hash_cache is not None:
                    disk_hash_cache[rel_path] = disk_hash
            # ``disk_hash is None`` (unhashable target) never equals a
            # checklist sha256 string, so it reads stale here too.
            if disk_hash != u_hash:
                stale.add(rel_path)
            continue
        # Checklist entry paths are external input — require the
        # joined path to stay inside the target before hashing (same
        # containment rule as ``core.staleness.check_batch(root=...)``).
        # An escaping path (absolute, ``..``, or a symlink pointing
        # out) is treated as stale so its data gets excluded rather
        # than hashing arbitrary files.
        full_path = target / rel_path
        try:
            full_path.resolve().relative_to(target_resolved)
        except (ValueError, OSError):
            stale.add(rel_path)
            continue
        if disk_hash_cache is not None and rel_path in disk_hash_cache:
            disk_hash = disk_hash_cache[rel_path]
        else:
            disk_hash = None if not full_path.is_file() else sha256_file(full_path)
            if disk_hash_cache is not None:
                disk_hash_cache[rel_path] = disk_hash
        if disk_hash is None:
            stale.add(rel_path)
            continue
        if disk_hash != u_hash:
            stale.add(rel_path)
    return stale


def _search_understand_dirs(
    parent_dir: Path,
    exclude: Path | None = None,
    require_target: str | None = None,
    only: Path | None = None,
) -> list[Path]:
    """Find understand run directories under parent_dir.

    Args:
        parent_dir: Directory to scan (e.g. project dir or out/).
        exclude: Directory to skip (typically the validate dir itself).
        require_target: If set, only return dirs whose checklist.json
            target_path resolves to this path.
        only: Vet exactly this one candidate dir (the ledger tier hands
            exact run dirs; the same command/marker/target gates apply).

    Returns:
        List of matching directories, sorted newest-first by mtime.
    """
    from core.run import infer_command_type

    parent_dir = Path(parent_dir)
    if not parent_dir.is_dir():
        return []

    # URL targets (web scans) compare as normalized strings —
    # Path.resolve() on a URL yields "$CWD/https:/host", which can
    # never match and silently disabled cross-run matching for web.
    target_resolved: str | None
    if require_target and _is_url_target(require_target):
        target_resolved = _normalize_url_target(require_target)
    else:
        target_resolved = (
            str(Path(require_target).resolve()) if require_target else None
        )

    results = []
    try:
        children = [only] if only is not None else list(parent_dir.iterdir())
    except OSError as exc:
        # parent_dir itself unreadable (PermissionError, ENOTDIR
        # mid-call from a racing remount). Pre-fix the loop just
        # crashed; now log so the operator sees why discovery
        # returned nothing instead of guessing "no understand runs".
        logger.warning(
            "understand_bridge: cannot list %s (%s) — discovery skipped",
            parent_dir, exc,
        )
        return []

    for d in children:
        try:
            if not (d.is_dir()
                    and d != exclude
                    and not d.name.startswith((".", "_"))
                    and infer_command_type(d) == "understand"
                    and ((d / "context-map.json").exists() or (d / "binary-context-map.json").exists())):
                continue
        except PermissionError as exc:
            # Pre-fix `except OSError: continue` swallowed
            # PermissionError silently. A user with a misconfigured
            # ACL on a single understand run dir would see the
            # whole bridge skip that run with no diagnostic — they
            # then re-ran /validate repeatedly and got the same
            # silent failure. Log permission errors specifically
            # (they're config-fixable) while staying silent on
            # broken-symlink class OSErrors.
            logger.debug(
                "understand_bridge: permission denied probing %s (%s) — skipped",
                d.name, exc,
            )
            continue
        except OSError:
            continue  # broken symlinks, transient races

        if target_resolved:
            from core.inventory import read_checklist
            # Accessor read (sharded layout included). Non-dict
            # shapes (array-shaped checklist.json) read as {} and
            # skip the candidate instead of crashing discovery.
            checklist = read_checklist(d)
            if not checklist:
                continue
            d_target = str(checklist.get("target_path", "") or "")
            if not d_target:
                continue
            if _is_url_target(d_target) or _is_url_target(target_resolved):
                if _normalize_url_target(d_target) != target_resolved:
                    continue
            elif str(Path(d_target).resolve()) != target_resolved:
                continue

        results.append(d)

    # Same vanished-mid-rank race as _rank_candidates — guard stat()
    # so a deleted dir doesn't kill the whole sort. Sort key 0 puts
    # vanished dirs at the bottom; they'll still be in `results` but
    # the caller's _rank_candidates layer guards subsequent stats.
    def _safe_mtime(d: Path) -> float:
        try:
            return d.stat().st_mtime
        except OSError:
            return 0.0
    results.sort(key=_safe_mtime, reverse=True)
    return results


def load_understand_context(
    understand_dir: Path,
    validate_dir: Path,
    stale_files: set[str] | None = None,
) -> dict[str, Any]:
    #Import /understand outputs as /validate starting state.
    understand_dir = Path(understand_dir)
    validate_dir = Path(validate_dir)
    validate_dir.mkdir(parents=True, exist_ok=True)
    if stale_files is None:
        stale_files = set()

    summary: dict[str, Any] = {
        "understand_dir": str(understand_dir),
        "context_map_loaded": False,
        "stale_files_excluded": sorted(stale_files),
        "attack_surface": {
            "sources": 0,
            "sinks": 0,
            "trust_boundaries": 0,
            "gaps": 0,
            "unchecked_flows": 0,
        },
        "flow_traces": {
            "count": 0,
            "imported_as_paths": 0,
        },
        "context_map": {},
    }

    # --- Load context-map.json ---
    context_map = _load_context_map(understand_dir)
    if context_map is None:
        logger.warning("understand_bridge: no context-map.json or binary-context-map.json found in %s", understand_dir)
        return summary

    # --- Normalise the context-map (path conventions, name backfill,
    #     hallucination warnings) BEFORE filtering so stale-file matching
    #     compares canonical paths. Otherwise an entry with `./foo.py`
    #     would survive a stale-files set containing the canonical
    #     `foo.py` and leak through. The validate dir's checklist is the
    #     ground truth for normalisation. ---
    from core.inventory import read_checklist
    validate_checklist = read_checklist(validate_dir)
    normalize_context_map(context_map, validate_checklist,
                          target_path=validate_checklist.get("target_path"))

    # --- Filter entries referencing stale files (now using normalised paths) ---
    filtered = _filter_context_map(context_map, stale_files)
    if filtered:
        logger.info("understand_bridge: excluded %d entries referencing stale files", filtered)

    summary["context_map_loaded"] = True
    summary["context_map"] = context_map
    # Surface the writer-side provenance stamp (a missing stamp reads
    # as untrusted + legacy) so downstream stages see the trust bit
    # without re-deriving it.
    summary["context_map_provenance"] = provenance_of(context_map)
    if summary["context_map_provenance"]["legacy"]:
        logger.info(
            "understand_bridge: context-map has no provenance stamp "
            "(legacy artifact) — treating content as untrusted")

    # --- Populate attack-surface.json ---
    surface_stats = _merge_attack_surface(
        context_map, validate_dir, _context_map_path(understand_dir))
    summary["attack_surface"] = surface_stats

    # --- Import flow-trace-*.json into attack-paths.json ---
    trace_stats = _import_flow_traces(understand_dir, validate_dir, stale_files)
    summary["flow_traces"] = trace_stats

    # --- Import unchecked_flows with SMT path_conditions ---
    # /understand --map's sink_details can carry optional
    # `path_conditions` / `path_profile` for memory-corruption /
    # arithmetic / bounds sinks. Forward each such unchecked_flow
    # as an attack-paths.json entry so /validate Stage B's SMT
    # pre-flight finds the conditions ready-made (saves the LLM
    # re-extracting from source). Sinks without path_conditions
    # are skipped — the existing priority_targets path covers
    # them for non-SMT consumers.
    map_smt_stats = _import_unchecked_flow_conditions(
        context_map, validate_dir,
    )
    summary["map_smt_paths"] = map_smt_stats

    logger.info(
        "understand_bridge: loaded context map from %s — "
        "%d sources, %d sinks, %d trust boundaries, %d unchecked flows, "
        "%d trace(s) imported as attack paths",
        understand_dir,
        surface_stats["sources"],
        surface_stats["sinks"],
        surface_stats["trust_boundaries"],
        surface_stats["unchecked_flows"],
        trace_stats["imported_as_paths"],
    )

    return summary




def load_understand_graph_context(
    validate_dir: Path,
    target_path: str,
) -> dict[str, Any]:
    """Import the persistent graph store as /validate starting state.

    This is the graph-first sibling of load_understand_context(). It
    rebuilds a context-map-compatible object from SQLite, then reuses the
    existing merge/import/enrich behaviour so Stage B sees the same shape it
    already understands. Missing DBs and empty graphs return a no-op summary.
    """
    validate_dir = Path(validate_dir)
    validate_dir.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {
        "graph_loaded": False,
        "graph_db": None,
        "context_map_loaded": False,
        "stale_files_excluded": [],
        "attack_surface": {
            "sources": 0,
            "sinks": 0,
            "trust_boundaries": 0,
            "gaps": 0,
            "unchecked_flows": 0,
        },
        "flow_traces": {"count": 0, "imported_as_paths": 0},
        "context_map": {},
    }
    try:
        from core.understand_graph import build_context_map, graph_path_for_run
    except Exception as exc:
        logger.debug("understand_bridge: graph API unavailable: %s", exc)
        return summary

    graph_path = graph_path_for_run(validate_dir, target_path)
    if not graph_path.exists():
        return summary
    context_map, stale_files = build_context_map(graph_path, target_path)
    if not context_map:
        return summary

    from core.inventory import read_checklist
    checklist = read_checklist(validate_dir)
    normalize_context_map(context_map, checklist,
                          target_path=checklist.get("target_path") or target_path)
    filtered = _filter_context_map(context_map, stale_files)
    if filtered:
        logger.info("understand_bridge: graph excluded %d entries referencing stale files", filtered)

    # Provenance chokepoint: graph memory replays persisted
    # /understand-LLM output, so the rebuilt map gets the same
    # treatment as every other bridge write — marked free-text
    # defanged, stamped untrusted.
    sanitise_free_text(context_map, CONTEXT_MAP_TEXT_SCHEMA)
    stamp_provenance(context_map, _BRIDGE_GENERATOR, untrusted=True)
    save_json(validate_dir / "context-map.graph.json", context_map, mode=0o600)
    surface_stats = _merge_attack_surface(
        context_map, validate_dir, validate_dir / "context-map.graph.json")
    map_smt_stats = _import_unchecked_flow_conditions(context_map, validate_dir)
    graph_path_stats = _import_graph_attack_paths(
        graph_path,
        target_path,
        validate_dir,
    )

    summary.update({
        "graph_loaded": True,
        "graph_db": str(graph_path),
        "context_map_loaded": True,
        "stale_files_excluded": sorted(stale_files),
        "attack_surface": surface_stats,
        "map_smt_paths": map_smt_stats,
        "graph_attack_paths": graph_path_stats,
        "context_map": context_map,
    })
    return summary


def normalize_context_map(context_map: dict[str, Any], checklist: dict[str, Any],
                          target_path: str | None = None) -> dict[str, Any]:
    """Mechanically fix up an LLM-produced context-map using the checklist
    as ground truth.

    Mutates ``context_map`` in place; returns it for chaining. Does six
    deterministic passes that are safe to run multiple times (idempotent):

    1. **Path normalisation** on every ``file:`` field across entry_points,
       sink_details, boundary_details. Strips leading ``./``; converts
       absolute paths under ``target_path`` to relative-from-target. The
       bridge's downstream strict-equality match is sensitive to this.

    2. **Name backfill** on entry_points and sink_details: when the LLM
       emitted ``file`` + ``line`` but no ``name``, look up the function
       in the checklist whose line range contains that line and inject
       the function's name. Enables function-level enrichment instead of
       falling back to file-level (which over-marks unrelated helpers).

    3. **File-existence validation**: warns when a context-map entry
       references a file that doesn't appear in the checklist. The
       wording distinguishes a file that exists on disk under the
       target (inventory-excluded or unsupported type) from one that
       doesn't (LLM hallucination).

    4. **Line-in-file sanity**: warns when a referenced line exceeds the
       file's known length.

    5. **Cross-reference validation**: warns when ``unchecked_flows``
       references entry_point or sink IDs that don't exist in the
       respective lists.

    6. **Library-surface augmentation** (``_augment_library_surface``): the
       first consumer of ``checklist['target_kind']``. For a library/hybrid
       target, stamps the kind, records the public API as a trust boundary +
       attacker-controlled source, and backfills the exported functions as
       entry points the LLM missed. No-op for application/unknown.

    Returns the (mutated) context_map for caller convenience. Bails as a
    no-op if either input is missing or wrong-typed.

    Passes 2-4 (the checklist-backed entry validation) need the
    checklist's file inventory as ground truth: when it has none
    (absent, unloadable — e.g. refused at its read byte-budget — or
    empty), ONE warning states that the checklist-backed entry
    validation is skipped, instead of a per-entry "not present in
    checklist" warning for every (existing) file the map references.
    Pass 5 (cross-reference ID validation) does not need the checklist
    and always runs.
    """
    if not isinstance(context_map, dict):
        return context_map

    # Path normalisation and cross-ref validation don't need the checklist
    # — run them unconditionally so callers without an inventory still
    # benefit from those passes.
    _normalize_paths(context_map, target_path)
    _validate_cross_refs(context_map)

    if not isinstance(checklist, dict):
        # Backfill / hallucination warnings need the checklist as ground truth.
        return context_map

    files_by_path = {
        str(fi.get("path")): fi
        for fi in _list_at(checklist, "files")
        if isinstance(fi, dict) and fi.get("path")
    }
    if not files_by_path:
        # No file inventory to validate against — the checklist is
        # absent, failed its byte-budget load (callers degrade an
        # unloadable checklist to ``{}``), or genuinely lists no
        # files. Per-entry validation against an empty inventory
        # would flag EVERY referenced file as "not present in
        # checklist (likely LLM hallucination)" — hundreds of false
        # warnings on a large map, all actively misleading (the
        # files exist; the ground truth is what's missing). Say so
        # once and skip the checklist-dependent passes; the
        # checklist-free passes (path normalisation, cross-reference
        # ID validation) already ran above.
        logger.warning(
            "normalize_context_map: checklist has no file inventory "
            "(missing, unloadable — e.g. over its read byte-budget — "
            "or empty); skipping checklist-backed entry validation "
            "(file-existence, line-range, name backfill)"
        )
        _augment_library_surface(context_map, checklist)
        return context_map
    # The checklist records its own target_path; use it when the caller
    # didn't pass one so the on-disk-but-excluded wording still engages.
    effective_target = target_path
    if not effective_target:
        checklist_target = checklist.get("target_path")
        if isinstance(checklist_target, str) and checklist_target:
            effective_target = checklist_target
    _backfill_and_validate_locations(context_map, files_by_path,
                                     effective_target)
    _augment_library_surface(context_map, checklist)
    return context_map


def _augment_library_surface(context_map: dict[str, Any],
                             checklist: dict[str, Any]) -> None:
    """6th normalise pass — the first consumer of ``checklist['target_kind']``.

    For a ``library``/``hybrid`` target the public/exported API *is* the attack
    surface: a consumer passes attacker-controlled data into the exported
    functions, so their parameters are untrusted sources. The LLM, looking for
    HTTP routes / a ``main``, often reports a pure library as having "no entry
    points"; this pass closes that gap deterministically from the inventory.

    Three additions (idempotent — safe to re-run, tagged with stable
    ``origin`` markers so a second pass adds nothing):
      1. Stamp ``context_map['target_kind']`` (+ reason) for any kind.
      2. A single ``library-api`` trust-boundary record and a matching
         attacker-controlled ``sources`` record.
      3. Backfill *every* exported function as an entry point (no cap —
         truncating attack surface is a false negative, and reachability
         already treats all exports as entries), deduped against entries the
         LLM already enumerated.

    No-op for ``application``/``unknown`` (and for pre-#719 checklists with no
    ``target_kind``), beyond the stamp.
    """
    kind = checklist.get("target_kind")
    if not kind:
        return
    context_map["target_kind"] = kind
    reason = checklist.get("target_kind_reason")
    if reason:
        context_map["target_kind_reason"] = reason
    if kind not in ("library", "hybrid"):
        return

    boundaries = context_map.setdefault("trust_boundaries", [])
    if isinstance(boundaries, list) and not any(
        isinstance(b, dict) and b.get("origin") == "library-surface"
        for b in boundaries
    ):
        boundaries.append({
            "boundary": "Public API surface (library/hybrid target): exported "
                        "functions are invoked by external consumers, so their "
                        "parameters are caller-controlled (untrusted).",
            "check": "",
            "origin": "library-surface",
        })

    sources = context_map.setdefault("sources", [])
    if isinstance(sources, list) and not any(
        isinstance(s, dict) and s.get("origin") == "library-surface"
        for s in sources
    ):
        sources.append({
            "type": "library_api",
            "entry": "exported public API parameters",
            "trust_level": "attacker_controlled",
            "origin": "library-surface",
        })

    eps = context_map.setdefault("entry_points", [])
    if not isinstance(eps, list):
        return
    # Dedup against entries the LLM already found (names are backfilled by the
    # prior pass) and against ones we add.
    seen: set[tuple[str, str]] = set()
    for ep in eps:
        if isinstance(ep, dict):
            f, n = ep.get("file"), ep.get("name")
            if isinstance(f, str) and isinstance(n, str):
                seen.add((f, n))

    # Use the same per-item entry predicate reachability uses, in library
    # mode: covers the dynamic/JVM EXPORTS *and* native LINKAGE entries (C
    # non-static, Go-exported, Rust-pub) — so a C/Rust/Go library's public API
    # surfaces too, not just the dynamic langs. library_mode=True is correct
    # here because we only reach this for a library/hybrid target.
    from core.analysis.reachability import _item_is_entry
    header_api_raw = checklist.get("header_api")
    # frozenset() over a non-iterable (int) crashed pre-fix, and a
    # STRING would silently become a set of characters — require the
    # collection shapes the inventory writer actually emits.
    header_api = (frozenset(header_api_raw)
                  if isinstance(header_api_raw, (list, tuple, set, frozenset))
                  and header_api_raw else None)
    added = 0
    for fi in _list_at(checklist, "files"):
        if not isinstance(fi, dict):
            continue
        lang = str(fi.get("language") or "")
        path = fi.get("path")
        if not isinstance(path, str):
            continue
        for item in fi.get("items") or []:
            if not isinstance(item, dict):
                continue
            if item.get("kind", "function") != "function":
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                continue
            if (path, name) in seen or not _item_is_entry(
                item, lang, library_mode=True, header_api=header_api,
            ):
                continue
            seen.add((path, name))
            added += 1
            eps.append({
                "id": f"EP-LIB-{added:03d}",
                "type": "library_api",
                "name": name,
                "file": path,
                "line": item.get("line_start"),
                "auth_required": False,
                "origin": "inventory-entry",
                "notes": "Library API entry point (export/linkage) — "
                         "reachable by external consumers.",
            })


# Top-level keys whose entries carry a (file, line) pair worth normalising.
_LOCATION_BEARING_SECTIONS = ("entry_points", "sink_details", "boundary_details")


def _list_at(d: Any, key: str) -> list[Any]:
    """Return d[key] if it's a list, else an empty list.

    Defensive guard for the many `for x in context_map.get(field) or []`
    sites: `or []` falls back to `[]` only when the value is *falsy*, so
    a truthy non-list (string, int, dict) would still hit `for x in 42`
    and raise TypeError. Use this helper at every iteration site.
    """
    if not isinstance(d, dict):
        return []
    v = d.get(key)
    return v if isinstance(v, list) else []


def _normalize_path(path: str, target_path: str | None) -> str:
    """Return the path normalised relative to target_path when possible.

    - Strips a leading ``./`` (claude often emits these).
    - Converts an absolute path under ``target_path`` to its relative form.
    - Leaves anything else untouched (no aggressive symlink resolution).
    """
    if not path:
        return path
    p = path.strip()
    p = p.removeprefix("./")
    if target_path and p.startswith("/"):
        try:
            rel = Path(p).resolve().relative_to(Path(target_path).resolve())
            return str(rel)
        except (ValueError, OSError):
            pass  # not under target_path; leave as-is
    return p


def _normalize_paths(context_map: dict[str, Any],
                     target_path: str | None) -> None:
    for section in _LOCATION_BEARING_SECTIONS:
        for entry in _list_at(context_map, section):
            if not isinstance(entry, dict):
                continue
            file = entry.get("file")
            # Only operate on strings — guard against LLM emitting a list,
            # int, or other non-string for `file:`. _normalize_path's
            # str.strip() would otherwise raise.
            if isinstance(file, str) and file:
                entry["file"] = _normalize_path(file, target_path)


def _find_containing_function(file_info: dict[str, Any],
                               line: int) -> dict[str, Any] | None:
    """Return the function in file_info whose line range contains ``line``.

    Strict pass: collect every function with both ``line_start`` and
    ``line_end`` such that ``line_start ≤ line ≤ line_end`` and return
    the one with the smallest span (so nested functions get attributed
    to the innermost match, not the enclosing function).

    Fallback (when no strict match): return the function with the
    closest preceding ``line_start`` — best-effort for inventories that
    don't track function ends. Under-approximates: a line past the end
    of the closest preceding function still gets attributed to it.
    """
    funcs = file_info.get("items")
    if not isinstance(funcs, list):
        funcs = _list_at(file_info, "functions")
    # Strict pass: collect every function whose range contains the line,
    # then pick the smallest span. Smallest-span wins so that nested
    # functions (Python closures, JS inner functions) get attributed to
    # the innermost match, not the outer enclosing function.
    strict_matches = []
    for fn in funcs:
        if not isinstance(fn, dict):
            continue
        ls = fn.get("line_start")
        line_start = ls if ls is not None else fn.get("line")
        line_end = fn.get("line_end")
        # Require both bounds to be ints — string-typed line numbers
        # from a corrupt checklist would otherwise raise TypeError on
        # the int-vs-str comparison below. Also reject bools to avoid
        # weird behaviour even though bool is a subclass of int.
        if not isinstance(line_start, int) or isinstance(line_start, bool):
            continue
        if not isinstance(line_end, int) or isinstance(line_end, bool):
            continue
        if line_start <= line <= line_end:
            strict_matches.append((line_end - line_start, fn))
    if strict_matches:
        strict_matches.sort(key=lambda c: c[0])
        return strict_matches[0][1]
    # Fallback: closest preceding line_start (under-approximates but better
    # than nothing for inventories without line_end).
    candidates = []
    for fn in funcs:
        if not isinstance(fn, dict):
            continue
        ls = fn.get("line_start")
        line_start = ls if ls is not None else fn.get("line")
        if not isinstance(line_start, int) or isinstance(line_start, bool):
            continue
        if line_start > line:
            continue
        candidates.append((line_start, fn))
    if not candidates:
        return None
    candidates.sort(key=lambda c: c[0], reverse=True)
    return candidates[0][1]


def _exists_under_target(file: str, target_path: str | None) -> bool:
    """True when ``file`` names a real file strictly under ``target_path``.

    Containment via :func:`core.paths.confine` before the ``is_file()``
    probe: LLM-emitted paths are untrusted, so ``..`` segments, absolute
    paths, and symlinks pointing outside the target must never make this
    check inspect files elsewhere on the host.
    """
    if not target_path or not file:
        return False
    p = confine(target_path, file)
    return p is not None and p.is_file()


def _backfill_and_validate_locations(context_map: dict[str, Any],
                                      files_by_path: dict[str, dict[str, Any]],
                                      target_path: str | None = None,
                                      ) -> None:
    for section in _LOCATION_BEARING_SECTIONS:
        for entry in _list_at(context_map, section):
            if not isinstance(entry, dict):
                continue
            file = entry.get("file")
            line = entry.get("line")
            # files_by_path lookup uses dict.get(), which raises
            # TypeError on unhashable types (list/dict). Require string.
            if not isinstance(file, str) or not file or not isinstance(line, int):
                continue

            file_info = files_by_path.get(file)
            if file_info is None:
                # A file the inventory skipped (exclude pattern,
                # unsupported type) is still a real reference — only a
                # file absent from disk warrants the hallucination label.
                if _exists_under_target(file, target_path):
                    logger.warning(
                        "normalize_context_map: %s entry references file %s "
                        "— exists on disk but is not in the inventory "
                        "(excluded or unsupported type)",
                        section, escape_nonprintable(file),
                    )
                else:
                    logger.warning(
                        "normalize_context_map: %s entry references file %s "
                        "not present in checklist (likely LLM hallucination)",
                        section, escape_nonprintable(file),
                    )
                continue

            total_lines = file_info.get("lines")
            if isinstance(total_lines, int) and line > total_lines:
                # escape_nonprintable on `file` so any control / ANSI / BIDI
                # chars in an attacker-influenced filename get rendered as
                # \xHH literals; raw %s would let them corrupt the terminal.
                logger.warning(
                    "normalize_context_map: %s entry references %s:%d "
                    "but file has only %d lines (likely LLM hallucination)",
                    section, escape_nonprintable(file), line, total_lines,
                )
                continue

            # Backfill name if absent. Only backfill string names — a
            # corrupt checklist with a non-string `name` field would
            # otherwise propagate the type bug into context_map and
            # crash enrich_checklist's tuple-key lookup downstream.
            if not entry.get("name"):
                func = _find_containing_function(file_info, line)
                if func:
                    func_name = func.get("name")
                    if isinstance(func_name, str) and func_name:
                        entry["name"] = func_name


def _validate_cross_refs(context_map: dict[str, Any]) -> None:
    # Set construction requires hashable values — if claude emits an id as
    # a list / dict, the comprehension would raise. Constrain to strings.
    ep_ids = {
        e.get("id") for e in _list_at(context_map, "entry_points")
        if isinstance(e, dict) and isinstance(e.get("id"), str) and e.get("id")
    }
    sink_ids = {
        s.get("id") for s in _list_at(context_map, "sink_details")
        if isinstance(s, dict) and isinstance(s.get("id"), str) and s.get("id")
    }
    for flow in _list_at(context_map, "unchecked_flows"):
        if not isinstance(flow, dict):
            continue
        # entry_point / sink may legitimately be either a single ID string
        # ("EP-001") or a list of IDs (multiple sources reaching one sink).
        # Collect into a uniform list before the membership check — set
        # membership on a raw list would raise TypeError (lists unhashable).
        for ep_ref in _as_id_list(flow.get("entry_point")):
            if ep_ref not in ep_ids:
                logger.warning(
                    "normalize_context_map: unchecked_flow references "
                    "entry_point %s not in entry_points list",
                    escape_nonprintable(ep_ref),
                )
        for sink_ref in _as_id_list(flow.get("sink")):
            if sink_ref not in sink_ids:
                logger.warning(
                    "normalize_context_map: unchecked_flow references "
                    "sink %s not in sink_details list",
                    escape_nonprintable(sink_ref),
                )


def _as_id_list(value: Any) -> list[str]:
    """Coerce a context-map ID reference into a list of string IDs.

    Accepts a single string, a list of strings (or mixed), or any other
    type. Non-string elements are dropped silently rather than raising —
    cross-ref validation is best-effort.
    """
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str) and v]
    return []


def enrich_checklist(checklist: dict[str, Any], context_map: dict[str, Any],
                     output_dir: str | None = None) -> dict[str, Any]:
    """Mark entry points and sinks as high-priority in a checklist.

    Mutates checklist in place. Returns the checklist for chaining.
    If output_dir is provided, saves the enriched checklist (symlink-safe).

    Pipeline (in order):
      1. Normalise the context-map (path conventions, name backfill, etc.).
      2. Clear any prior bridge-written priority markers from the
         checklist — re-runs reflect the current context-map exactly,
         not stale accumulation from previous runs.
      3. Build a (file, name|None) → reasons lookup from entry_points
         and sink_details.
      4. Walk the checklist; mark functions matching either file-level
         or function-level lookups; reasons accumulate as ``"+"``-joined
         sorted strings (single ``"sink"``, paired ``"entry_point+sink"``).
      5. Write ``priority_targets`` from ``unchecked_flows`` (cleared in
         step 2 so absent unchecked_flows means absent priority_targets).

    **Side effect:** also mutates ``context_map`` in place via
    ``normalize_context_map`` so missing names get backfilled (enabling
    function-level matching) and paths get normalised (avoiding silent
    strict-equality misses). Callers that need an unmodified context_map
    should pass a deep copy.
    """
    # Both inputs must be dict-shaped — defensive against malformed
    # callers (e.g. a list-typed checklist would crash on .get()).
    if not isinstance(checklist, dict) or not isinstance(context_map, dict):
        return checklist
    if not checklist or not context_map:
        return checklist

    # Normalise the context-map first so the lookup keys are consistent
    # with the checklist's path conventions and function names get filled
    # in from line ranges where claude omitted them.
    normalize_context_map(context_map, checklist,
                          target_path=checklist.get("target_path"))

    # Clear bridge-written priority markers from any prior enrich run.
    # Without this, a function previously marked priority=high would
    # retain that marker even after a refreshed context-map no longer
    # references it (stale data leak across re-runs). Re-running should
    # always reflect the current context-map's reasons exactly.
    #
    # Writers of ``priority`` / ``priority_reason``: there are TWO —
    #   1. ``enrich_checklist`` (this function): UPGRADES to "high".
    #   2. ``core.orchestration.reachability_enrichment.``
    #      ``mark_unreachable_low_priority``: DOWNGRADES to "low".
    # The blanket clear here is SAFE because the orchestration call
    # order (see ``agentic_passes._enrich_agentic_checklist`` →
    # ``_mark_unreachable_low_priority``) guarantees ``enrich_checklist``
    # runs FIRST and the reachability downgrade pass runs SECOND. Any
    # prior "low" mark we clear here would be re-stamped on the next
    # reachability pass; any prior "high" we clear is exactly what we
    # need to clear so a refreshed context-map can re-stamp accurately.
    # Reordering those two passes would re-introduce the stale-marker
    # leak this clear is defending against.
    _clear_prior_priority_markers(checklist)

    # Build lookup: (relative_path, function_name_or_None) → set of reasons.
    # When the context map provides a function name on an entry_point /
    # sink_detail entry we use it to scope the marker to that function only;
    # when name is absent we fall back to file-level marking (every function
    # in the file). Reasons accumulate so a function that is both an entry
    # point and a sink gets both labels rather than only the one written
    # last.
    priority_functions: dict[tuple, set] = {}

    def _record(entry: Any, reason: str) -> None:
        """Record a priority reason against the (file, name) key.

        Constrains both file and name to strings — tuple keys go into a
        dict and a list/dict-typed file or name would be unhashable and
        crash setdefault. Drops malformed entries silently rather than
        propagating the type bug. None for absent name (file-level
        marking).
        """
        if not isinstance(entry, dict):
            return
        file_path = entry.get("file", "")
        if not isinstance(file_path, str) or not file_path:
            return
        raw_name = entry.get("name")
        name = raw_name if isinstance(raw_name, str) and raw_name else None
        priority_functions.setdefault((file_path, name), set()).add(reason)

    for ep in _list_at(context_map, "entry_points"):
        _record(ep, "entry_point")
    for sink in _list_at(context_map, "sink_details"):
        _record(sink, "sink")

    # Walk checklist and mark matching functions. A function inherits
    # file-level reasons (entries written without a name) plus any
    # reasons keyed to its specific function name.
    for file_info in _list_at(checklist, "files"):
        if not isinstance(file_info, dict):
            continue
        path = file_info.get("path", "")
        if not isinstance(path, str):
            continue
        file_level_reasons = priority_functions.get((path, None), set())

        funcs = file_info.get("items")
        if not isinstance(funcs, list):
            funcs = _list_at(file_info, "functions")
        for func in funcs:
            if not isinstance(func, dict):
                continue
            raw_fname = func.get("name")
            # Function-level lookup needs a string name — non-string
            # would crash dict.get on the tuple key. Falling back to ""
            # means we just won't find a function-level match (file-level
            # reasons may still apply).
            fname = raw_fname if isinstance(raw_fname, str) else ""
            func_level_reasons = priority_functions.get((path, fname), set())
            reasons = file_level_reasons | func_level_reasons
            if reasons:
                func["priority"] = "high"
                # Deterministic concat — single reason renders as before
                # ("entry_point" or "sink"); the entry+sink case becomes
                # "entry_point+sink" (sorted alphabetically). Existing
                # consumers (analysis prompt builder, agent metadata copy)
                # render the string verbatim, no equality checks, so the
                # combined form passes through cleanly.
                func["priority_reason"] = "+".join(sorted(reasons))

    # Add unchecked flows as priority targets at the checklist level.
    # Each target also carries resolved entry-point / sink details
    # (file, line, name) looked up from the context-map, so downstream
    # consumers (Stage B prompts, /diagram, etc.) don't have to do the
    # ID → details join themselves. Additive — original ID fields are
    # preserved.
    unchecked = context_map.get("unchecked_flows")
    # Require a real list — accepting any truthy value would silently
    # produce an empty priority_targets for malformed shapes (e.g.
    # context-map with unchecked_flows: "string"), which is more
    # surprising than just leaving the cleared key absent.
    if isinstance(unchecked, list) and unchecked:
        ep_by_id, sink_by_id = _index_entries_by_id(context_map)
        targets = [
            _build_priority_target(flow, ep_by_id, sink_by_id)
            for flow in unchecked
            if isinstance(flow, dict)
        ]
        if targets:
            checklist["priority_targets"] = targets
            logger.info(
                "understand_bridge: marked %d unchecked flows as priority targets",
                len(targets),
            )

    if output_dir:
        from core.inventory import ChecklistBudgetExceededError, save_checklist
        # The enriched checklist mixes mechanical inventory with
        # LLM-derived priority markers from the context-map — stamp it
        # untrusted before the mechanical writer default applies.
        stamp_provenance(checklist, _BRIDGE_GENERATOR, untrusted=True,
                         overwrite_generator=False)
        try:
            save_checklist(output_dir, checklist)
        except ChecklistBudgetExceededError as exc:
            # Persisting is best-effort: the in-memory enrichment is
            # what the caller consumes, and losing it to an oversize
            # serialisation would un-prioritise every entry point and
            # sink for the rest of the run. The on-disk checklist
            # keeps its previous (pre-enrichment) content.
            logger.warning(
                "understand_bridge: enriched checklist not persisted "
                "(%s) — in-memory enrichment still applies", exc,
            )

    return checklist


def _index_entries_by_id(context_map: dict[str, Any]
                          ) -> tuple[dict[str, dict[str, Any]],
                                     dict[str, dict[str, Any]]]:
    """Build {id → entry} lookups for entry_points and sink_details.

    Skips entries with missing or non-string IDs (matching the defensive
    posture of _validate_cross_refs). Returns a pair (ep_by_id, sink_by_id).
    """
    ep_by_id: dict[str, dict[str, Any]] = {}
    for ep in _list_at(context_map, "entry_points"):
        if not isinstance(ep, dict):
            continue
        ep_id = ep.get("id")
        if isinstance(ep_id, str) and ep_id:
            ep_by_id[ep_id] = ep
    sink_by_id: dict[str, dict[str, Any]] = {}
    for sd in _list_at(context_map, "sink_details"):
        if not isinstance(sd, dict):
            continue
        sd_id = sd.get("id")
        if isinstance(sd_id, str) and sd_id:
            sink_by_id[sd_id] = sd
    return ep_by_id, sink_by_id


def _resolve_id_to_details(value: Any, by_id: dict[str, dict[str, Any]]
                            ) -> list[dict[str, Any]]:
    """Resolve a single ID or list of IDs into a list of detail dicts.

    Each detail keeps only the fields a downstream consumer actually
    needs: id, file, line, name. Missing IDs (typos, etc.) are dropped
    silently — _validate_cross_refs has already warned about them.
    Always returns a list for shape consistency.

    Type-checks each copied field — drops malformed values (list-typed
    file, string-typed line, etc.) rather than propagating the type bug
    to downstream consumers.
    """
    resolved: list[dict[str, Any]] = []
    for ref in _as_id_list(value):
        entry = by_id.get(ref)
        if not entry:
            continue
        out: dict[str, Any] = {"id": ref}
        # file / name must be non-empty strings; line must be int (and
        # not bool, which is an int subclass in Python).
        file_v = entry.get("file")
        if isinstance(file_v, str) and file_v:
            out["file"] = file_v
        line_v = entry.get("line")
        if isinstance(line_v, int) and not isinstance(line_v, bool):
            out["line"] = line_v
        name_v = entry.get("name")
        if isinstance(name_v, str) and name_v:
            out["name"] = name_v
        resolved.append(out)
    return resolved


def _build_priority_target(flow: dict[str, Any],
                            ep_by_id: dict[str, dict[str, Any]],
                            sink_by_id: dict[str, dict[str, Any]]
                            ) -> dict[str, Any]:
    """Build a priority_targets entry from one unchecked_flow.

    Preserves the original raw ID fields for backward compatibility and
    adds ``entry_points_resolved`` / ``sinks_resolved`` lists with each
    referenced entry's file / line / name pulled from the context-map.
    """
    return {
        "entry_point": flow.get("entry_point"),
        "sink": flow.get("sink"),
        "missing_boundary": flow.get("missing_boundary"),
        "source": "understand:map",
        "entry_points_resolved": _resolve_id_to_details(
            flow.get("entry_point"), ep_by_id),
        "sinks_resolved": _resolve_id_to_details(
            flow.get("sink"), sink_by_id),
    }


def _clear_prior_priority_markers(checklist: dict[str, Any]) -> None:
    """Remove bridge-written priority data so re-enrichment starts clean.

    Targets:
      - per-function ``priority`` and ``priority_reason`` fields
      - top-level ``priority_targets`` list

    Without this, a refreshed context-map that no longer references a
    previously-marked function would leave the stale marker in place,
    misleading downstream consumers (analysis prompt enrichment etc.)
    into thinking a now-irrelevant function is on a security-sensitive
    path.
    """
    checklist.pop("priority_targets", None)
    for file_info in _list_at(checklist, "files"):
        if not isinstance(file_info, dict):
            continue
        funcs = file_info.get("items")
        if not isinstance(funcs, list):
            funcs = _list_at(file_info, "functions")
        for func in funcs:
            if not isinstance(func, dict):
                continue
            func.pop("priority", None)
            func.pop("priority_reason", None)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _references_file(entry: dict[str, Any], stale_files: set[str]) -> bool:
    """Check if a context-map entry references any stale file.

    Entries use different formats:
    - entry_points/sink_details: {"file": "foo.c", ...}
    - sources: {"entry": "argv[1] @ foo.c:6"}
    - sinks: {"location": "foo.c:6 — strcpy(...)"}
    - trust_boundaries: {"boundary": "...", "check": "..."}
    """
    import re

    # Direct file field (entry_points, sink_details, trust_boundaries).
    # Constrain to strings — list/dict values would crash set membership
    # (lists aren't hashable). Pre-existing weakness exposed once the
    # upstream normalize started letting non-string `file:` values
    # through unmodified.
    f = entry.get("file", "")
    if isinstance(f, str) and f and f in stale_files:
        return True

    # Embedded in string fields — extract filename before ":"
    # Patterns: "... @ file.c:N", "file.c:N — ...", "src/auth.py:12"
    for field in ("entry", "location", "check"):
        val = entry.get(field, "")
        if not isinstance(val, str) or not val:
            continue
        # Extract all "word.ext:digits" tokens (filenames with line numbers).
        #
        # Pre-fix the pattern was `[\w./+-]+\.\w+(?=:\d)` without
        # `re.ASCII`. Python `\w` defaults to Unicode-aware match,
        # so a path containing Cyrillic, Arabic, CJK, etc. characters
        # was tokenised as a "filename" — but `stale_files` is a
        # set populated from the on-disk extractor (ASCII-encoded
        # POSIX paths). The match against `stale_files` then
        # fell through silently because the Unicode-tokenised
        # path string never equaled the ASCII canonical form,
        # leaving the entry as "not stale" when it actually was.
        #
        # Symptom: /understand JSON containing target paths with
        # non-ASCII characters (multi-locale codebases, Asian /
        # Slavic projects, intentionally-Unicode test fixtures)
        # treated stale-file matches as misses, leaving stale
        # references in the bridged context map.
        #
        # `re.ASCII` makes `\w` match ONLY [a-zA-Z0-9_], aligning
        # with the on-disk path tokenisation. Length cap added
        # at the same time — operator-edited JSON containing a
        # giant single token (broken JSON serialiser, included
        # base64) would re-scan repeatedly across all val
        # occurrences.
        for match in re.findall(r'[\w./+-]{1,1024}\.\w{1,32}(?=:\d)', val, flags=re.ASCII):
            if match in stale_files:
                return True

    return False


def _filter_context_map(context_map: dict[str, Any], stale_files: set[str]) -> int:
    """Remove entries referencing stale files from the context map. Mutates in place.

    Returns the number of entries removed.
    """
    if not stale_files:
        return 0

    removed = 0

    # Filter list-of-dict fields
    for key in ("entry_points", "sources", "sinks", "sink_details",
                "trust_boundaries", "boundary_details"):
        items = context_map.get(key)
        if not isinstance(items, list):
            continue
        clean = [e for e in items if isinstance(e, dict) and not _references_file(e, stale_files)]
        removed += len(items) - len(clean)
        context_map[key] = clean

    # Filter unchecked_flows — references entry_points/sinks by ID, so
    # resolve IDs to files first, then drop flows touching stale files.
    #
    # We need the original entry_points/sink_details to know which IDs
    # were removed. But we already filtered those lists above. Instead,
    # collect IDs from the entries we kept and drop flows referencing
    # any ID that's NOT in the kept set.
    # Pre-fix:
    #   {ep.get("id") for ep in context_map.get("entry_points", []) if ep.get("id")}
    # crashed with `AttributeError: 'str' object has no
    # attribute 'get'` when the JSON had a non-dict entry
    # in the list. /understand output IS user-controlled
    # (typically operator-edited or LLM-emitted JSON), so a
    # malformed file with `entry_points: ["main", {...}]`
    # crashed the whole bridge instead of degrading
    # gracefully. Same for sink_details.
    #
    # Filter to dict entries first; non-dicts get dropped
    # silently (the schema-validate step has already
    # complained about them, no need to repeat).
    kept_ep_ids = {
        ep.get("id")
        for ep in _list_at(context_map, "entry_points")
        if isinstance(ep, dict) and ep.get("id")
    }
    kept_sink_ids = {
        s.get("id")
        for s in _list_at(context_map, "sink_details")
        if isinstance(s, dict) and s.get("id")
    }

    flows = context_map.get("unchecked_flows", [])
    if isinstance(flows, list):
        # Pre-fix the filter assumed `entry_point` / `sink` were
        # always single strings — `f.get("entry_point") in kept_ep_ids`
        # silently produced False when /understand emitted a flow
        # with a list of IDs (multi-source fan-in or multi-sink
        # fan-out, both legitimate per the context-map schema).
        # That drop reported the flow as "stale-filtered" when in
        # fact every referenced ID survived; downstream consumers
        # then lost a flow that should have been kept.
        #
        # Also `f.get(...)` raised AttributeError if a non-dict
        # element snuck into `flows`. Guard for that too.
        def _flow_ids(f, key, kept):
            v = f.get(key)
            if v is None:
                return False  # missing field — stale-by-default
            if isinstance(v, list):
                # Empty list = no IDs to validate; treat as
                # missing (stale-drop). Non-empty: every ID must
                # survive.
                if not v:
                    return False
                return all(item in kept for item in v)
            # Scalar (typical case): str / int / etc.
            return v in kept

        clean = [
            f for f in flows
            if isinstance(f, dict)
            and _flow_ids(f, "entry_point", kept_ep_ids)
            and _flow_ids(f, "sink", kept_sink_ids)
        ]
        removed += len(flows) - len(clean)
        context_map["unchecked_flows"] = clean

    return removed


def _context_map_path(understand_dir: Path) -> Path:
    """The context-map file an understand dir carries.

    Single source for the source/binary spelling choice, so the
    attack-surface provenance stamp names the file actually loaded.
    """
    path = understand_dir / "context-map.json"
    if not path.exists():
        path = understand_dir / "binary-context-map.json"
    return path


def _load_context_map(understand_dir: Path) -> dict[str, Any] | None:
    #Load context-map.json (or binary-context-map.json) from an understand output directory.
    context_map_path = _context_map_path(understand_dir)
    if not context_map_path.exists():
        return None

    data = load_json(context_map_path, max_bytes=64 * 1024 * 1024)
    if not isinstance(data, dict):
        logger.warning("understand_bridge: context-map.json is not a JSON object")
        return None

    # Basic shape validation — sources and sinks should be lists
    for key in ("sources", "sinks", "trust_boundaries"):
        val = data.get(key)
        if val is not None and not isinstance(val, list):
            logger.warning("understand_bridge: context-map.json '%s' is not a list, skipping", key)
            data[key] = []

    return data


def _merge_attack_surface(
    context_map: dict[str, Any],
    validate_dir: Path,
    imported_from: Path,
) -> dict[str, Any]:
    # Populate or merge attack-surface.json from context-map data.
    surface_path = validate_dir / "attack-surface.json"

    # Extract the three required keys from the context map. _list_at
    # everywhere: _load_context_map coerces the three required keys to
    # lists, but boundary_details is unguarded there, and LLM-shaped
    # scalar values must skip, not crash the import.
    new_sources = _list_at(context_map, "sources")
    new_sinks = _list_at(context_map, "sinks")
    new_boundaries = _list_at(context_map, "trust_boundaries")

    # Annotate trust boundaries with gap information from boundary_details
    gap_count = 0
    all_boundary_details = _list_at(context_map, "boundary_details")
    for boundary in new_boundaries:
        # LLM output routinely renders trust_boundaries as a list of
        # STRINGS — a non-dict entry crashed _boundary_matches (and the
        # gaps assignment) pre-fix. Skip; the merge below keys dicts.
        if not isinstance(boundary, dict):
            continue
        for bd in all_boundary_details:
            if not isinstance(bd, dict):
                continue
            if bd.get("gaps") and _boundary_matches(boundary, bd):
                boundary["gaps"] = bd["gaps"]
                boundary["gaps_source"] = "understand:map"
                gap_count += 1
                break

    changed = False
    if surface_path.exists():
        _raw_surf = load_json(surface_path)
        existing = _raw_surf if isinstance(_raw_surf, dict) else {}
        merged_sources, sources_changed = _merge_list_by_key(
            _list_at(existing, "sources"), new_sources, key="entry"
        )
        merged_sinks, sinks_changed = _merge_list_by_key(
            _list_at(existing, "sinks"), new_sinks, key="location"
        )
        merged_boundaries, boundaries_changed = _merge_list_by_key(
            _list_at(existing, "trust_boundaries"), new_boundaries,
            key="boundary"
        )
        # Rewrite when the merge added an entry OR updated fields on
        # an existing one (content-derived, not a length delta —
        # update-only re-runs must persist too).
        changed = sources_changed or sinks_changed or boundaries_changed
    else:
        merged_sources = new_sources
        merged_sinks = new_sinks
        merged_boundaries = new_boundaries
        changed = bool(new_sources or new_sinks or new_boundaries)

    taint_confirmed = 0
    for src in merged_sources:
        # sources can carry LLM-shaped string entries — skip, don't
        # crash the count (same guard as _merge_list_by_key applies).
        if isinstance(src, dict) and src.get("has_taint_flow"):
            taint_confirmed += 1

    # Advisory token-enforcement attach: when the understand run also
    # carries a token-map.json (study token_checks projection), stamp
    # each mapped entry point with its enforcement fact. Hint only —
    # this never writes status/priority, and "enforced" is a call-
    # presence witness, never a suppression licence (skip paths still
    # map as enforced).
    try:
        from core.concepts.token_map import annotate_entry_points
        annotate_entry_points(
            _list_at(context_map, "entry_points"), imported_from.parent,
        )
    except Exception:
        logger.debug("token-enforcement attach skipped", exc_info=True)

    if changed:
        attack_surface = {
            "sources": merged_sources,
            "sinks": merged_sinks,
            "trust_boundaries": merged_boundaries,
            "entry_points": _list_at(context_map, "entry_points"),
            "sink_details": _list_at(context_map, "sink_details"),
            "boundary_details": _list_at(context_map, "boundary_details"),
            "unchecked_flows": _list_at(context_map, "unchecked_flows"),
            "_imported_from": str(imported_from),
            "_imported_at": datetime.now(timezone.utc).isoformat(),
        }
        taint_summary = context_map.get("taint_summary")
        if taint_summary:
            attack_surface["taint_summary"] = taint_summary
        # Provenance chokepoint: the surface is a selective copy of the
        # LLM-authored context-map (merged with whatever Stage B wrote),
        # so it is stamped untrusted; marked free-text fields are
        # defanged before persisting.
        from packages.exploitability_validation.schemas import (
            ATTACK_SURFACE_SCHEMA,
        )
        sanitise_free_text(attack_surface, ATTACK_SURFACE_SCHEMA)
        stamp_provenance(attack_surface, _BRIDGE_GENERATOR, untrusted=True)
        # mode=0o600 — attack-surface JSON lists entry points, trust
        # boundaries, and sinks. Default umask makes this readable to
        # other local users; on multi-tenant hosts the file is a soft-
        # spot map for any sibling process.
        save_json(surface_path, attack_surface, mode=0o600)

    unchecked_count = len(_list_at(context_map, "unchecked_flows"))
    return {
        "sources": len(merged_sources),
        "sinks": len(merged_sinks),
        "trust_boundaries": len(merged_boundaries),
        "gaps": gap_count,
        "unchecked_flows": unchecked_count,
        "taint_confirmed": taint_confirmed,
    }


def _trace_references_stale(trace: dict[str, Any], stale_files: set[str]) -> bool:
    """Check if a flow trace references any stale file via its steps."""
    import re

    for step in _list_at(trace, "steps"):
        # Non-dict steps (LLM-shaped string steps) can't reference a
        # file by field; skip rather than AttributeError on .get.
        if not isinstance(step, dict):
            continue
        # Direct file field — exact match. Non-string values are
        # unhashable (set membership crashed pre-fix) — skip them.
        f = step.get("file", "")
        if isinstance(f, str) and f and f in stale_files:
            return True
        # Embedded in action/result strings — extract filenames via regex.
        # Pre-fix the pattern was `[\w./+-]+\.\w+(?=:\d)` without
        # bounds and without `re.ASCII`. Two issues:
        #   * Unbounded greedy `+` quantifiers — pathological action /
        #     result strings (operator pasted a base64 blob, an LLM
        #     emitted a 100K-char identifier-shaped run, malformed
        #     JSON serialiser concatenated huge run) burned CPU
        #     scanning the regex engine for a "filename ending in
        #     .ext: digit". Same ReDoS shape that the sister callsite
        #     at understand_bridge.py:1034 was already hardened
        #     against in batch RX66 (file-token findall).
        #   * Unicode-default `\w` admits Cyrillic / CJK / Devanagari
        #     "filenames" that never match the ASCII canonical form
        #     in `stale_files`, so the staleness check silently
        #     missed real matches when the upstream encoded glyphs.
        # Apply the same bounds (`{1,1024}` for the path body,
        # `{1,32}` for the extension) + `re.ASCII` for parity.
        for field in ("action", "result"):
            val = step.get(field, "")
            # re.findall requires a string — an LLM-shaped list/dict
            # value crashed the staleness check pre-fix.
            if isinstance(val, str) and val:
                for match in re.findall(r'[\w./+-]{1,1024}\.\w{1,32}(?=:\d)', val, flags=re.ASCII):
                    if match in stale_files:
                        return True
    return False


def _trace_path_id(trace: dict[str, Any], trace_file: Path) -> str:
    """Resolve the attack-path id for an imported flow trace.

    Single choke point for both consumers — the import loop's dedup
    key and the persisted entry built by ``_trace_to_attack_path`` —
    so the two can never diverge.

    An LLM-shaped non-string id (dict/list) is unhashable — the dedup
    membership check crashed pre-fix — and an absent/empty id has
    nothing to key on: both fall back to the filename stem. Trace
    files are LLM-named (``flow-trace-<entry-id>.json``) with an
    unpinned entry id, so the stem runs up to ~250 filesystem-bounded
    chars — the FALLBACK is clamped to the element-id bound. A string
    id the trace carries itself passes through untouched, as does any
    stem already under the bound.
    """
    path_id = trace.get("id", "")
    if not isinstance(path_id, str) or not path_id:
        return _clamp_element_id(trace_file.stem)
    return path_id


def _import_flow_traces(
    understand_dir: Path,
    validate_dir: Path,
    stale_files: set[str] | None = None,
) -> dict[str, Any]:
    # Import flow-trace-*.json files as initial entries in attack-paths.json.
    trace_files = sorted(understand_dir.glob("flow-trace-*.json"))
    if not trace_files:
        return {"count": 0, "imported_as_paths": 0, "skipped_stale": 0}

    if stale_files is None:
        stale_files = set()

    paths_path = validate_dir / "attack-paths.json"
    existing_paths: list[dict[str, Any]] = []
    if paths_path.exists():
        loaded = load_json(paths_path)
        if isinstance(loaded, list):
            existing_paths = loaded
        else:
            # Malformed paths_path: pre-fix two failure modes both
            # silently destroyed operator data:
            #
            #   * imported>0 → save_json() overwrote the malformed
            #     file with the freshly-imported paths, deleting
            #     whatever the operator had there (corrupt-but-
            #     recoverable JSON, hand-edited notes, an in-progress
            #     export).
            #   * imported==0 → the malformed file STAYED on disk
            #     and downstream consumers (Stage E, /diagram) tried
            #     to read it and failed in their own surprising ways
            #     because the bridge gave no signal that paths_path
            #     was unreadable.
            #
            # Move the malformed file aside to a `.malformed-<ts>`
            # sibling so the operator can inspect / recover it,
            # and warn loudly. Then proceed as if paths_path didn't
            # exist (existing_paths stays []).
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            quarantine = paths_path.with_suffix(
                paths_path.suffix + f".malformed-{ts}"
            )
            try:
                paths_path.rename(quarantine)
                logger.warning(
                    "understand_bridge: %s was not a JSON list "
                    "(loaded=%s); moved aside to %s",
                    paths_path.name, type(loaded).__name__, quarantine.name,
                )
            except OSError as exc:
                logger.warning(
                    "understand_bridge: %s was not a JSON list and could "
                    "not be quarantined (%s) — proceeding with empty list",
                    paths_path.name, exc,
                )

    # Track which IDs are already present to avoid duplicates. Non-dict
    # elements (a hand-edited attack-paths.json holding strings) are
    # skipped — .get on them crashed the whole import pre-fix.
    existing_ids = {p.get("id") for p in existing_paths
                    if isinstance(p, dict) and p.get("id")}

    imported = 0
    skipped_stale = 0
    for trace_file in trace_files:
        trace = load_json(trace_file)
        if not isinstance(trace, dict):
            logger.warning("understand_bridge: skipping malformed trace file %s",
                           escape_nonprintable(str(trace_file)))
            continue

        path_id = _trace_path_id(trace, trace_file)
        if path_id in existing_ids:
            logger.debug("understand_bridge: skipping already-imported trace %s",
                         escape_nonprintable(str(path_id)))
            continue

        if stale_files and _trace_references_stale(trace, stale_files):
            logger.info("understand_bridge: skipping stale trace %s",
                        escape_nonprintable(str(path_id)))
            skipped_stale += 1
            continue

        attack_path = _trace_to_attack_path(trace, trace_file)
        existing_paths.append(attack_path)
        existing_ids.add(path_id)
        imported += 1

    if imported > 0:
        # Provenance chokepoint: per-element stamp (top-level array),
        # untrusted — content comes from LLM-authored flow traces.
        # Existing generator ids on already-stamped elements survive.
        _sanitise_and_stamp_paths(existing_paths)
        # mode=0o600 — attack-paths.json persists exploitation chains
        # (steps, blockers, proximity scores) imported from /understand
        # --trace. Same threat profile as attack-surface.json above.
        save_json(paths_path, existing_paths, mode=0o600)

    return {"count": len(trace_files), "imported_as_paths": imported, "skipped_stale": skipped_stale}


def _import_unchecked_flow_conditions(
    context_map: dict[str, Any],
    validate_dir: Path,
) -> dict[str, Any]:
    """Import path_conditions from sink_details into attack-paths.json.

    Walks `unchecked_flows`; for each flow whose referenced sink_detail
    has `path_conditions` set, writes an attack-paths.json entry
    carrying those conditions (+ optional `path_profile`). /validate
    Stage B's SMT pre-flight then finds them ready-made instead of
    re-extracting from source.

    Skips flows whose sink_detail has no path_conditions — those stay
    in priority_targets (existing path) without polluting attack-paths.

    Returns {"count": <total>, "imported_as_paths": <with_conditions>,
    "skipped_no_conditions": <without>}.
    """
    flows = _list_at(context_map, "unchecked_flows")
    if not flows:
        return {"count": 0, "imported_as_paths": 0, "skipped_no_conditions": 0}

    _, sink_by_id = _index_entries_by_id(context_map)

    paths_path = validate_dir / "attack-paths.json"
    existing_paths: list[dict[str, Any]] = []
    if paths_path.exists():
        loaded = load_json(paths_path)
        if isinstance(loaded, list):
            existing_paths = loaded
    # Non-dict elements skipped — same guard as _import_flow_traces.
    existing_ids = {p.get("id") for p in existing_paths
                    if isinstance(p, dict) and p.get("id")}

    # Legacy compat: earlier bridge versions derived IDs from the
    # flow's INDEX (map-flow-000, ...). Index IDs collide across
    # refreshed context-maps — a different flow landing at index 0
    # was skipped as "already imported". New IDs hash the flow's
    # content (entry_point + sink) instead, so a re-imported flow
    # dedups against itself and a new flow never collides. Legacy
    # entries stay on disk untouched; to avoid re-importing a flow
    # that already exists under a legacy index ID, its name string
    # (which embeds entry_point → sink) doubles as the dedup key.
    import hashlib
    import re as _re
    legacy_names = {
        p.get("name") for p in existing_paths
        if isinstance(p, dict)
        and _re.fullmatch(r"map-flow-\d+", str(p.get("id", "")))
    }

    imported = 0
    skipped = 0
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        sink_id = flow.get("sink")
        sink = sink_by_id.get(sink_id) if isinstance(sink_id, str) else None
        if not sink:
            skipped += 1
            continue
        pc = _validate_path_conditions(
            sink.get("path_conditions"), f"sink_detail:{sink_id}",
        )
        if pc is None:
            skipped += 1
            continue
        entry_name = (
            f"Imported from /understand --map: "
            f"{flow.get('entry_point')} → {sink_id}"
        )
        digest = hashlib.sha256(
            f"{flow.get('entry_point')!r}|{sink_id}".encode(),
        ).hexdigest()[:12]
        path_id = f"map-flow-{digest}"
        if path_id in existing_ids or entry_name in legacy_names:
            continue
        entry: dict[str, Any] = {
            "id": path_id,
            "name": entry_name,
            "finding": "",
            "steps": [],
            "proximity": 0,
            "blockers": [],
            "status": "uncertain",
            "source": "understand:map",
            "imported_at": datetime.now(timezone.utc).isoformat(),
            "path_conditions": pc,
        }
        pp = _validate_path_profile(
            sink.get("path_profile"), f"sink_detail:{sink_id}",
        )
        if pp is not None:
            entry["path_profile"] = pp
        existing_paths.append(entry)
        existing_ids.add(path_id)
        imported += 1

    if imported > 0:
        # Provenance chokepoint — see comment on the earlier
        # paths_path write.
        _sanitise_and_stamp_paths(existing_paths)
        # mode=0o600 — see comment on the earlier paths_path write.
        save_json(paths_path, existing_paths, mode=0o600)

    return {
        "count": len(flows),
        "imported_as_paths": imported,
        "skipped_no_conditions": skipped,
    }


def _sanitise_and_stamp_paths(paths: list) -> None:
    """Defang free-text fields and stamp every attack-path element."""
    from packages.exploitability_validation.schemas import ATTACK_PATH_SCHEMA

    sanitise_free_text(paths, {"items": ATTACK_PATH_SCHEMA})
    stamp_provenance(paths, _BRIDGE_GENERATOR, untrusted=True,
                     overwrite_generator=False)


def _defang_strings_deep(obj: Any) -> None:
    """Defang EVERY string value in a JSON-shaped structure, in place.

    For bridge artifacts with no formal schema that embed whole raw
    node/flow dicts from graph memory (arbitrary keys, LLM-authored
    values quoting target identifiers) — a marked-field walk cannot
    reach them, so every string gets the artifact-tier escape.
    """
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, str):
                obj[key] = sanitise_artifact_text(value)
            else:
                _defang_strings_deep(value)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            if isinstance(value, str):
                obj[i] = sanitise_artifact_text(value)
            else:
                _defang_strings_deep(value)




def _import_graph_attack_paths(
    graph_path: Path,
    target_path: str,
    validate_dir: Path,
) -> dict[str, Any]:
    """Import graph-derived source->sink paths into attack-paths.json."""
    try:
        from core.understand_graph import attack_paths as _graph_attack_paths
    except Exception as exc:
        logger.debug("understand_bridge: graph attack path API unavailable: %s", exc)
        return {"count": 0, "imported_as_paths": 0}

    graph_paths = _graph_attack_paths(
        graph_path,
        target_path,
        unchecked_only=True,
        limit=100,
    )
    if not graph_paths:
        return {"count": 0, "imported_as_paths": 0}

    # Provenance chokepoint: graph paths replay persisted
    # /understand-LLM output (labels, missing_boundary, evidence, and
    # whole raw node dicts quote target identifiers). This artifact
    # has no formal schema and embeds arbitrary-keyed raw dicts, so
    # every string is defanged; stamped untrusted per element like the
    # sibling importers' writes. Defanging BEFORE the attack-path
    # entries are built below means those entries inherit clean text.
    _defang_strings_deep(graph_paths)
    stamp_provenance(graph_paths, _BRIDGE_GENERATOR, untrusted=True,
                     overwrite_generator=False)
    save_json(validate_dir / "graph-priority-paths.json", graph_paths, mode=0o600)

    paths_path = validate_dir / "attack-paths.json"
    existing_paths: list[dict[str, Any]] = []
    if paths_path.exists():
        loaded = load_json(paths_path)
        if isinstance(loaded, list):
            existing_paths = loaded
    existing_ids = {p.get("id") for p in existing_paths if isinstance(p, dict) and p.get("id")}

    imported = 0
    for item in graph_paths:
        path_id = item.get("id")
        if not path_id or path_id in existing_ids:
            continue
        entry = item.get("entry") or {}
        sink = item.get("sink") or {}
        attack_path = {
            "id": path_id,
            "name": f"Graph path: {entry.get('label') or entry.get('id')} -> {sink.get('label') or sink.get('id')}",
            "finding": str(sink.get("id") or ""),
            "steps": item.get("steps") or [],
            "proximity": 7 if item.get("unchecked") else 4,
            "proximity_description": (
                "Graph memory shows attacker-controlled entry reaching a sink "
                "with no effective trust boundary recorded."
                if item.get("unchecked") else
                "Graph memory shows a bounded entry-to-sink path."
            ),
            "blockers": [],
            "status": "uncertain",
            "source": "understand:graph",
            "confidence": item.get("confidence") or "candidate",
            "evidence": item.get("evidence") or {},
            "missing_boundary": item.get("missing_boundary") or "",
            "imported_from": str(graph_path),
            "imported_at": datetime.now(timezone.utc).isoformat(),
        }
        existing_paths.append(attack_path)
        existing_ids.add(path_id)
        imported += 1

    if imported:
        # Provenance chokepoint — see comment on the flow-trace
        # importer's paths_path write.
        _sanitise_and_stamp_paths(existing_paths)
        # mode=0o600 — see comment on the flow-trace importer's write.
        save_json(paths_path, existing_paths, mode=0o600)

    return {"count": len(graph_paths), "imported_as_paths": imported}


def _trace_to_attack_path(trace: dict[str, Any], trace_file: Path) -> dict[str, Any]:
    #Convert a flow-trace dict into an attack-paths entry.

    # Same resolver as the import loop's dedup key, so the persisted
    # id and the dedup id can never diverge.
    path_id = _trace_path_id(trace, trace_file)
    # Clamp proximity to the attack-path schema's 0-10 integer range:
    # the field is LLM-authored in the trace file, and an out-of-range
    # or non-numeric value would rank the imported path above every
    # Stage-B-produced one (or crash later numeric sorts).
    proximity = trace.get("proximity", 0)
    try:
        proximity = int(proximity)
    except (TypeError, ValueError):
        proximity = 0
    proximity = max(0, min(10, proximity))
    path = {
        "id": path_id,
        "name": trace.get("name", f"Imported trace: {trace_file.stem}"),
        # finding may not exist yet (trace ran before /validate) — leave blank
        "finding": trace.get("finding", ""),
        "steps": trace.get("steps", []),
        "proximity": proximity,
        "blockers": trace.get("blockers", []),
        "branches": trace.get("branches", []),
        "status": "uncertain",
        "source": TRACE_SOURCE_LABEL,
        "imported_from": str(trace_file),
        "imported_at": datetime.now(timezone.utc).isoformat(),
    }

    # Carry through attacker control summary as an annotation — useful context
    # for Stage B when forming hypotheses without duplicating the trace schema.
    attacker_control = trace.get("attacker_control")
    if attacker_control:
        path["attacker_control"] = attacker_control

    # trace_verdict is ENUM-constrained, derived from the summary's
    # boolean fields — the prose verdict used to ride the field
    # verbatim, handing the trace's LLM a free-string authority
    # channel into Stage B prompts. The prose survives as an
    # explicitly-named note field instead. LLM-shaped traces render
    # summary as a plain STRING often enough — .get on it crashed the
    # whole import pre-fix; skip-with-nothing is the file's
    # established degradation for malformed optional fields.
    summary = trace.get("summary")
    if isinstance(summary, dict):
        if summary.get("flow_confirmed"):
            path["trace_verdict"] = "flow_confirmed"
        elif summary.get("sink_reachable"):
            path["trace_verdict"] = "sink_reachable"
        else:
            path["trace_verdict"] = "flow_unconfirmed"
        if summary.get("verdict"):
            path["trace_verdict_note"] = str(summary["verdict"])

    # Forward SMT path-feasibility hints when present and well-formed.  Both
    # fields are optional — Stage E falls back to extracting conditions from
    # source if absent.  Malformed values are dropped with a logged warning
    # rather than passed through; better Stage E re-extracts than confuses
    # itself with bad data.
    pc = _validate_path_conditions(trace.get("path_conditions"), str(trace_file))
    if pc is not None:
        path["path_conditions"] = pc
    pp = _validate_path_profile(trace.get("path_profile"), str(trace_file))
    if pp is not None:
        path["path_profile"] = pp

    return path


def _validate_path_conditions(
    conditions: Any, source: str,
) -> list[Any] | None:
    """Validate the optional ``path_conditions`` field on a flow trace.

    Returns the conditions list if every element is a string or a
    ``{"text": str, ...}`` dict (matching the shape
    ``raptor-smt-validate-path --stdin`` accepts).  Returns ``None`` —
    dropping the field entirely with a logged warning — if the value is
    malformed.  Better the consumer re-extracts than confuses itself
    with bad data.
    """
    if conditions is None:
        return None
    if not isinstance(conditions, list):
        logger.warning(
            "understand_bridge: %s path_conditions must be a list, got %s — dropping",
            source, type(conditions).__name__,
        )
        return None
    for i, c in enumerate(conditions):
        if isinstance(c, str):
            continue
        if isinstance(c, dict):
            text = c.get("text") or c.get("condition")
            if not isinstance(text, str) or not text:
                logger.warning(
                    "understand_bridge: %s path_conditions[%d] missing/invalid 'text' — dropping field",
                    source, i,
                )
                return None
            continue
        logger.warning(
            "understand_bridge: %s path_conditions[%d] must be str or dict, got %s — dropping field",
            source, i, type(c).__name__,
        )
        return None
    return conditions


def _validate_path_profile(profile: Any, source: str) -> str | None:
    """Validate the optional ``path_profile`` field on a flow trace.

    Must be one of the stdint-style names accepted by
    ``raptor-smt-validate-path``.  Drops the field with a warning on
    anything else.
    """
    if profile is None:
        return None
    if not isinstance(profile, str) or profile not in _VALID_PROFILE_NAMES:
        logger.warning(
            "understand_bridge: %s path_profile must be one of %s, got %r — dropping",
            source, sorted(_VALID_PROFILE_NAMES), profile,
        )
        return None
    return profile


def _merge_list_by_key(
    existing: list[dict], incoming: list[dict], key: str
) -> tuple[list[dict], bool]:
    """Merge two lists of dicts, de-duplicating on a string key field.

    A key collision UPDATES the existing entry with the incoming
    fields (incoming wins per field; existing-only fields survive) —
    re-runs recompute per-entry enrichment like ``has_taint_flow`` and
    ``gaps`` on already-known entries, and dropping the incoming twin
    silently discarded those updates. Returns ``(merged, changed)``
    where ``changed`` is CONTENT-derived: true when an entry was added
    or any collision update altered a field (a pure length delta
    missed update-only re-runs, so they were never persisted).
    """
    by_key: dict[str, dict] = {}
    for item in existing:
        if isinstance(item, dict) and item.get(key):
            by_key[item[key]] = item

    result = list(existing)
    changed = False
    for item in incoming:
        if not isinstance(item, dict):
            continue
        item_key = item.get(key, "")
        if item_key and item_key in by_key:
            target = by_key[item_key]
            updates = {k: v for k, v in item.items()
                       if k not in target or target[k] != v}
            if updates:
                target.update(updates)
                changed = True
            continue
        result.append(item)
        changed = True
        if item_key:
            by_key[item_key] = item

    return result, changed


def _boundary_matches(boundary: dict[str, Any], detail: dict[str, Any]) -> bool:
    """Check whether a trust_boundaries entry corresponds to a boundary_details entry.

    Pre-fix used a bare substring containment check
    (`boundary_name in detail_id or detail_id in boundary_name`)
    with only a 4-char minimum-length guard. That produced
    false positives like:
        boundary_name = "auth"
        detail_id     = "author_handler"
    `"auth" in "author_handler"` is True — but the two refer to
    semantically-distinct boundaries. Operators saw bridged
    `boundary_details` entries getting wrongly attributed to
    auth boundaries (or any short-prefix-shared name pair).

    Tokenise on non-alphanumeric separators and require
    word-level equality OR full-string equality. `auth` only
    matches `auth` as a token, not embedded inside `author`.
    Two-token boundary names like `auth_check` still match
    detail IDs containing `auth_check` as a contiguous token
    sequence — preserves the legitimate match cases the
    substring path was trying to capture.
    """
    # An LLM-shaped non-string field (nested dict, list) must read as
    # no-match, not AttributeError on .lower().
    raw_name = boundary.get("boundary", "")
    raw_id = detail.get("id", "")
    if not isinstance(raw_name, str) or not isinstance(raw_id, str):
        return False
    boundary_name = raw_name.lower().strip()
    detail_id = raw_id.lower().strip()

    if not boundary_name or not detail_id:
        return False

    # Exact match: always wins regardless of length.
    if boundary_name == detail_id:
        return True

    # Token-level membership: split each on non-alphanumeric
    # separators and require all of the SHORTER side's tokens
    # to be present in the LONGER side's token list, in order
    # (so `auth_check` matches `pre_auth_check_v2` but not
    # `check_post_auth`).
    import re as _re
    a_tokens = [t for t in _re.split(r"[^a-z0-9]+", boundary_name, flags=_re.ASCII) if t]
    b_tokens = [t for t in _re.split(r"[^a-z0-9]+", detail_id, flags=_re.ASCII) if t]
    if not a_tokens or not b_tokens:
        return False
    short, long_ = (a_tokens, b_tokens) if len(a_tokens) <= len(b_tokens) else (b_tokens, a_tokens)
    # Subsequence-of-contiguous-tokens check: short must appear
    # as a contiguous slice of long.
    n = len(short)
    return any(long_[i:i + n] == short for i in range(len(long_) - n + 1))
