"""Metadata-validated cache for :class:`SourceIntelResult`.

Phase 2 ships an in-memory cache; persistence to disk lands in axis-N
PRs when cocci run-cost becomes the dominant cross-stage cost.

Cache key composition:

  rules_hash :  sorted rule and pack contents, with a metadata-validated
                memo to avoid repeated content reads.
  target_hash : sorted source paths, with content hashes for a bounded
                prefix and metadata for the remaining files. Metadata-
                preserving changes can evade freshness checks; this is
                not a security-relevant fingerprint.
  schema_version : module-level constant, bumped when the result shape
                changes meaningfully.

Cache miss → re-run analyze; hit → load result. The cache key
includes target so multiple targets co-exist; the schema_version
guards against stale shapes.
"""

from __future__ import annotations

import hashlib
import stat
from dataclasses import dataclass, field
from pathlib import Path

from core.source import open_regular_gated

from packages.source_intel.analyze import (
    C_CPP_EXTS,
    SCHEMA_VERSION,
    SourceIntelResult,
    _shipped_rules_root,
)


@dataclass
class SourceIntelCache:
    """In-memory cache mapping (target, rules_hash) → result.

    Process-local; thread-safe under the GIL for our usage (analyze is
    a long-running spatch invocation; the entry store/lookup is an
    atomic dict op, though key DERIVATION walks and hashes the target
    tree — stat-cheap on repeat lookups via the tree-hash memo, a
    content-hash walk when the tree changed). Not durable — restart
    loses cached entries. Persistence to disk is deferred per
    ``project_source_intel_kickoff.md``.
    """

    _entries: dict[tuple[str, str], SourceIntelResult] = field(default_factory=dict)

    def get(
        self,
        target: Path,
        rules_dir: Path | None = None,
    ) -> SourceIntelResult | None:
        """Lookup. Returns None on miss."""
        key = self.key_for(target, rules_dir)
        return self.get_by_key(key)

    def put(
        self,
        target: Path,
        rules_dir: Path | None,
        result: SourceIntelResult,
    ) -> None:
        """Store result under (target, rules_hash)."""
        key = self.key_for(target, rules_dir)
        self.put_by_key(key, result)

    # Key-carrying API: derive the key ONCE and reuse it for both the
    # lookup and the store. get()/put() each re-derive the key from
    # the live tree, so a get → analyze → put sequence spanning a
    # minutes-long analyze() would, if the tree drifted mid-analyze,
    # store a result computed over the OLD tree under the NEW tree's
    # hash — and serve it as fresh thereafter. Carrying the key pins
    # the stored entry to the tree state the lookup actually saw.

    def key_for(
        self,
        target: Path,
        rules_dir: Path | None = None,
    ) -> tuple[str, str] | None:
        """Return an ordinary key, or None when dependency selection forbids reuse."""
        selection_known = True

        def directory_probe(path: Path) -> bool:
            nonlocal selection_known
            try:
                return stat.S_ISDIR(path.stat().st_mode)
            except (FileNotFoundError, NotADirectoryError):
                return False
            except (OSError, ValueError):
                selection_known = False
                return False

        try:
            from packages.source_intel.discovery import _select_alias_scan_roots

            roots = _select_alias_scan_roots(target, directory_probe=directory_probe)
        except (ImportError, OSError, ValueError):
            return None
        if not selection_known or len(roots) > 1:
            return None
        return self._key_for(target, rules_dir)

    def get_by_key(
        self, key: tuple[str, str] | None,
    ) -> SourceIntelResult | None:
        """Lookup an admitted key; None bypasses all entry access."""
        if key is None:
            return None
        return self._entries.get(key)

    def put_by_key(
        self, key: tuple[str, str] | None, result: SourceIntelResult,
    ) -> None:
        """Store under an admitted key; None bypasses all entry access."""
        if key is None:
            return
        self._entries[key] = result

    def invalidate(self) -> None:
        """Clear all entries — used on schema-version bumps or when
        the caller knows the rule set or target has changed mid-run."""
        self._entries.clear()

    def size(self) -> int:
        return len(self._entries)

    @staticmethod
    def _key_for(
        target: Path,
        rules_dir: Path | None,
    ) -> tuple[str, str]:
        target_hash = _hash_target_tree_cached(Path(target))
        rules_hash = _hash_rules_dir(
            Path(rules_dir) if rules_dir else None
        )
        # Results carry caller-visible target/evidence paths. Identical
        # directory contents at another location cannot share a result.
        # Preserve spelling too: a relative-path result must not be
        # replayed as an absolute-path result. absolute() binds relative
        # inputs to their current location without resolving symlinks or
        # adding another content walk.
        identity = hashlib.sha256()
        for part in (str(Path(target).absolute()), str(Path(target)), target_hash):
            identity.update(part.encode("utf-8", "surrogatepass"))
            identity.update(b"\x00")
        # Schema version is part of the key so a SCHEMA_VERSION bump
        # invalidates the cache even when target + rules unchanged.
        return (
            f"{identity.hexdigest()}:v{SCHEMA_VERSION}",
            rules_hash,
        )


# =====================================================================
# Hashing helpers
# =====================================================================


# The staleness walks key off ``C_CPP_EXTS`` (imported above): the
# analyze scans and adapter's pointer-reference scan share the same
# set, so the signature observes exactly the files they read.

# Content-hash budget for `_hash_target_tree`. Every matching file's
# path + (mtime, size) always participates in the hash; only the first
# `_CONTENT_HASH_CAP` files IN SORTED-PATH ORDER additionally get their
# contents hashed. Pre-fix the cap was applied in rglob() enumeration
# order BEFORE sorting — a nondeterministic subset, and edits to any
# file past the cap never invalidated the cache.
_CONTENT_HASH_CAP = 5000


def _sorted_source_files(target: Path) -> list[Path]:
    """Every C/C++ source file under ``target``, sorted by path."""
    return sorted(
        (
            entry for entry in target.rglob("*")
            if entry.is_file() and entry.suffix.lower() in C_CPP_EXTS
        ),
        key=str,
    )


def compute_target_signature(target: Path) -> str:
    """Fast change-detection signature for a target dir or file.

    Used as a cache-staleness marker — *not* a security-relevant
    fingerprint. Walks C/C++ files under ``target`` and combines
    paths and (mtime_ns, size) into a single sha256 — stat only, no
    content reads or file cap. File-set and recorded metadata changes
    participate in the marker; content edits preserving size and mtime
    can remain undetected.

    Avoids the content reads of ``_hash_target_tree``, but still
    enumerates and sorts paths. Work depends on the tree and filesystem;
    this helper does not provide a fixed elapsed-time bound.

    Falls back to deterministic sentinels for missing targets +
    unresolvable paths so cache misses are predictable rather than
    hash-of-error.
    """
    if not target.exists():
        return "missing"

    h = hashlib.sha256()
    if target.is_file():
        try:
            st = target.stat()
        except OSError:
            return "stat-error"
        h.update(b"FILE\x00")
        h.update(str(target).encode("utf-8", "replace"))
        h.update(b"\x00")
        h.update(f"{st.st_mtime_ns}:{st.st_size}".encode("ascii"))
        return h.hexdigest()

    h.update(b"DIR\x00")
    # No file cap: excluding files here would omit their path/metadata
    # changes from downstream cache-staleness checks.
    for path in _sorted_source_files(target):
        try:
            st = path.stat()
        except OSError:
            continue
        h.update(str(path.relative_to(target)).encode("utf-8", "replace"))
        h.update(b"\x00")
        h.update(f"{st.st_mtime_ns}:{st.st_size}".encode("ascii"))
        h.update(b"\x00")

    # Build markers — mirrors `_hash_target_tree`. A Makefile / .config
    # edit changes the build context even if no .c file changed.
    for marker in ("Makefile", "GNUmakefile", "makefile", "Kbuild",
                   "compile_commands.json", ".config"):
        mp = target / marker
        if not mp.is_file():
            continue
        try:
            st = mp.stat()
        except OSError:
            continue
        h.update(b"BUILD\x00")
        h.update(marker.encode("ascii"))
        h.update(b"\x00")
        h.update(f"{st.st_mtime_ns}:{st.st_size}".encode("ascii"))
        h.update(b"\x00")
    return h.hexdigest()


# Content-hash memo for `_hash_target_tree`: (path → (stat signature,
# tree hash)). Key derivation content-hashes up to _CONTENT_HASH_CAP
# files, and consumers (llm_bridge collector, corpus adapter) derive a
# key PER FINDING against the same tree — orders of magnitude more
# expensive than the stat-only signature check. The stat signature
# observes every file's (mtime_ns, size) plus build markers, so any
# edit recomputes the content hash. Sentinel signatures are never
# memoised. Whole-dict reset on overflow keeps this trivial.
_TREE_HASH_MEMO: dict[str, tuple[str, str]] = {}
_TREE_HASH_MEMO_CAP = 64

_SIG_SENTINELS = ("missing", "stat-error")


def _hash_target_tree_cached(target: Path) -> str:
    """Stat-signature-memoised :func:`_hash_target_tree`."""
    sig = compute_target_signature(target)
    if sig in _SIG_SENTINELS:
        return _hash_target_tree(target)
    key = str(target)
    hit = _TREE_HASH_MEMO.get(key)
    if hit is not None and hit[0] == sig:
        return hit[1]
    value = _hash_target_tree(target)
    if len(_TREE_HASH_MEMO) >= _TREE_HASH_MEMO_CAP:
        _TREE_HASH_MEMO.clear()
    _TREE_HASH_MEMO[key] = (sig, value)
    return value


def clear_key_memo() -> None:
    """Drop key-derivation memos without clearing retained result entries.

    Automatic reuse follows recorded target/rule metadata, not every
    content edit or dependency change. This reset does not establish
    complete input coverage or replace :meth:`SourceIntelCache.invalidate`.
    """
    _TREE_HASH_MEMO.clear()
    _RULES_HASH_MEMO.clear()


def _hash_target_tree(target: Path) -> str:
    """SHA-256 of every C/C++ source file under target, by sorted path.

    For non-directory targets, hashes the single file. For missing
    targets, returns a constant sentinel hash so cache misses are
    deterministic.

    Includes every sorted C/C++ path. The first ``_CONTENT_HASH_CAP``
    files are content-hashed; remaining files contribute (mtime_ns,
    size). Content edits past the prefix can remain undetected when
    those metadata fields are preserved.

    The cap limits the number of content-hashed files, not total bytes,
    directory enumeration/sorting, or elapsed time.
    """
    if not target.exists():
        return "missing"

    h = hashlib.sha256()
    if target.is_file():
        h.update(b"FILE\x00")
        h.update(str(target).encode("utf-8"))
        h.update(b"\x00")
        h.update(_file_hash(target).encode("utf-8"))
        return h.hexdigest()

    h.update(b"DIR\x00")
    for idx, path in enumerate(_sorted_source_files(target)):
        h.update(str(path.relative_to(target)).encode("utf-8"))
        h.update(b"\x00")
        if idx < _CONTENT_HASH_CAP:
            h.update(_file_hash(path).encode("utf-8"))
        else:
            # Past the content prefix, changes are represented only
            # by the recorded mtime and size.
            try:
                st = path.stat()
            except OSError:
                h.update(b"stat-error")
            else:
                h.update(f"{st.st_mtime_ns}:{st.st_size}".encode("ascii"))
        h.update(b"\x00")

    # Build markers meaningfully affect analyze()'s build_flags output;
    # two targets with identical .c files but different Makefile /
    # compile_commands.json / .config would otherwise collide on the
    # content-only hash and return the wrong cached BuildFlagsContext.
    # Surfaced by axis-6 corpus fixtures `fortify_kconfig/` and
    # `fortify_makefile/` (identical `u.c` but different build markers).
    for marker in ("Makefile", "GNUmakefile", "makefile", "Kbuild",
                   "compile_commands.json", ".config"):
        mp = target / marker
        if mp.is_file():
            h.update(b"BUILD\x00")
            h.update(marker.encode("utf-8"))
            h.update(b"\x00")
            h.update(_file_hash(mp).encode("utf-8"))
            h.update(b"\x00")
    return h.hexdigest()


def _hash_rules_dir(rules_dir: Path | None) -> str:
    """SHA-256 of every .cocci + pack .json file under rules_dir,
    sorted by name.

    API packs (``packs/*.json``, rendered into slotted rules at analyze
    time) are part of the effective rule set, so they participate in
    the key — a pack edit must invalidate cached results exactly like a
    rule edit.

    ``rules_dir=None`` means "the shipped rules directory" — analyze()
    resolves it the same way — so the shipped dir is what gets hashed:
    an edit / regeneration of the shipped rule corpus must invalidate
    cached results exactly like an explicit-dir edit would. Only when
    the shipped root is absent (minimal install) does the key fall
    back to the ``"default-rules"`` sentinel.
    """
    if rules_dir is None:
        rules_dir = _shipped_rules_root()
        if rules_dir is None:
            return "default-rules"
    if not rules_dir.exists():
        return "missing-rules"

    files = sorted(
        [*rules_dir.rglob("*.cocci"), *rules_dir.rglob("*.json")],
        key=str,
    )

    # Stat-validated memo: the rule corpus is hashed per key
    # derivation (i.e. per finding for the default-resolver
    # consumers), so avoid re-reading every rule file when nothing
    # changed. The stat line covers file set + (mtime_ns, size).
    sig_h = hashlib.sha256()
    for path in files:
        try:
            st = path.stat()
        except OSError:
            continue
        sig_h.update(str(path).encode("utf-8", "replace"))
        sig_h.update(f"\x00{st.st_mtime_ns}:{st.st_size}\x00".encode("ascii"))
    sig = sig_h.hexdigest()
    memo_key = str(rules_dir)
    hit = _RULES_HASH_MEMO.get(memo_key)
    if hit is not None and hit[0] == sig:
        return hit[1]

    h = hashlib.sha256()
    for path in files:
        h.update(str(path.relative_to(rules_dir)).encode("utf-8"))
        h.update(b"\x00")
        h.update(_file_hash(path).encode("utf-8"))
        h.update(b"\x00")
    value = h.hexdigest()
    if len(_RULES_HASH_MEMO) >= _TREE_HASH_MEMO_CAP:
        _RULES_HASH_MEMO.clear()
    _RULES_HASH_MEMO[memo_key] = (sig, value)
    return value


_RULES_HASH_MEMO: dict[str, tuple[str, str]] = {}


def _file_hash(path: Path) -> str:
    """SHA-256 of a single file's contents."""
    h = hashlib.sha256()
    try:
        with open_regular_gated(path, follow_symlinks=True) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
    except (OSError, ValueError):
        return "read-error"
    return h.hexdigest()
