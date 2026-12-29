"""Cross-run reload cache for the mechanical-detector prep pass.

The mechanical-detector battery (condition chain, structural
detectors, standing Coccinelle rules) is a per-run fixed cost
recomputed over every checklist file even when nothing changed.
Results ride the prep-cache seam (:mod:`core.audit.prep_cache`) in one
artifact under ``<out_dir>/prep-cache/``, keyed at three granularities:

- The prep-cache **fingerprint** is the detector-set identity: a hash
  over the bytes of all of RAPTOR's own files except its tests. Any
  change to RAPTOR invalidates the whole artifact — honest by
  construction, with no list of modules or versions to keep current. A
  resumed audit reuses results only with the same RAPTOR.
- Each **lane** (condition / structural / cocci) carries an inputs
  digest over the non-per-file data and environment inputs that can
  change its results (sink vocabulary, solver availability, gap
  spans, call-graph input bytes, learned domain vocabulary, spatch
  version + rule bytes). A stale lane digest drops that lane only.
- **Per-file entries** (condition and cocci lanes) carry the file's
  content hash (and, for cocci, the file's gap spans): unchanged
  files reload, changed files recompute — partial invalidation.

Doctrine (inherited from prep_cache): the key must cover every input
that can change the payload; anything that cannot be fingerprinted
(a live Joern server's whole-program CPG state) must not be cached.
Corrupt or shape-broken entries degrade to recompute, never to an
error and never to a silently-skipped detector.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from core.hash import sha256_fileobj
from core.hash.text import try_sha256_utf8_replace
from core.source import open_regular
from core.source.streams import preserving_stream_error

from .prep_cache import (
    content_fingerprint_from_hashes,
    load_prep_cache,
    prep_cache_path,
    source_fingerprint,
    write_prep_cache,
)

logger = logging.getLogger(__name__)

DETECTOR_CACHE_FILENAME = "mechanical-detectors-cache.json"

#: Serialized-payload write cap. Larger: huge trees keep their cache
#: at the cost of a prep-cache artifact that can dominate the run dir
#: and whose json parse on load starts competing with the recompute it
#: replaces. Smaller: big targets silently lose caching and pay the
#: full battery every run. 64 MiB matches the orchestrator's
#: findings-class artifact read budget (_MAX_ARTIFACT_BYTES).
MAX_CACHE_BYTES = 64 * 1024 * 1024

#: RAPTOR's own code, rules and data, as folders of its installation.
_IDENTITY_FOLDERS = ("core", "engine", "libexec", "packages")
#: Folders below them that never shape a detector record.
_NO_IDENTITY = frozenset({"__pycache__", "tests"})


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _identity_files(root: Path) -> list[str]:
    """All files of the detector-set identity, relative to *root*, in a fixed order.

    Raises ``OSError`` for a folder that cannot be listed or is a link: what
    is behind it would be missing from the identity.
    """
    def refuse(error: OSError) -> None:
        raise error

    found: list[str] = []
    for name in _IDENTITY_FOLDERS:
        for folder, folders, files in os.walk(root / name, onerror=refuse):
            folders[:] = [entry for entry in folders if entry not in _NO_IDENTITY]
            for entry in folders:
                if os.path.islink(os.path.join(folder, entry)):
                    raise OSError(f"linked folder: {entry}")
            found.extend(Path(folder, entry).relative_to(root).as_posix() for entry in files)
    return sorted(found)


_detector_set_memo: list[str] = []


def _detector_set_fingerprint() -> str | None:
    """Hash of the names and bytes of RAPTOR's own files (code identity).

    It covers every file, not only those that a detector imports. To find
    those, all modules had to be parsed at every start, which took longer
    than many batteries. ``None`` if a file cannot be read: no result may
    be reused or kept then. Memoized: the running code does not change.
    Third-party engines (tree-sitter grammars, z3, spatch) are captured as
    environment markers in the lane keys instead.
    """
    if _detector_set_memo:
        return _detector_set_memo[0]
    root = _repo_root()

    def hashes() -> Iterable[tuple[str, str]]:
        for name in _identity_files(root):
            stream = open_regular(root / name, "rb")
            if stream is None:
                raise OSError(f"no readable regular file: {name}")
            with preserving_stream_error(stream):
                yield name, sha256_fileobj(stream, chunk_size=65_536)

    try:
        fingerprint = content_fingerprint_from_hashes(hashes())
    except OSError as error:
        logger.info(
            "mechanical-detector results are not reused: a file of RAPTOR "
            "cannot be read (%s)", error)
        return None
    _detector_set_memo.append(fingerprint)
    return fingerprint


def _sha_text(text: str) -> str:
    digest = try_sha256_utf8_replace(text, hashlib)
    if digest is not None:
        return digest
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


# -- environment markers ------------------------------------------------
# Third-party engines whose presence or version changes detector
# output but whose code the module hash cannot see. Memoized per
# process: installs do not change under a running audit.

_env_marker_memo: dict[str, str] = {}


def tree_sitter_marker() -> str:
    """Installed tree-sitter core + grammar distribution versions.

    Grammar availability flips several detectors between tree-sitter
    and regex extraction paths, changing their findings.
    """
    memo = _env_marker_memo.get("ts")
    if memo is not None:
        return memo
    try:
        from importlib.metadata import distributions

        pairs = sorted(
            {
                f"{name}={dist.version}"
                for dist in distributions()
                if (
                    name := (dist.metadata["Name"] or "").lower()
                ).startswith("tree-sitter")
            },
        )
        marker = "ts:" + (",".join(pairs) if pairs else "absent")
    except Exception:
        marker = "ts:unknown"
    _env_marker_memo["ts"] = marker
    return marker


def z3_marker() -> str:
    """z3 availability + version. The SMT checkers degrade to
    arithmetic fallbacks without z3, changing sufficiency verdicts
    (and, through them, guard-clean resolution)."""
    memo = _env_marker_memo.get("z3")
    if memo is not None:
        return memo
    try:
        import importlib.util
        from importlib.metadata import version as _dist_version

        if importlib.util.find_spec("z3") is None:
            marker = "z3:absent"
        else:
            try:
                marker = f"z3:{_dist_version('z3-solver')}"
            except Exception:
                marker = "z3:present-unversioned"
    except Exception:
        marker = "z3:unknown"
    _env_marker_memo["z3"] = marker
    return marker


def spatch_marker() -> str:
    """spatch availability + version (pre-1.3 spatch silently fails
    to parse some standing rules, so the version changes results)."""
    memo = _env_marker_memo.get("spatch")
    if memo is not None:
        return memo
    try:
        from packages.coccinelle.runner import (
            is_available as _spatch_available,
        )
        from packages.coccinelle.runner import (
            version as _spatch_version,
        )

        if not _spatch_available():
            marker = "spatch:absent"
        else:
            marker = (
                f"spatch:{_spatch_version() or 'present-unversioned'}"
            )
    except Exception:
        marker = "spatch:unknown"
    _env_marker_memo["spatch"] = marker
    return marker


def digest_strings(parts: Iterable[str]) -> str:
    """Order-sensitive digest of string parts (callers pre-sort
    order-free inputs).

    Length-prefixed framing: a bare NUL joint collides for parts
    that themselves contain NUL (``("a\\0", "b")`` and
    ``("a", "\\0b")`` hash the same byte stream). Current callers
    feed rule text and gap fields that cannot carry raw NUL, so the
    collision is latent — but these are cache keys over
    target-derived content, and framing by length closes the class
    outright (one-time cache invalidation on upgrade is the cost of
    a cache, not a behaviour change).
    """
    h = hashlib.sha256()
    for part in parts:
        data = part.encode("utf-8", "replace")
        h.update(str(len(data)).encode("ascii"))
        h.update(b":")
        h.update(data)
    return h.hexdigest()


def gap_spans_digest(gaps: Iterable[dict[str, Any]]) -> str:
    """Digest of the gap fields the detectors consume, in gap order.

    Order matters: the attribution loops (asn1, cocci, callback)
    take the FIRST gap whose span contains a finding line. Volatile
    scheduling fields (priority, scores) are deliberately excluded —
    they never reach a detector, and including them would invalidate
    the cache on every reprioritisation.
    """
    return digest_strings(
        json.dumps(
            [
                g.get("file", ""),
                g.get("name", ""),
                g.get("line_start", 0),
                g.get("line_end", 0),
                g.get("kind", ""),
            ],
            default=str,
        )
        for g in gaps
    )


def vocabulary_digest(vocab: Any) -> str | None:
    """Deterministic digest of a DomainVocabulary (or None).

    Field values are frozensets of strings or provenance dicts; the
    per-member ``repr`` is stable for both given the same source
    domain-model file. Returns None when the vocabulary cannot be
    digested — callers must treat that as uncacheable (a constant
    failure marker would collide two DIFFERENT undigestable
    vocabularies into one key component and serve one's records for
    the other).
    """
    if vocab is None:
        return "vocab:none"
    parts: list[str] = []
    try:
        for f in sorted(
            dataclasses.fields(vocab), key=lambda f: f.name,
        ):
            value = getattr(vocab, f.name)
            parts.append(f.name)
            parts.extend(sorted(repr(v) for v in value))
    except Exception:
        logger.debug("vocabulary digest failed", exc_info=True)
        return None
    return digest_strings(parts)


def call_graph_inputs_fingerprint(
    target_path: Path | str,
    checklist: dict[str, Any] | None,
) -> str | None:
    """Fingerprint of the bytes the call-graph build would read.

    Enumerated by the loader's own candidate chain
    (:func:`core.inventory.call_graph.iter_call_graph_candidates`) so
    candidate order stays shared. Read failures or changes after enumeration
    can still alter admission. Contents are hashed in bounded chunks. None on
    enumeration failure — callers must treat that as uncacheable.
    """
    try:
        from core.inventory.call_graph import (
            CALL_GRAPH_MAX_FILE_BYTES,
            iter_call_graph_candidates,
        )

        oversized = hashlib.sha256(b"<oversized>").hexdigest()
        unreadable = hashlib.sha256(b"<unreadable>").hexdigest()

        def _hashes() -> Iterable[tuple[str, str]]:
            # Candidates past the build's max_files cap remain fingerprinted:
            # their edits over-invalidate. Over-cap inputs keep the existing
            # marker; admitted target inputs use a verified descriptor.
            for rel, path, decl_language in iter_call_graph_candidates(
                target_path, checklist,
            ):
                try:
                    if path.stat().st_size > CALL_GRAPH_MAX_FILE_BYTES:
                        digest = oversized
                    else:
                        stream = open_regular(path, "rb")
                        if stream is None:
                            digest = unreadable
                        else:
                            with preserving_stream_error(stream):
                                digest = sha256_fileobj(stream, chunk_size=65_536)
                except OSError:
                    digest = unreadable
                yield (f"{rel}\0{decl_language or ''}", digest)

        return content_fingerprint_from_hashes(_hashes())
    except Exception:
        logger.debug(
            "call-graph inputs fingerprint failed", exc_info=True,
        )
        return None


def _findings_ok(records: Any) -> bool:
    """Shape check for a cached finding-record list: every record must
    replay through ``_add(file, func, detector, line, description)``."""
    if not isinstance(records, list):
        return False
    for rec in records:
        if not (isinstance(rec, list) and len(rec) == 5):
            return False
        if not all(isinstance(rec[i], str) for i in (0, 1, 2, 4)):
            return False
        # bool is an int subclass; a True line number is a corrupt
        # record, not a replayable one.
        if not isinstance(rec[3], int) or isinstance(rec[3], bool):
            return False
    return True


def _str_list_ok(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(v, str) for v in value
    )


class MechanicalDetectorCache:
    """One run's view of the cross-run mechanical-detector cache.

    ``open`` loads the prior payload (empty on miss / detector-set
    change / corruption); the ``cached_*`` accessors serve entries
    only when every key component matches; the ``store_*`` mutators
    build the NEXT payload from this run's results (so entries for
    files that left the checklist are dropped on write — the artifact
    is self-pruning); ``save`` persists atomically, best-effort,
    size-capped.
    """

    def __init__(
        self,
        out_dir: Path | None,
        fingerprint: str,
        prior: dict[str, Any],
    ) -> None:
        self._out_dir = out_dir
        self._fingerprint = fingerprint
        self._prior = prior
        self._next: dict[str, Any] = {
            "condition": {"inputs": "", "files": {}},
            "structural": {"inputs": "", "detectors": {}},
            "cocci": {"inputs": "", "files": {}},
        }

    # -- construction --------------------------------------------------

    @classmethod
    def open(
        cls, out_dir: Path | str | None,
    ) -> "MechanicalDetectorCache":
        fingerprint = _detector_set_fingerprint()
        prior: dict[str, Any] = {}
        if fingerprint is None:
            out_dir = None  # Nothing is loaded and nothing is saved.
        if out_dir is not None and fingerprint is not None:
            payload = load_prep_cache(
                out_dir, DETECTOR_CACHE_FILENAME, fingerprint,
                label="mechanical-detectors",
            )
            if isinstance(payload, dict):
                prior = payload
        return cls(
            Path(out_dir) if out_dir is not None else None,
            fingerprint or "", prior,
        )

    @property
    def enabled(self) -> bool:
        return self._out_dir is not None

    # -- lane helpers ---------------------------------------------------

    def _prior_lane(self, lane: str, inputs_key: str) -> dict[str, Any]:
        """The prior lane dict, or empty when its inputs digest is
        stale (lane-level invalidation)."""
        section = self._prior.get(lane)
        if (
            isinstance(section, dict)
            and section.get("inputs") == inputs_key
        ):
            return section
        return {}

    # -- condition lane -------------------------------------------------

    def cached_condition(
        self, inputs_key: str, rel: str, content_sha: str,
    ) -> dict[str, Any] | None:
        """The per-file condition-lane entry, or None to recompute."""
        files = self._prior_lane("condition", inputs_key).get("files")
        entry = files.get(rel) if isinstance(files, dict) else None
        if not isinstance(entry, dict):
            return None
        if entry.get("content") != content_sha:
            return None
        if not _findings_ok(entry.get("findings")):
            return None
        sufficient = entry.get("sufficient")
        if not isinstance(sufficient, dict) or not all(
            isinstance(k, str) and isinstance(v, bool)
            for k, v in sufficient.items()
        ):
            return None
        for key in ("guarded", "decorative", "smt_insufficient"):
            if not _str_list_ok(entry.get(key)):
                return None
        return entry

    def store_condition(
        self, inputs_key: str, rel: str, entry: dict[str, Any],
    ) -> None:
        self._next["condition"]["inputs"] = inputs_key
        self._next["condition"]["files"][rel] = entry

    # -- structural lane ------------------------------------------------

    def cached_structural(
        self, inputs_key: str, detector: str,
    ) -> list[Any] | None:
        """The named detector's cached records, or None to recompute.

        A detector absent from the stored map is a miss even when the
        lane digest matches (it was uncacheable on the storing run —
        e.g. computed against a live Joern server, or it raised).
        """
        detectors = self._prior_lane("structural", inputs_key).get(
            "detectors",
        )
        if not isinstance(detectors, dict):
            return None
        records = detectors.get(detector)
        if records is None or not _findings_ok(records):
            return None
        return records

    def store_structural(
        self, inputs_key: str, detector: str, records: list[Any],
    ) -> None:
        self._next["structural"]["inputs"] = inputs_key
        self._next["structural"]["detectors"][detector] = records

    # -- cocci lane -----------------------------------------------------

    def cached_cocci(
        self,
        inputs_key: str,
        rel: str,
        content_sha: str,
        gaps_sha: str,
    ) -> list[Any] | None:
        files = self._prior_lane("cocci", inputs_key).get("files")
        entry = files.get(rel) if isinstance(files, dict) else None
        if not isinstance(entry, dict):
            return None
        if entry.get("content") != content_sha:
            return None
        if entry.get("gaps") != gaps_sha:
            return None
        findings = entry.get("findings")
        if not _findings_ok(findings):
            return None
        return findings

    def store_cocci(
        self,
        inputs_key: str,
        rel: str,
        content_sha: str,
        gaps_sha: str,
        findings: list[Any],
    ) -> None:
        self._next["cocci"]["inputs"] = inputs_key
        self._next["cocci"]["files"][rel] = {
            "content": content_sha,
            "gaps": gaps_sha,
            "findings": findings,
        }

    # -- persistence ----------------------------------------------------

    def save(self) -> None:
        """Persist this run's payload (atomic, best-effort, capped)."""
        if self._out_dir is None:
            return
        # A lane this run never stored into (Joern-present condition
        # lane, spatch-absent cocci lane) carries the PRIOR lane
        # forward instead of wiping it: entries are self-validating
        # against their input digests, so keeping them costs only
        # bounded disk while dropping them would cold-start the next
        # run that could have served them.
        for lane in ("condition", "structural", "cocci"):
            if not self._next[lane].get("inputs"):
                prior = self._prior.get(lane)
                if isinstance(prior, dict) and prior.get("inputs"):
                    self._next[lane] = prior
        try:
            blob_len = len(json.dumps(self._next))
        except (TypeError, ValueError):
            logger.debug(
                "mechanical-detector cache payload unserialisable — "
                "not persisted", exc_info=True,
            )
            return
        if blob_len > MAX_CACHE_BYTES:
            logger.debug(
                "mechanical-detector cache payload %d bytes exceeds "
                "the %d-byte cap — not persisted",
                blob_len, MAX_CACHE_BYTES,
            )
            # Declining to persist must also enforce the bound on
            # what is already on disk — otherwise the previous
            # artifact (from when the tree was under the cap) lingers
            # indefinitely. Removal is safe: entries self-validate,
            # so the only cost is one recompute.
            try:
                prep_cache_path(
                    self._out_dir, DETECTOR_CACHE_FILENAME,
                ).unlink(missing_ok=True)
            except OSError:
                logger.debug(
                    "stale mechanical-detector cache unlink failed",
                    exc_info=True,
                )
            return
        write_prep_cache(
            self._out_dir, DETECTOR_CACHE_FILENAME, self._fingerprint,
            self._next, label="mechanical-detectors",
        )


def file_content_sha(text: str) -> str:
    return _sha_text(text)


__all__ = [
    "CLOSURE_EXEMPT",
    "DETECTOR_CACHE_FILENAME",
    "DETECTOR_ENTRY_POINTS",
    "MAX_CACHE_BYTES",
    "MechanicalDetectorCache",
    "call_graph_inputs_fingerprint",
    "digest_strings",
    "file_content_sha",
    "gap_spans_digest",
    "source_fingerprint",
    "spatch_marker",
    "tree_sitter_marker",
    "vocabulary_digest",
    "z3_marker",
]
