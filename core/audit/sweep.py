"""Tool-grounded sweep execution for /audit.

Runs a hypothesis test against a specific file/function through one
of nine tool channels, then logs the result to the audit trail:

- semgrep (``run_semgrep_sweep``, plus the expanded-TU pass and
  negative-control fixtures) via ``packages.semgrep.runner``
- coccinelle (``run_coccinelle_sweep``) via ``packages.coccinelle``
- SMT verbs (``run_smt_sweep`` / ``run_smt_verb_direct``) via the
  ``libexec/raptor-smt-*`` CLI shims
- CodeQL (``run_codeql_sweep``) with the whole-DB result memo
- Joern (``run_joern_sweep`` / ``run_joern_pre_sweep`` /
  ``run_consistency_check``)
- symbolic execution (``run_symbolic_sweep``, angr)
- heap-copy / integer-truncation checkers (``run_heap_copy_sweep``,
  ``run_integer_truncation_sweep``)
- proto-length checker (``run_proto_length_sweep``)
- struct-field layout checker (``run_struct_field_sweep``)

The sweep log entry is the breadcrumb that G3 (NO-SELF-CRITIQUE)
checks: re-recording a function requires a sweep since the last
record.
"""

from __future__ import annotations

import contextlib
import copy
import json as _json
import logging
import os
import re as _re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, TYPE_CHECKING, cast

from core.json import load_json
from core.paths import strip_file_uri

from ._util import _is_valid_identifier, _safe_join
from .run_memo import BoundedMemo
from .smt_evidence import is_diagnostic_smt_rule, scope_smt_observation as _scope_smt_observation
from .substrate import (
    Coverage,
    UNKNOWN_INCONCLUSIVE,
    file_substrate_coverage,
    license_refutation,
    substrate_covers,
)

if TYPE_CHECKING:
    from collections.abc import Callable

# Static import: an ``except`` clause needs the class object at
# handler-match time, so the lazy-import convention the sandbox call
# sites use cannot apply here. ``core.sandbox.errors`` is a leaf
# module (no spawn machinery behind it).
try:
    from core.sandbox.errors import SandboxSetupError as _SandboxSetupError
except ImportError:  # pragma: no cover — core.sandbox ships in-repo
    class _SandboxSetupError(BaseException):  # type: ignore[no-redef]
        """Stand-in no code raises; keeps the except clauses valid."""

logger = logging.getLogger(__name__)


def get_rule_role(rule_path: str) -> str:
    """Parse ``// @role: detection|verification`` from a rule file.

    Returns ``"detection"`` (default for stock rules without an
    annotation) or ``"verification"``.  Detection rules surface
    candidates; only verification rules may promote status directly.
    The orchestrator resolves stock emitted IDs to their owning files;
    this reader also serves callers that already hold a rule path.

    The read is bounded by the header GRAMMAR, never a byte count:
    role directives live in the rule's leading comment block, so the
    scan consumes exactly that block (``//`` comment and blank lines
    up to the first SmPL content).  A fixed byte prefix silently
    demoted a verification rule whose documentation grew past the
    prefix — verdict machinery went dark with zero diagnostics.  The
    fixture-closure gate cross-checks this reader against a full-file
    scan (engine/coccinelle/tests/test_rule_fixture_closure.py), so a
    directive this reader cannot see fails CI instead of silently
    defaulting.
    """
    from core.analysis.coccinelle_metadata import role_from_header
    from core.source.streams import preserving_stream_error

    try:
        with preserving_stream_error(Path(rule_path).open()) as stream:  # raw-open: RAPTOR-owned cocci rule file (shipped or run-dir synthesized)
            return role_from_header(stream)
    except OSError:
        return "detection"


# Per-rule confirm-only role marker: the exact comment line
# `# raptor: confirm-only` in a CURATED rule file's leading comment
# block. Curated rules that adjudicate a sub-shape narrower than the
# class they dispatch for declare it so their silence maps to
# inconclusive instead of refuted (see the scanned-witness branch in
# run_semgrep_sweep). Distinct from get_rule_role's
# detection/verification split, which governs whether a MATCH may
# promote; this marker governs what a NON-match means.
_CONFIRM_ONLY_MARKER = "# raptor: confirm-only"
_COCCINELLE_CONFIRM_ONLY_MARKER = "// raptor: confirm-only"

# Per-rule decomp-safe marker, same anchored-header convention: a
# CURATED rule that also tolerates decompiler output (synthetic
# variable names, flattened control flow, no macros) declares
# `# raptor: decomp-safe` in its leading comment block and the
# decomp-tree sweep (core.audit.decomp_sweep) then runs it over
# binary pseudo-source alongside the dedicated decompiler corpus.
# Opt-in on purpose: most source rules key on API names and idioms
# stripped decompilation lacks, so running the whole library over a
# decomp-tree would manufacture noise, not coverage.
_DECOMP_SAFE_MARKER = "# raptor: decomp-safe"

#: The curated rule library. The confirm-only role is scoped to it:
#: dynamic per-hypothesis tempfile rules and synthesized checkers are
#: authored by the LLM at run time, and letting a rule's AUTHOR opt
#: its own rule out of refutation semantics would be refutation
#: evasion. The decomp-safe marker is scoped the same way for the
#: same reason — an LLM-authored rule must not opt itself onto the
#: attacker-shaped decomp-tree surface.
_CURATED_SEMGREP_RULES_DIR = (
    Path(__file__).resolve().parents[2] / "engine" / "semgrep" / "rules"
)

_CURATED_COCCINELLE_RULES_DIR = (
    Path(__file__).resolve().parents[2] / "engine" / "coccinelle" / "rules"
)

# Per-(path, marker) memo — curated rule files are read once per
# process per marker, not per sweep. Bounded: only curated paths are
# ever cached and the marker vocabulary is the module constants.
_RULE_MARKER_CACHE: dict[tuple[str, str], bool] = {}


def _parse_header_marker(text: str, marker: str) -> bool:
    """Anchored marker parse: the exact marker line must appear in
    the file's LEADING comment block (before the first line that is
    neither blank nor a matching ``#``/``//`` comment). Marker-shaped text anywhere
    else — inside a YAML ``message:`` block, a trailing comment, a
    pattern string — never activates the role. A UTF-8 BOM on the
    first line is tolerated; near-miss spellings (extra spaces,
    missing colon) deliberately do not parse — the loud companion
    test over the curated library catches them so a mis-spelled
    marker fails CI instead of silently reverting a rule to
    refutation semantics (confirm-only) or silently dropping it from
    the decomp-tree sweep (decomp-safe).
    """
    prefix = "//" if marker.startswith("//") else "#"
    for line in text.splitlines():
        stripped = line.lstrip("\ufeff").strip()
        if not stripped:
            continue
        if not stripped.startswith(prefix):
            return False
        if stripped == marker:
            return True
    return False


def _parse_confirm_only_header(text: str) -> bool:
    """Confirm-only variant of :func:`_parse_header_marker`."""
    return _parse_header_marker(text, _CONFIRM_ONLY_MARKER)


def _curated_rule_has_marker(
    rule_path: str, marker: str, *, curated_root: Path | None = None,
) -> bool:
    """True when a CURATED rule file declares *marker* in its header.

    Curated paths only (Semgrep by default, or the supplied library): dynamic
    per-hypothesis tempfile rules and on-demand synthesized checkers
    return False regardless of content — their author is the LLM, and
    an author-controlled role declaration is either refutation
    evasion (confirm-only) or an opt onto the attacker-shaped
    decomp-tree surface (decomp-safe). Unreadable files return False
    — only an explicit, well-formed header declaration activates a
    role.
    """
    if not rule_path:
        return False
    try:
        resolved = Path(rule_path).resolve()
        root = _CURATED_SEMGREP_RULES_DIR if curated_root is None else curated_root
        if not resolved.is_relative_to(root):
            return False
    except OSError:
        return False
    key = (str(resolved), marker)
    cached = _RULE_MARKER_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        result = _parse_header_marker(
            resolved.read_text(encoding="utf-8"),  # raw-open: RAPTOR-owned curated rule file, resolved above
            marker,
        )
    except (OSError, UnicodeDecodeError):
        result = False
    _RULE_MARKER_CACHE[key] = result
    return result


def _is_confirm_only_rule(rule_path: str) -> bool:
    """True when a CURATED rule file declares the confirm-only marker
    (see :func:`_curated_rule_has_marker` for the scoping rules)."""
    return _curated_rule_has_marker(rule_path, _CONFIRM_ONLY_MARKER)


def is_confirm_only_coccinelle_rule(rule_path: str) -> bool:
    """Only trusted curated headers may opt a Coccinelle rule out of refutation."""
    return _curated_rule_has_marker(
        rule_path, _COCCINELLE_CONFIRM_ONLY_MARKER,
        curated_root=_CURATED_COCCINELLE_RULES_DIR,
    )


def _is_decomp_safe_rule(rule_path: str) -> bool:
    """True when a CURATED rule file declares the decomp-safe marker
    (see :func:`_curated_rule_has_marker` for the scoping rules)."""
    return _curated_rule_has_marker(rule_path, _DECOMP_SAFE_MARKER)


def decomp_safe_curated_rules() -> "list[Path]":
    """Curated rules opted onto decomp-trees, sorted for determinism.

    Walks the curated library once per call (54 small YAML files at
    the time of writing; the per-(path, marker) memo makes repeat
    calls header-read-free). Consumed by the decomp-tree sweep
    alongside :func:`core.audit.binary_verification
    .decompiler_rules_for_tree` — the dedicated decompiler corpus is
    the seed; these are the explicit opt-ins.
    """
    if not _CURATED_SEMGREP_RULES_DIR.is_dir():
        return []
    out = []
    for path in sorted(_CURATED_SEMGREP_RULES_DIR.rglob("*.yaml")):
        if path.is_file() and _is_decomp_safe_rule(str(path)):
            out.append(path)
    return out


_IDENTIFIER_QUALIFIED_RE = None  # lazy import


def _is_valid_qualified(name: str) -> bool:
    """Validate a potentially qualified identifier (e.g., os.system)."""
    global _IDENTIFIER_QUALIFIED_RE
    if _IDENTIFIER_QUALIFIED_RE is None:
        import re
        _IDENTIFIER_QUALIFIED_RE = re.compile(
            r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
        )
    return bool(_IDENTIFIER_QUALIFIED_RE.match(name))


@dataclass
class SarifCache:
    """Index of prior SARIF results keyed by (file, rule_id).

    Loaded once at orchestrator start from scan/*.sarif in the output
    directory. When the sweep engine wants to run semgrep on a file,
    it checks here first — a cache hit returns the pre-existing matches
    without spawning a subprocess.

    ``scanned_files`` records the files the producing scans DECLARED
    they analysed (SARIF ``runs[].artifacts``). The cache itself is
    positive-only — a file absent from ``_by_file`` may simply never
    have been scanned — so absence of alerts is only authoritative for
    files present in ``scanned_files``.
    """
    _by_file: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    scanned_files: set = field(default_factory=set)
    hit_count: int = 0
    miss_count: int = 0
    _counter_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _candidate_files: set[str] = field(default_factory=set, repr=False)

    def __bool__(self) -> bool:
        return bool(self._by_file)

    def __len__(self) -> int:
        return len(self._by_file)

    @property
    def has_codeql(self) -> bool:
        return any(result.get("_sarif_source") == "codeql"
                   for results in self._by_file.values() for result in results)

    def lookup(
        self, file_path: str, line_start: int = 0, line_end: int = 0,
    ) -> list[dict[str, Any]] | None:
        """Return SARIF results overlapping the given file and line range.

        Returns None on cache miss (file not in any prior SARIF).
        Returns [] if the file was scanned but had no hits in range.
        """
        normalized = _normalize_sarif_path(file_path)
        results = self._by_file.get(normalized)
        if results is None:
            with self._counter_lock:
                self.miss_count += 1
            return None

        with self._counter_lock:
            self.hit_count += 1
        # Deep copies, never the cache's own lists/dicts: many
        # hypotheses share one ingested result set, so a consumer
        # mutating its matches must not corrupt every other
        # hypothesis's view (run_codeql_sweep's memo does the same).
        if not line_start:
            return copy.deepcopy(results)

        return [
            copy.deepcopy(r) for r in results
            if _sarif_result_in_range(r, line_start, line_end)
        ]

    def ingest(self, uri: str, result: dict[str, Any]) -> str | None:
        """Insert one SARIF result under the normalized form of *uri*.

        The supported write path for producers outside this module
        (the CodeQL pre-sweep) — ``_by_file`` stays private to the
        cache. Returns the normalized path the result was filed
        under, or None when *uri* normalizes to nothing (the result
        is not ingested).
        """
        normalized = _normalize_sarif_path(uri)
        if not normalized:
            return None
        from core.detectors.compiler_families import compiler_diagnostic_is_candidate
        if any(compiler_diagnostic_is_candidate(result.get(key, ""))
               for key in ("ruleId", "rule_id")):
            self._candidate_files.add(normalized)
            self.scanned_files.discard(normalized)
            return None
        self._by_file.setdefault(normalized, []).append(result)
        return normalized

    @classmethod
    def from_directory(cls, out_dir: Path) -> SarifCache:
        """Load all .sarif files from out_dir/scan/."""
        cache = cls()
        scan_dir = out_dir / "scan"
        if not scan_dir.is_dir():
            return cache

        for sarif_file in scan_dir.glob("*.sarif"):
            _ingest_sarif_file(cache, sarif_file)

        total = sum(len(v) for v in cache._by_file.values())
        if total:
            logger.info(
                "sarif_cache: loaded %d results across %d files",
                total, len(cache._by_file),
            )
        return cache


def _annotate_sarif_result(
    result: dict[str, Any],
    *,
    run_label: str = "",
) -> None:
    """Attach flat convenience keys + provenance to a raw SARIF result.

    The evidence formatters read ``rule_id`` / ``line``; raw SARIF
    carries ``ruleId`` and nested locations, so cache-fed hits used to
    render as "unknown at line 0". ``_sarif_cwe`` uses the existing
    rule_id→CWE inference; ``_sarif_sibling`` marks results imported
    from a prior run's SARIF.
    """
    if run_label:
        result["_sarif_sibling"] = run_label
    rule_id = result.get("ruleId") or ""
    if rule_id and not result.get("rule_id"):
        result["rule_id"] = rule_id
    locs = result.get("locations") or [{}]
    loc = locs[0] if locs else {}
    region = loc.get("physicalLocation", {}).get("region", {})
    if not result.get("line"):
        result["line"] = region.get("startLine", 0)
    msg = result.get("message")
    msg_text = msg.get("text", "") if isinstance(msg, dict) else str(msg or "")
    if isinstance(msg, dict):
        # Flatten for the evidence prose formatter (_safe_text expects
        # str; the raw SARIF message object crashed it).
        result["message"] = msg_text
    if rule_id and "_sarif_cwe" not in result:
        try:
            # The existing rule_id→CWE inference (vuln-type reverse map
            # + message patterns) — shared with the SARIF importer.
            from core.sarif.import_normalizer import _infer_cwe

            cwe = _infer_cwe(rule_id, msg_text[:500])
            if cwe:
                result["_sarif_cwe"] = cwe
        except Exception:
            logger.debug("sarif cwe inference failed", exc_info=True)


def _ingest_sarif_file(
    cache: SarifCache,
    sarif_file: Path,
    *,
    run_label: str = "",
    freshness: Callable[[str], bool] | None = None,
    coverage_freshness: Callable[[str], bool] | None = None,
    target_path: Path | None = None,
) -> int:
    """Parse one SARIF file into the cache. Returns results ingested.

    ``freshness`` (normalized file path → bool) gates each result:
    sibling-run imports drop results for files that changed since the
    producing scan (line drift makes stale SARIF actively harmful).

    ``coverage_freshness`` gates the DECLARED-COVERAGE lane
    (``runs[].artifacts`` → ``scanned_files``) separately. Coverage
    feeds the sarif-clean verdict lane ("scanned with zero alerts" →
    status clean with no LLM review), so it must be held to a stricter
    freshness standard than alert results (which only steer toward
    confirmation). When ``None``, ``freshness`` gates both lanes.
    """
    # Canonical bounded loader (100 MiB cap, decode-error handling):
    # a raw read_text()+json.loads here bypassed the size guard, so a
    # hostile / runaway SARIF artifact could balloon the orchestrator.
    try:
        from core.sarif.parser import load_sarif
        data = load_sarif(sarif_file)
    except ImportError:
        # Same 100 MiB SARIF cap as load_sarif; None falls through to
        # the isinstance gate below.
        data = load_json(sarif_file, max_bytes=100 * 1024 * 1024)
    if not isinstance(data, dict):
        return 0
    ingested = 0
    fresh_memo: dict[str, bool] = {}
    cov_gate = coverage_freshness if coverage_freshness is not None \
        else freshness
    cov_memo: dict[str, bool] = {}

    def _fresh(normalized: str) -> bool:
        if freshness is None:
            return True
        if normalized not in fresh_memo:
            fresh_memo[normalized] = bool(freshness(normalized))
        return fresh_memo[normalized]

    def _coverage_fresh(normalized: str) -> bool:
        if cov_gate is None:
            return True
        if normalized not in cov_memo:
            cov_memo[normalized] = bool(cov_gate(normalized))
        return cov_memo[normalized]

    for run in data.get("runs", []):
        tool_name = (
            run.get("tool", {}).get("driver", {}).get("name", "")
        ).lower()
        is_codeql = "codeql" in tool_name
        # Declared analysis coverage: only files the scan SAYS it
        # analysed may later count as "scanned and clean". Results
        # alone can't prove coverage (positive-only cache).
        for artifact in run.get("artifacts") or []:
            if not isinstance(artifact, dict):
                continue
            art_uri = (artifact.get("location") or {}).get("uri", "")
            art_norm = _normalize_sarif_path(art_uri, target_path)
            if art_norm and art_norm not in cache._candidate_files and _coverage_fresh(art_norm):
                cache.scanned_files.add(art_norm)
        for result in run.get("results", []):
            locs = result.get("locations") or [{}]
            loc = locs[0] if locs else {}
            phys = loc.get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            normalized = _normalize_sarif_path(uri, target_path)
            if not normalized:
                continue
            if not _fresh(normalized):
                continue
            from core.detectors.compiler_families import compiler_diagnostic_is_candidate
            from core.sarif.parser import get_result_rule
            if compiler_diagnostic_is_candidate(get_result_rule(run, result).get("id", "")):
                cache._candidate_files.add(normalized)
                cache.scanned_files.discard(normalized)
                continue
            result["_sarif_source"] = "codeql" if is_codeql else "semgrep"
            _annotate_sarif_result(result, run_label=run_label)
            if cache.ingest(normalized, result) is not None:
                ingested += 1
    return ingested


# Sibling SARIF import bounds: prior runs go stale as the target
# drifts, and every extra run is more lookup noise.
SIBLING_SARIF_MAX_RUNS = 3
SIBLING_SARIF_MAX_AGE_DAYS = 30


def _load_checklist_hashes(run_dir: Path) -> dict[str, str]:
    """{relative_path: sha256} from a sibling run's checklist.json.

    Same shape understand_bridge gates on; empty when the run carries
    no checklist (plain /scan runs).
    """
    from core.inventory import read_checklist
    checklist = read_checklist(run_dir)
    if not checklist:
        return {}
    out: dict[str, str] = {}
    for f in checklist.get("files", []):
        if not isinstance(f, dict):
            continue
        p, sha = f.get("path"), f.get("sha256")
        if isinstance(p, str) and isinstance(sha, str) and p and sha:
            out[_normalize_sarif_path(p)] = sha
    return out


def _sibling_freshness_gate(
    target_path: Path,
    recorded_hashes: dict[str, str],
    sarif_mtime: float,
    disk_hash_cache: dict[str, str | None],
    *,
    require_hash: bool = False,
) -> Callable[[str], bool]:
    """Per-file freshness check for one sibling SARIF artifact.

    Hash-gated when the producing run recorded per-file SHA-256
    (checklist.json, understand_bridge's pattern); mtime-gated
    otherwise (target file unchanged since the SARIF was written).
    Paths escaping the target are never fresh.

    ``require_hash=True`` is the clean-verdict/coverage direction:
    freshness means CONTENT-HASH freshness only — the current file's
    SHA-256 must match a hash the producing run recorded. mtime is
    forgeable (``touch -d``), so a sibling that recorded no hash for
    the file is simply NOT fresh in this direction: a stale "declared
    coverage + zero alerts" import would otherwise commit status clean
    with no LLM review. The mtime fallback remains available ONLY for
    the confirm direction (cached alerts steering toward
    confirmation), never for clean.
    """
    target_resolved = Path(target_path).resolve()

    def _fresh(normalized: str) -> bool:
        full = target_resolved / normalized
        try:
            full.resolve().relative_to(target_resolved)
        except (ValueError, OSError):
            return False
        recorded = recorded_hashes.get(normalized)
        if recorded:
            if normalized not in disk_hash_cache:
                try:
                    from core.hash import sha256_file

                    disk_hash_cache[normalized] = sha256_file(full)
                except Exception:
                    logger.debug(
                        "hash for %s failed", normalized, exc_info=True,
                    )
                    disk_hash_cache[normalized] = None
            return disk_hash_cache[normalized] == recorded
        if require_hash:
            # No recorded hash to verify against → not fresh for the
            # clean/coverage lane (fail closed: full review).
            return False
        try:
            return full.stat().st_mtime <= sarif_mtime
        except OSError:
            return False

    return _fresh


def import_sibling_sarif(
    cache: SarifCache,
    out_dir: Path,
    target_path: Path,
    *,
    max_runs: int = SIBLING_SARIF_MAX_RUNS,
    max_age_days: int = SIBLING_SARIF_MAX_AGE_DAYS,
    now: float | None = None,
    used: list[float] | None = None,
) -> int:
    """Merge prior scan runs' SARIF into the cache, freshness-gated.

    In project mode every command gets its own run dir, so /audit
    never saw the SARIF a prior /scan or /agentic run produced.
    Discovers sibling run dirs for the same target (the
    ``sibling_run_dirs`` lookup already used for coverage artifacts),
    reads SARIF from both layouts (``<run>/scan/*.sarif`` for
    /agentic, ``<run>/*.sarif`` top-level for /scan), bounded by age
    and run count, newest runs first. Every result is freshness-gated
    per file. Returns the number of results imported. ``used`` receives
    the time of the results of each run that had any to offer.
    """
    import time as _time

    from .joern_backend import sibling_run_dirs
    from .scan_results import saved_source_state

    siblings = sibling_run_dirs(out_dir, target_path=target_path)
    if not siblings:
        return 0
    now = now if now is not None else _time.time()

    candidates: list[tuple[float, Path, list[Path]]] = []
    for d in siblings:
        run_dir = Path(d)
        files: list[Path] = []
        scan_dir = run_dir / "scan"
        if scan_dir.is_dir():
            files.extend(sorted(scan_dir.glob("*.sarif")))
        files.extend(sorted(run_dir.glob("*.sarif")))
        if not files:
            continue
        try:
            newest = max(f.stat().st_mtime for f in files)
        except OSError:
            continue
        if now - newest > max_age_days * 86400:
            continue
        candidates.append((newest, run_dir, files))

    candidates.sort(key=lambda t: t[0], reverse=True)

    imported = 0
    disk_hash_cache: dict[str, str | None] = {}
    for newest, run_dir, files in candidates[:max_runs]:
        before = imported, len(cache.scanned_files)
        checklist_hashes = _load_checklist_hashes(run_dir)
        for sarif_file in files:
            # The files as they were scanned. The checklist of a resumed run
            # can be newer than its results.
            scanned = saved_source_state(sarif_file)
            recorded_hashes = scanned["files"] if scanned else checklist_hashes
            try:
                sarif_mtime = sarif_file.stat().st_mtime
            except OSError:
                continue
            gate = _sibling_freshness_gate(
                target_path, recorded_hashes, sarif_mtime,
                disk_hash_cache,
            )
            coverage_gate = _sibling_freshness_gate(
                target_path, recorded_hashes, sarif_mtime,
                disk_hash_cache, require_hash=True,
            )
            imported += _ingest_sarif_file(
                cache,
                sarif_file,
                run_label=run_dir.name,
                freshness=gate,
                coverage_freshness=coverage_gate,
                target_path=target_path,
            )
        if used is not None and (imported, len(cache.scanned_files)) != before:
            used.append(newest)
    return imported


def _normalize_sarif_path(uri_or_path: str, target_path: Path | None = None) -> str:
    """Normalize a SARIF artifact URI or file path to a stable key.

    Semgrep names files by their full path. With *target_path*, a file
    below it gets the same key as its path inside the target.

    Strips leading ``file://`` and ``./`` prefixes, collapses to a
    forward-slash-separated relative path so that lookup keys match
    insertion keys regardless of how the caller spells the path.
    """
    # Leading-scheme strip delegates to the shared helper; the
    # absolute->relative collapse (lstrip) stays local — it is this
    # key normalisation's own contract, not part of URI stripping.
    p = strip_file_uri(uri_or_path)
    if target_path is not None and p.startswith("/"):
        for root in (Path(target_path), Path(target_path).resolve()):
            if PurePosixPath(p).is_relative_to(root):
                p = PurePosixPath(p).relative_to(root).as_posix()
                break
    p = p.lstrip("/")
    p = p.removeprefix("./")
    return p.replace("\\", "/")


def _sarif_result_in_range(
    result: dict[str, Any], line_start: int, line_end: int,
) -> bool:
    locs = result.get("locations") or [{}]
    loc = locs[0] if locs else {}
    region = loc.get("physicalLocation", {}).get("region", {})
    rline = region.get("startLine", 0)
    if not rline:
        # Unplaceable (no region, startLine 0, offset-only region) is
        # in NO function's range — the single policy _match_in_range
        # states. Placing it everywhere let one line-less result
        # corroborate (and attach evidence to) every function in the
        # file.
        return False
    if line_end:
        return line_start <= rline <= line_end
    return rline >= line_start


def _match_in_range(
    match: dict[str, Any], line_start: int, line_end: int,
) -> bool:
    """Return True if a match dict falls within the function line range.

    A match with no line information (coccinelle sometimes reports
    line 0) cannot be placed inside the function: counting it as
    in-range confirmed hypotheses from matches anywhere in the file,
    while the semgrep path dropped the same shape. One policy for
    both: unplaceable matches are NOT in range.
    """
    match_line = match.get("line", 0)
    if not match_line:
        return False
    return line_start <= match_line <= line_end


def _check_path_containment(
    target_path: Path, file_path: str, tool: str,
) -> SweepResult | None:
    """Return an error SweepResult if file_path escapes target_path."""
    if _safe_join(target_path, file_path) is None:
        return SweepResult(
            tool=tool,
            file_path=file_path,
            function_name="",
            outcome="error",
            errors=[f"path escapes target: {file_path}"],
        )
    return None


@dataclass
class SweepResult:
    tool: str
    file_path: str
    function_name: str
    outcome: str  # confirmed | refuted | error | inconclusive | skipped
    matches: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    rule_id: str | None = None
    raw_output: str | None = None
    details: dict[str, Any] | None = None

    def to_log_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "action": "sweep",
            "key": f"{self.file_path}:{self.function_name}",
            "file": self.file_path,
            "function": self.function_name,
            "tool": self.tool,
            "outcome": self.outcome,
        }
        if self.rule_id:
            entry["rule_id"] = self.rule_id
        if self.matches:
            entry["match_count"] = len(self.matches)
        if self.errors:
            entry["errors"] = self.errors
        if self.details and self.details.get("reason"):
            entry["reason"] = self.details["reason"]
        return entry


def _target_in_failed_files(
    files_failed: Any,
    full_path: Path,
    file_path: str,
) -> bool:
    """Whether the sweep's single target file is in semgrep's
    ``files_failed`` list (parsed from --json-output).

    Entries are ``{"path", "reason"}`` dicts from the runner's
    --json-output parse (string entries tolerated for injected
    runners) — the same shape :func:`_fixture_in_failed_files` reads.
    A ``str(entry)`` here compared the dict's repr against path
    strings, so the parse-failure gate never fired for the standard
    runner: a partially-parsed target (semgrep's PartialParsing warn
    covers exactly the region a syntax error hides) still appeared in
    ``paths.scanned`` and a zero-finding scan of it read as a
    licensed refutation — planting a syntax error next to a finding
    suppressed it.

    Semgrep may report the path as passed on the command line
    (absolute), or relative — compare both shapes.  ``files_examined``
    being empty is deliberately NOT treated as a tool error here: the
    JSON sidecar is best-effort and absent in many injected-runner
    setups.  The refutation gate handles that case separately — a
    zero-finding scan without a positive scanned witness degrades to
    "inconclusive" (see :func:`_target_in_examined_files`), never to
    "refuted".
    """
    full_str = str(full_path)
    for entry in files_failed or []:
        s = entry.get("path", "") if isinstance(entry, dict) else str(entry)
        if not s:
            continue
        if s in (full_str, file_path) or s.endswith("/" + file_path):
            return True
    return False


def _target_in_examined_files(
    files_examined: Any,
    full_path: Path,
    file_path: str,
) -> bool:
    """Whether the sweep's single target file is in semgrep's
    ``files_examined`` list (``paths.scanned`` from --json-output).

    This is the POSITIVE witness that the target was actually
    analysed: semgrep can silently SKIP a target (``paths.skipped`` —
    surfaced in neither ``errors`` nor ``files_failed``), so
    absence-of-failure alone proves nothing.  Same absolute/relative
    shape comparison as :func:`_target_in_failed_files`; an
    absent/empty sidecar simply yields False.
    """
    full_str = str(full_path)
    for entry in files_examined or []:
        s = str(entry)
        if not s:
            continue
        if s in (full_str, file_path) or s.endswith("/" + file_path):
            return True
    return False


def run_semgrep_sweep(
    *,
    target_path: Path,
    file_path: str,
    function_name: str,
    rule_config: str,
    line_start: int = 0,
    line_end: int = 0,
    hypothesis: str = "",
    rule_keyword: str = "",
    presence_only: bool = False,
    language: str | None = None,
) -> SweepResult:
    """Run a semgrep rule against a single file and classify matches.

    Args:
        target_path: Root of the target codebase.
        file_path: Relative path to the source file.
        function_name: Function being audited (for match filtering).
        rule_config: Semgrep config — can be a .yaml path, rule pack, or
            inline rule written to a temp file by the caller.
        line_start: Function start line (for filtering matches to function).
        line_end: Function end line.
        hypothesis: For dynamic per-hypothesis rules: the hypothesis text.
            When it names concrete identifiers, a match may only confirm
            if its ±2-line window mentions one of them.
        rule_keyword: For dynamic per-hypothesis rules: the keyword that
            selected the pattern (from hypothesis_to_semgrep_rule_keyed).
            Enables the negative-control check — a rule that also matches
            the keyword's guarded fixture is a presence detector and is
            capped at "inconclusive" — and makes the rule confirm-only:
            its scanned zero-match is "inconclusive", never "refuted".
        presence_only: The generated query establishes only a syntactic
            shape, not the claimed defect. Retain matches as leads, but
            return inconclusive even when no negative control exists.
        language: The file's canonical language when the caller already
            knows it (inventory-stamped; content-probed for extensions
            no table maps). When the probe licenses a semgrep language
            key for an unmapped extension AND the rule's own
            ``languages:`` key names that language, the scan runs with
            ``--scan-unknown-extensions`` — without it semgrep's
            extension-based target selection silently SKIPS the file
            (``paths.scanned`` stays empty) and the scanned-witness
            gate capped every such sweep at inconclusive, so a
            content-probed file could never earn a tool outcome in
            either direction. Both language gates stay in force: a rule
            that does not name the probed language keeps today's
            behaviour, and mapped extensions never consult the hint.

    Returns:
        SweepResult with outcome and matches.
    """
    escape = _check_path_containment(target_path, file_path, "semgrep")
    if escape:
        return escape

    full_path = target_path / file_path
    if not full_path.exists():
        return SweepResult(
            tool="semgrep",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"file not found: {full_path}"],
        )

    try:
        # Aliased import: this module also calls the coccinelle
        # runner's run_rule (different keyword surface), and the
        # bare shared name made the kwargs miswiring gate unable to
        # tell the callees apart.
        from packages.semgrep.models import SemgrepFinding
        from packages.semgrep.runner import is_available
        from packages.semgrep.runner import run_rule as run_semgrep_rule

        if not is_available():
            return SweepResult(
                tool="semgrep",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=["semgrep not installed"],
            )

        # Content-probed unknown extensions (see the ``language``
        # docstring): the flag is emitted ONLY when the inventory
        # probe and the rule's own ``languages:`` key agree, so a
        # probed-c file is never scanned as php and unmapped targets
        # without a probe keep today's silent skip (which the
        # scanned-witness gate below converts to inconclusive).
        # Mapped extensions never reach here — _semgrep_probed_language
        # refuses them, so ordinary targets run the identical command.
        # NOTE: --scan-unknown-extensions is per-INVOCATION — every
        # unknown-extension target in the invocation gets scanned as
        # the rule's language. Safe today because the target set is
        # [target] or [target, mapped-extension control fixture] and
        # flag + fixture cannot co-occur (batching needs a rule
        # keyword, whose fixtures all carry mapped extensions); a
        # future caller adding unknown-extension extra_targets must
        # re-audit this.
        from core.detectors.python_sql import (
            construction_only_matches,
            is_curated_sql_config,
            recover_python_sql,
        )
        from core.source import read_contained_bytes

        python_sql_language = full_path.suffix.lower() in {".py", ".pyw"}
        if not python_sql_language and language:
            from .hypothesis_mapping import _semgrep_probed_language as _sql_probed_language
            python_sql_language = _sql_probed_language(file_path, language) == "python"
        python_sql_selected = python_sql_language and is_curated_sql_config(rule_config)
        python_sql_snapshot: bytes | None = None
        if python_sql_selected:
            snapshot = read_contained_bytes(target_path, file_path, 1024 * 1024)
            if snapshot is not None and not snapshot[1]:
                python_sql_snapshot = snapshot[0]

        extra_args: list[str] | None = None
        # Receipt-policy honesty for foreign-extension targets: when
        # the inventory language is known but semgrep CANNOT witness
        # the file (no language key for the probed language, or the
        # rule's own languages: key does not name it), the inevitable
        # no-witness inconclusive below must SAY so — a silent cap
        # reads as a rule failure and hides that no executed receipt
        # was ever possible on this target/rule pair.
        capability_note: str | None = None
        if language:
            from .hypothesis_mapping import (
                _semgrep_extension_mapped,
                _semgrep_probed_language,
            )

            _probed = _semgrep_probed_language(file_path, language)
            if _probed and _rule_languages_include(rule_config, _probed):
                extra_args = ["--scan-unknown-extensions"]
            elif _probed:
                capability_note = (
                    f"rule languages do not include the probed "
                    f"language '{_probed}' for foreign-extension "
                    f"target {file_path} — regenerate the rule with "
                    f"languages: [{_probed}] to earn an executed "
                    "receipt"
                )
            elif not _semgrep_extension_mapped(file_path):
                capability_note = (
                    "engine capability absent: semgrep has no "
                    f"language key for inventory language "
                    f"'{language}' (content-probed foreign "
                    "extension) — no executed receipt is possible "
                    "in either direction"
                )

        # When a dynamic rule will need its negative control anyway,
        # fold the control fixture into the SAME invocation as an
        # extra target (one semgrep process instead of two) and split
        # the findings back per file afterwards. Any wrinkle — batch
        # failure, missing attribution, fixture parse failure — falls
        # back to a target-only scan plus the separate-process control
        # path, so the confirm/refute logic always sees exactly the
        # unbatched inputs.
        batch: tuple[Path, tuple, list[Any], list[Any]] | None = None
        batched_fixture, batched_cache_key = (None, None)
        if not presence_only:
            batched_fixture, batched_cache_key = _negative_control_batch_plan(
                rule_keyword, file_path, full_path,
            )
        if batched_fixture is not None:
            result = run_semgrep_rule(
                full_path, rule_config, timeout=120,
                extra_targets=[batched_fixture],
                extra_args=extra_args,
            )
            split = None
            if not result.errors and getattr(result, "returncode", 0) in (0, 1):
                split = _split_batched_control_findings(
                    result.findings, batched_fixture,
                )
            if split is not None and batched_cache_key is not None:
                batch = (batched_fixture, batched_cache_key, *split)
            else:
                # A batch-level failure could be the fixture leg's
                # fault, and a finding without file attribution could
                # move between the target verdict and the control
                # verdict — an unbatched target scan has neither
                # problem. Retry target-only before classifying.
                result = run_semgrep_rule(
                    full_path, rule_config, timeout=120,
                    extra_args=extra_args,
                )
        else:
            result = run_semgrep_rule(
                full_path, rule_config, timeout=120,
                extra_args=extra_args,
            )

        # Tool failure is never a refutation. The runner populates
        # ``errors`` for not-installed / sandbox-refusal / timeout /
        # OSError AND for completed subprocesses exiting outside
        # {0, 1} (invalid dynamic rule YAML, internal crash on a
        # hostile source file). Check the returncode here too so an
        # older/injected runner without the rc→errors mapping still
        # can't classify a crashed scan as "refuted" — a shape of
        # evidence-channel suppression that actively counted AGAINST
        # the hypothesis.
        _rc = getattr(result, "returncode", 0)
        if result.errors or _rc not in (0, 1):
            return SweepResult(
                tool="semgrep",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=list(result.errors)
                or [f"semgrep exited with code {_rc}"],
                rule_id=rule_config,
            )

        # A scan that completed but failed to parse THE target file
        # analysed nothing — "no findings" says nothing about the code.
        # Where only a rule ran out of time, a match still counts (below).
        cut_short = list(getattr(result, "cut_short", None) or [])
        if _target_in_failed_files(
            [row for row in getattr(result, "files_failed", None) or [] if row not in cut_short],
            full_path, file_path,
        ):
            return SweepResult(
                tool="semgrep",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    f"semgrep failed to parse {file_path} "
                    "(reported in files_failed)"
                ],
                rule_id=rule_config,
            )

        target_findings = result.findings
        if batch is not None:
            fixture, control_key, target_findings, control_findings = batch
            if _fixture_in_examined_files(
                getattr(result, "files_examined", None), fixture,
            ) and not _fixture_in_failed_files(
                getattr(result, "files_failed", None), fixture,
            ) and (control_findings or not getattr(result, "skipped_rules", ())):
                # The fixture leg verifiably ran — bank its verdict so
                # the negative-control check below (and the expanded
                # second pass) reads it from the cache instead of
                # spawning the separate control process. The positive
                # scanned-witness gate matters: semgrep can silently
                # SKIP a target (paths.skipped — surfaced in neither
                # ``errors`` nor ``files_failed``), and banking False
                # from a scan that never examined the fixture would
                # permanently disarm the presence-detector cap for the
                # keyword (the control cache is process-lifetime).
                # Anything short of a scanned witness banks nothing:
                # the separate-process control path stays
                # authoritative, exactly as unbatched.
                _negative_control_cache[control_key] = bool(control_findings)

        in_function: list[SemgrepFinding | dict[str, Any]] = []
        for finding in target_findings:
            if hasattr(finding, "line"):
                finding_line = finding.line
            elif isinstance(finding, dict):
                finding_line = finding.get("start", {}).get("line", 0)
            else:
                finding_line = 0
            if line_start and line_end:
                if line_start <= finding_line <= line_end:
                    in_function.append(finding)
            else:
                in_function.append(finding)

        python_sql_reason: str | None = None
        python_sql_details: dict[str, Any] | None = None
        if (not in_function and python_sql_selected
                and _target_in_examined_files(getattr(result, "files_examined", None), full_path, file_path)):
            if python_sql_snapshot is None:
                python_sql_reason = "Python SQL source snapshot unavailable; silence is inconclusive"
                python_sql_details = {"status": "unavailable", "selected": 1, "prepared": 0}
            else:
                recovery = recover_python_sql(
                    target_path, [file_path], out_dir=None,
                    expected={file_path: python_sql_snapshot},
                )
                if recovery.status != "skipped":
                    python_sql_details = {
                        "status": recovery.status, "selected": recovery.selected,
                        "prepared": recovery.prepared, "limitations": list(recovery.limitations),
                    }
                    python_sql_reason = (
                        "prepared Python SQL view: detection-only leads, never verification or refutation"
                    )
                    if recovery.reason:
                        python_sql_reason += "; " + recovery.reason
                    in_function = [row for row in recovery.matches
                                   if not (line_start and line_end)
                                   or line_start <= row["line"] <= line_end]

        capped_reason: str | None = python_sql_reason
        if presence_only:
            capped_reason = "presence-only query: matches do not establish the claimed defect"
        witness_cov: Coverage | None = None
        if in_function and hypothesis:
            named = _hypothesis_identifiers(hypothesis)
            if named:
                consistent = _filter_identifier_consistent(
                    in_function, full_path, named,
                )
                if consistent:
                    in_function = consistent
                else:
                    capped_reason = (
                        "identifier mismatch: no match line (±2) mentions "
                        "any identifier named by the hypothesis ("
                        + ", ".join(sorted(named)[:5]) + ")"
                    )

        control_error = False
        if in_function and capped_reason is None and rule_keyword:
            _ctl = _rule_matches_negative_control(
                rule_config, rule_keyword, file_path,
            )
            if _ctl is None:
                # Control run failed — proceed uncapped for THIS
                # dispatch, but stamp the result so the sweep memo
                # never pins it (nothing was banked; a re-dispatch
                # must re-run the control and get its chance to cap).
                control_error = True
            elif _ctl:
                capped_reason = (
                    f"presence detector: rule for {rule_keyword!r} also "
                    "matches the guarded negative-control fixture"
                )

        if not in_function and cast(object, getattr(result, "skipped_rules", ())):
            capped_reason = "rule coverage incomplete: semgrep skipped one or more incompatible rules"
            witness_cov = Coverage(
                covered=None, tier="rule-coverage", reason=capped_reason,
                unknown_policy=UNKNOWN_INCONCLUSIVE,
            )

        unfinished = [row for row in cut_short if _target_in_failed_files([row], full_path, file_path)]
        if not in_function and unfinished:
            capped_reason = f"not checked to the end: {unfinished[0]['reason'].strip()}; no match does not refute"
            witness_cov = Coverage(
                covered=None, tier="rule-coverage", reason=capped_reason,
                unknown_policy=UNKNOWN_INCONCLUSIVE,
            )

        # Construction alone establishes neither untrusted input nor a
        # flow into SQL execution. Apply this only to the shipped Python
        # config and surviving matches, after existing evidence caps.
        if (capped_reason is None and python_sql_selected
                and construction_only_matches(in_function)):
            capped_reason = (
                "construction-only SQL matches: review untrusted input "
                "and SQL execution before verification"
            )

        if capped_reason:
            logger.info(
                "semgrep sweep capped at inconclusive for %s:%s — %s",
                file_path, function_name, capped_reason,
            )
            outcome = "inconclusive"
        elif in_function:
            outcome = "confirmed"
        else:
            # Tool failures (errors / bad returncode / target file in
            # files_failed) already returned "error" above — but a
            # no-match only refutes when the scan verifiably analysed
            # the target.  Semgrep can silently SKIP a target
            # (paths.skipped — surfaced in neither ``errors`` nor
            # ``files_failed``), so refutation requires the same
            # positive scanned witness the batched control leg
            # demands before banking its verdict: the target must
            # appear in ``files_examined`` (paths.scanned).  Without
            # that witness — target skipped, or the best-effort
            # sidecar absent entirely (injected runners) — zero
            # findings say nothing about the code: degrade to
            # inconclusive, never refuted.
            _examined = getattr(result, "files_examined", None)
            if _target_in_examined_files(_examined, full_path, file_path):
                outcome = "refuted"
                # The pre-existing scanned witness, re-expressed as a
                # substrate receipt (vocabulary only — the decision
                # above is unchanged): licensed refutations carry the
                # evidence that the tool verifiably analysed the file.
                witness_cov = Coverage(
                    covered=True,
                    tier="scanned-witness",
                    reason=(
                        "semgrep: target present in files_examined "
                        "(paths.scanned)"
                    ),
                )
            else:
                if capability_note:
                    # The dispatch-time capability analysis names the
                    # real cause of the missing witness — record it
                    # instead of the generic skip message.
                    capped_reason = capability_note
                elif _examined:
                    capped_reason = (
                        f"no scanned-target witness: {file_path} missing "
                        "from semgrep's files_examined (paths.scanned) — "
                        "a silently skipped scan cannot refute"
                    )
                else:
                    capped_reason = (
                        "no scanned-target witness: semgrep's "
                        "files_examined sidecar is absent/empty — an "
                        "unwitnessed zero-finding scan cannot refute"
                    )
                logger.info(
                    "semgrep sweep capped at inconclusive for %s:%s — %s",
                    file_path, function_name, capped_reason,
                )
                outcome = "inconclusive"
                witness_cov = Coverage(
                    covered=None,
                    tier="scanned-witness",
                    reason=capped_reason,
                    unknown_policy=UNKNOWN_INCONCLUSIVE,
                )

        if outcome == "refuted":
            # Second pass over the fidelity-3 expanded view: pattern
            # rules can't see through macros (LIST_FOREACH wrappers,
            # lock macros, allocator wrappers), so a no-match on
            # macro-bearing C/C++ source is not yet a refutation.
            # Cheap textual gate + per-run expansion budget inside;
            # any failure degrades to the plain refuted outcome.
            expanded = _expanded_second_pass(
                target_path=target_path,
                file_path=file_path,
                full_path=full_path,
                function_name=function_name,
                rule_config=rule_config,
                line_start=line_start,
                line_end=line_end,
                hypothesis=hypothesis,
                rule_keyword=rule_keyword,
            )
            if expanded is not None:
                return expanded
            if rule_keyword and not _is_confirm_only_rule(rule_config):
                # Hypothesis-keyword rules (the per-hypothesis table
                # and mechanical-check patterns — keyword->regex
                # presence patterns) are confirm-only by
                # construction: a scanned zero-match answers "not this
                # regex", never "not this class". The signal is
                # RAPTOR's own (the table keyword travels with the
                # rule), not an author opt-out, so it carries none of
                # the refutation-evasion risk the curated-path
                # restriction on the marker guards against.
                capped_reason = (
                    "keyword rule: a scanned zero-match answers only "
                    "the hypothesis-keyword regex, not the dispatched "
                    "class — silence stays inconclusive (dark), never "
                    "refuted"
                )
                logger.info(
                    "semgrep sweep capped at inconclusive for %s:%s "
                    "— %s",
                    file_path, function_name, capped_reason,
                )
                outcome = "inconclusive"
                witness_cov = Coverage(
                    covered=None,
                    tier="scanned-witness",
                    reason=capped_reason,
                    unknown_policy=UNKNOWN_INCONCLUSIVE,
                )
            elif _is_confirm_only_rule(rule_config):
                # Confirm-only rules adjudicate a sub-shape NARROWER
                # than the class they dispatch for, so a scanned
                # zero-match answers "not this sub-shape", never "not
                # this class" — booking refuted here would let every
                # documented FN mode of such a rule discard real bugs
                # through the tool-refutes-then-drop doctrine. Both
                # directions weighed at this site: mapping silence to
                # inconclusive forfeits mechanical refutations from
                # these rules (more human review on the correct-code
                # direction) in exchange for never converting a shape
                # miss into a class refutation. Rules whose claim
                # spans their whole dispatched class omit the marker
                # and keep the scanned-witness refutation above.
                # (Placed after the expanded second pass so the
                # macro-view rescue still runs first — an
                # inconclusive lead for marked rules, a CONFIRM
                # rescue only for unmarked ones, which return before
                # reaching this branch.)
                capped_reason = (
                    "confirm-only rule: a scanned zero-match answers "
                    "only the rule's sub-shape, not the dispatched "
                    "class — silence stays inconclusive (dark), "
                    "never refuted"
                )
                logger.info(
                    "semgrep sweep capped at inconclusive for %s:%s "
                    "— %s",
                    file_path, function_name, capped_reason,
                )
                outcome = "inconclusive"
                witness_cov = Coverage(
                    covered=None,
                    tier="scanned-witness",
                    reason=capped_reason,
                    unknown_policy=UNKNOWN_INCONCLUSIVE,
                )
        serialized = []
        for f in in_function:
            if hasattr(f, "to_dict"):
                serialized.append(f.to_dict())
            elif isinstance(f, dict):
                serialized.append(f)
            else:
                serialized.append({"line": getattr(f, "line", 0),
                                   "rule_id": getattr(f, "rule_id", ""),
                                   "message": getattr(f, "message", "")})
        details: dict[str, Any] | None = None
        if capped_reason:
            details = {"reason": capped_reason}
        if python_sql_details is not None:
            details = details or {}
            details["python_sql_preparation"] = python_sql_details
        if control_error:
            details = details or {}
            details["negative_control_error"] = True
        if unfinished:
            details = details or {}
            details["time_limit_reached"] = True
        if witness_cov is not None:
            # Receipt only — the witness decision above is unchanged;
            # consumers tolerate extra detail keys by contract.
            details = details or {}
            details["substrate"] = witness_cov.as_receipt()
        return SweepResult(
            tool="semgrep",
            file_path=file_path,
            function_name=function_name,
            outcome=outcome,
            matches=serialized,
            rule_id=rule_config,
            errors=result.errors,
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="semgrep",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[str(exc)],
        )


def _expanded_second_pass(
    *,
    target_path: Path,
    file_path: str,
    full_path: Path,
    function_name: str,
    rule_config: str,
    line_start: int,
    line_end: int,
    hypothesis: str,
    rule_keyword: str,
) -> SweepResult | None:
    """Retry a no-match semgrep sweep against the fidelity-3 view.

    Runs only when the function's source shows a function-like
    ALL_CAPS macro invocation (cheap textual gate) — pattern rules
    cannot see through macros, so the plain pass's silence proves
    nothing there.  Matches are line-mapped back to original
    coordinates by :mod:`core.audit.expanded_semgrep`; only in-file,
    in-range matches count.  The same identifier-consistency and
    negative-control caps as the plain pass apply.

    A confirmed match is evidence-stamped distinctly — ``rule_id``
    gets an ``:expanded`` suffix, so the orchestrator's stamp becomes
    ``semgrep:<rule>:expanded`` and downstream review can see the
    match came from the expanded view.

    Returns None whenever the expanded pass cannot improve on the
    plain outcome (gate not met, budget spent, preprocess/semgrep
    failure, no in-range match) — the caller's ``refuted`` stands.
    Never raises.
    """
    try:
        # Function-level import: expanded_semgrep pulls in
        # preprocessor_view → compiler_sweep, which imports
        # SweepResult from THIS module — a module-level import here
        # would be circular.
        from .expanded_semgrep import (
            has_macro_invocation,
            is_c_family,
            run_expanded_semgrep_rule,
        )

        if not is_c_family(file_path):
            return None
        from core.source import read_text_capped

        got = read_text_capped(full_path)
        if got is None:
            return None
        source = got[0]
        if line_start and line_end:
            lines = source.split("\n")  # line-model: read_text_capped universal-newline read above
            segment = "\n".join(lines[max(0, line_start - 1):line_end])
        else:
            segment = source
        if not has_macro_invocation(segment):
            return None

        exp = run_expanded_semgrep_rule(
            target_path=target_path,
            file_path=file_path,
            rule_config=rule_config,
            line_start=line_start,
            line_end=line_end,
        )
        if not exp.ok:
            logger.debug(
                "expanded semgrep pass degraded for %s:%s — %s",
                file_path, function_name, exp.reason,
            )
            return None
        if not exp.matches:
            return None

        matches = list(exp.matches)
        capped_reason: str | None = None
        if hypothesis:
            named = _hypothesis_identifiers(hypothesis)
            if named:
                consistent = _filter_identifier_consistent(
                    matches, full_path, named,
                )
                if consistent:
                    matches = consistent
                else:
                    capped_reason = (
                        "identifier mismatch: no expanded-view match line "
                        "(±2) mentions any identifier named by the "
                        "hypothesis ("
                        + ", ".join(sorted(named)[:5]) + ")"
                    )

        control_error = False
        if matches and capped_reason is None and rule_keyword:
            _ctl = _rule_matches_negative_control(
                rule_config, rule_keyword, file_path,
            )
            if _ctl is None:
                # Same contract as the plain pass: uncapped for this
                # dispatch, stamped so the sweep memo refuses to pin.
                control_error = True
            elif _ctl:
                capped_reason = (
                    f"presence detector: rule for {rule_keyword!r} also "
                    "matches the guarded negative-control fixture"
                )

        details: dict[str, Any] = {
            "expanded_view": True,
            "dropped_out_of_file": exp.dropped_out_of_file,
        }
        if control_error:
            details["negative_control_error"] = True
        if capped_reason:
            details["reason"] = capped_reason
            logger.info(
                "expanded semgrep sweep capped at inconclusive for "
                "%s:%s — %s",
                file_path, function_name, capped_reason,
            )
            outcome = "inconclusive"
        elif _is_confirm_only_rule(rule_config):
            # Confirm-only rules must not CONFIRM from the expanded
            # view: fidelity-3 preprocessing rewrites the libc guard
            # idioms their exclusions anchor on (glibc strpbrk/strchr
            # become _Generic(...) selections), so pattern-not-inside
            # clauses structurally stop binding while the positive
            # sink pattern still matches — CORRECT code reads as a
            # match here. Both directions weighed at this site:
            # capping forfeits promotion-grade macro-hidden-sink
            # confirms for marked rules (the match survives below as
            # an inconclusive LEAD with its evidence attached), in
            # exchange for never minting a promotion-grade
            # ``:expanded`` receipt from a view where the rule's
            # exclusions are unsound. Unmarked rules keep the
            # expanded confirm exactly as before.
            details["reason"] = (
                "confirm-only rule: expanded-view match kept as a "
                "lead, not a confirmation — preprocessing rewrites "
                "the guard idioms this rule's exclusions anchor on, "
                "so they cannot bind in this view"
            )
            logger.info(
                "expanded semgrep sweep capped at inconclusive for "
                "%s:%s — confirm-only rule (exclusions unsound in "
                "the expanded view)",
                file_path, function_name,
            )
            outcome = "inconclusive"
        else:
            outcome = "confirmed"
        return SweepResult(
            tool="semgrep",
            file_path=file_path,
            function_name=function_name,
            outcome=outcome,
            matches=matches,
            rule_id=f"{rule_config}:expanded",
            details=details,
        )
    except Exception as exc:  # noqa: BLE001 — degrade, never kill the sweep
        logger.debug(
            "expanded semgrep pass failed for %s:%s: %s",
            file_path, function_name, exc,
        )
        return None


# ── Negative controls for dynamic per-hypothesis rules ──────────────
#
# The dynamic rules in hypothesis_mapping are keyword→regex presence
# patterns ("use after free" → free\().  Presence of the API must not
# count as confirmation of the vulnerability claim, so each keyword
# family has a small human-authored fixture that uses the API *safely*
# (guarded free, parameterized SQL, ...).  A rule that also matches its
# fixture is a presence detector and its outcome is capped at
# "inconclusive".

_NEGATIVE_CONTROLS_DIR = (
    Path(__file__).resolve().parents[2] / "engine" / "negative_controls"
)

# hypothesis_mapping keyword → fixture stem.  xss/reflected/cross-site
# share one pattern (and therefore one fixture).
_KEYWORD_FIXTURE_STEMS: dict[str, str] = {
    "buffer overflow": "buffer_overflow",
    "sql injection": "sql_injection",
    "command injection": "command_injection",
    "path traversal": "path_traversal",
    "format string": "format_string",
    "use after free": "use_after_free",
    "double free": "double_free",
    "xss": "xss",
    "reflected": "xss",
    "cross-site": "xss",
    "deserialization": "deserialization",
    "deserialisation": "deserialization",
    "unpickle": "deserialization",
    "ssrf": "ssrf",
    "server-side request": "ssrf",
    "xxe": "xxe",
    "xml external entit": "xxe",
    "open redirect": "open_redirect",
    "unvalidated redirect": "open_redirect",
    "terminal escape": "escape_injection",
    "escape sequence": "escape_injection",
    "escape-sequence": "escape_injection",
}

# Keyed by (keyword, rule language, fixture suffix): the pattern for
# a keyword is a module constant, but the emitted rule's ``languages:``
# key follows the audited file — a cpp-language rule run against the
# .c fixture scans nothing and must not cache a False verdict that a
# later c-language rule (which WOULD match the fixture) then inherits.
_negative_control_cache: dict[tuple, bool] = {}


def _negative_control_fixture(keyword: str, file_path: str) -> Path | None:
    """Return the negative-control fixture for a rule keyword, or None.

    The fixture language follows the audited file's extension so the
    dynamic rule (whose ``languages:`` key now matches the target — see
    ``_semgrep_language_for``) actually scans its control fixture.
    Rules emitted with the ``generic`` language scan any file, so they
    fall back to whichever fixture exists (.c, then .py). Targets whose
    language has no fixture return None — the control check is then
    skipped rather than silently run against a file the rule's language
    key would never select.
    """
    stem = _KEYWORD_FIXTURE_STEMS.get(keyword)
    if not stem:
        return None
    from .hypothesis_mapping import _semgrep_language_for

    target_suffix = Path(file_path).suffix.lower()
    candidates = [target_suffix] if target_suffix else []
    lang = _semgrep_language_for(file_path)
    if lang == "generic":
        # generic rules scan any file handed to them
        candidates += [".c", ".py"]
    elif lang in ("c", "cpp"):
        candidates.append(".c")
    for suffix in candidates:
        fixture = _NEGATIVE_CONTROLS_DIR / f"{stem}{suffix}"
        if fixture.is_file():
            return fixture
    return None


# Rule files are small YAML; a bounded read keeps a hostile/corrupt
# path from ballooning the sweep.
_RULE_LANGS_MAX_BYTES = 256 * 1024


def _rule_languages_include(rule_config: str, lang: str) -> bool:
    """Whether any rule in the file declares *lang* in ``languages:``.

    The second half of the double language gate for content-probed
    targets: ``--scan-unknown-extensions`` makes semgrep scan an
    unmapped explicit target with the RULE's languages, so the flag
    may only be emitted when the rule actually names the probed
    language. Real YAML parse of the rule structure — a textual scan
    for ``languages:`` also matched the phrase inside block-scalar
    bodies (a ``message: |`` quoting it), wrongly licensing the flag.
    Registry pack identifiers, unreadable files, and YAML that does
    not parse all yield False — fail closed to today's behaviour (no
    flag, target skipped, witness gate caps at inconclusive) rather
    than scanning a file as a language nothing vouched for.
    """
    from core.source.streams import preserving_stream_error

    try:
        path = Path(rule_config)
        if not path.is_file():
            return False
        with preserving_stream_error(path.open(encoding="utf-8", errors="replace")) as fh:  # raw-open: RAPTOR-owned rule config (shipped pack or run-dir generated)
            text = fh.read(_RULE_LANGS_MAX_BYTES)
    except OSError:
        return False
    try:
        import yaml
        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001 — unparseable rule: fail closed
        return False
    if not isinstance(data, dict):
        return False
    rules = data.get("rules")
    if not isinstance(rules, list):
        return False
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        langs = rule.get("languages")
        if isinstance(langs, list) and any(
            isinstance(entry, str) and entry.strip().lower() == lang
            for entry in langs
        ):
            return True
    return False


def _relanguage_rule_config(
    rule_config: str, rule_lang: str, fixture_lang: str,
) -> str | None:
    """Copy a generated dynamic rule with its ``languages:`` key
    rewritten to *fixture_lang*, for the control run only.

    Returns the temp-file path of the rewritten copy, or None when
    *rule_config* is not a readable generated rule of the expected
    shape (stock rule pack, unexpected YAML) — the caller then skips
    the control check rather than scanning vacuously.
    """
    from core.run.scratch import write_temp_text

    try:
        path = Path(rule_config)
        if not path.is_file():
            return None
        text = path.read_text(encoding="utf-8")  # raw-open: RAPTOR-owned generated rule in the run dir
    except OSError:
        return None
    needle = f"languages: [{rule_lang}]"
    if needle not in text:
        return None
    rewritten = text.replace(
        needle, f"languages: [{fixture_lang}]", 1,
    )
    return str(write_temp_text(rewritten, prefix="tmp", suffix=".yaml"))


def _negative_control_batch_plan(
    rule_keyword: str, file_path: str, full_path: Path,
) -> tuple[Path | None, tuple | None]:
    """Whether the keyword's negative-control fixture can ride along
    as an extra TARGET of the main semgrep invocation.

    Batching folds the control scan into the target scan (one process
    instead of two) with per-file attribution of the findings.
    Returns ``(fixture, cache_key)`` when batchable, ``(None, None)``
    otherwise. Batchable requires:

    * a dynamic rule keyword with an on-disk fixture,
    * no cached control verdict for the key yet,
    * the emitted rule's language selects the fixture AS-IS — a
      language mismatch needs the re-languaged rule copy and stays a
      separate control process,
    * distinct basenames — findings are attributed per file by
      basename, so a collision would be ambiguous.
    """
    if not rule_keyword:
        return None, None
    fixture = _negative_control_fixture(rule_keyword, file_path)
    if fixture is None:
        return None, None
    from .hypothesis_mapping import _semgrep_language_for

    rule_lang = _semgrep_language_for(file_path)
    cache_key = (rule_keyword, rule_lang, fixture.suffix)
    if cache_key in _negative_control_cache:
        return None, None
    fixture_lang = _semgrep_language_for(str(fixture))
    if rule_lang != "generic" and fixture_lang != rule_lang:
        return None, None
    if fixture.name == full_path.name:
        return None, None
    return fixture, cache_key


def _split_batched_control_findings(
    findings: list[Any], fixture: Path,
) -> tuple[list[Any], list[Any]] | None:
    """Split a batched scan's findings into (target, control) by file.

    Basenames were pre-checked distinct, so basename equality with the
    fixture is unambiguous. Returns None when any finding carries no
    usable file attribution — the caller must then discard the batched
    attempt (an unattributable finding could silently move between the
    target verdict and the control verdict).
    """
    target_findings: list[Any] = []
    control_findings: list[Any] = []
    for finding in findings:
        if hasattr(finding, "file"):
            fpath = str(finding.file or "")
        elif isinstance(finding, dict):
            fpath = str(finding.get("file", "") or "")
        else:
            fpath = ""
        if not fpath:
            return None
        if os.path.basename(fpath) == fixture.name:
            control_findings.append(finding)
        else:
            target_findings.append(finding)
    return target_findings, control_findings


def _fixture_in_examined_files(files_examined: Any, fixture: Path) -> bool:
    """Whether the control fixture is in semgrep's ``files_examined``.

    Entries are path strings parsed from --json-output's
    ``paths.scanned``. This is the POSITIVE witness that the batched
    control leg actually ran: a target semgrep silently skipped lands
    in ``paths.skipped`` — surfaced in neither ``errors`` nor
    ``files_failed`` — so absence-of-failure alone proves nothing.
    An absent/empty sidecar (injected runners) simply yields False and
    the caller falls back to the separate-process control run.
    """
    target = str(fixture)
    for entry in files_examined or []:
        p = str(entry)
        if p and (p == target or p.endswith("/" + fixture.name)):
            return True
    return False


def _fixture_in_failed_files(files_failed: Any, fixture: Path) -> bool:
    """Whether the control fixture is in semgrep's ``files_failed``.

    Entries are ``{"path", "reason"}`` dicts from the runner's
    --json-output parse (string entries tolerated for injected
    runners). A failed fixture parse means the control leg scanned
    nothing — its empty findings must not be banked as a verdict.
    """
    target = str(fixture)
    for entry in files_failed or []:
        p = entry.get("path", "") if isinstance(entry, dict) else str(entry)
        if p and (p == target or p.endswith("/" + fixture.name)):
            return True
    return False


def _rule_matches_negative_control(
    rule_config: str, keyword: str, file_path: str,
) -> bool | None:
    """Run *rule_config* against the keyword's guarded fixture.

    True means the rule fires on safe code — it is a presence detector.
    False means the control ran (or is deterministically inapplicable:
    no fixture for the keyword, un-relanguageable rule) and did not
    fire. None means the control RUN itself failed (semgrep missing,
    timeout, crash): a broken control must not fabricate inconclusive
    outcomes for rules that behaved on the real target, so the caller
    proceeds uncapped — but it must also mark the result so the
    per-run sweep memo refuses to pin the uncapped verdict (see
    ``SweepMemo.put``): nothing was banked, and the next dispatch must
    re-run the control and get its chance to cap.
    """
    fixture = _negative_control_fixture(keyword, file_path)
    if fixture is None:
        return False
    from .hypothesis_mapping import _semgrep_language_for

    rule_lang = _semgrep_language_for(file_path)
    cache_key = (keyword, rule_lang, fixture.suffix)
    if cache_key in _negative_control_cache:
        return _negative_control_cache[cache_key]

    control_config = rule_config
    relanged: str | None = None
    fixture_lang = _semgrep_language_for(str(fixture))
    # ``generic``-language rules scan any file handed to them — only a
    # real language mismatch (cpp rule vs .c fixture) is vacuous.
    if rule_lang != "generic" and fixture_lang != rule_lang:
        # A cpp-language rule handed the .c fixture scans NOTHING
        # (semgrep's cpp key does not select .c files): the control
        # run reported zero findings on zero scanned files and the
        # presence-detector cap was vacuous on every C++ target.
        # Re-language a copy of the generated rule to the fixture's
        # language for the control run only — the dynamic patterns
        # are plain pattern-regex, valid under both C-family keys.
        relanged = _relanguage_rule_config(
            rule_config, rule_lang, fixture_lang,
        )
        if relanged is None:
            # Cannot rewrite (stock rule pack / unexpected shape): a
            # vacuous scan must not cache False — skip the control
            # check loudly instead of silently disarming the cap.
            logger.warning(
                "negative control for %r skipped: %s-language rule "
                "cannot scan the %s fixture and re-languaging failed",
                keyword, rule_lang, fixture.suffix,
            )
            return False
        control_config = relanged
    try:
        from packages.semgrep.runner import run_rule

        result = run_rule(fixture, control_config, timeout=60)
    except Exception:  # noqa: BLE001
        return None
    finally:
        if relanged is not None:
            with contextlib.suppress(OSError):
                Path(relanged).unlink()
    if getattr(result, "errors", None) or getattr(
        result, "returncode", 0,
    ) not in (0, 1):
        # The control run itself failed (semgrep missing, rule YAML
        # rejected, timeout): its empty findings say nothing about
        # the rule. Do NOT cache matched=False — that permanently
        # disarmed the presence-detector cap for this keyword.
        return None
    if not result.findings and (
        cast(object, getattr(result, "skipped_rules", ()))
        or not _fixture_in_examined_files(getattr(result, "files_examined", ()), fixture)
        or _fixture_in_failed_files(getattr(result, "files_failed", ()), fixture)
    ):
        # Empty findings prove a clean control only when its file and rules
        # were examined. Honour exclusions without caching unwitnessed silence.
        return None
    matched = bool(result.findings)
    _negative_control_cache[cache_key] = matched
    return matched


def _finding_line(finding: Any) -> int:
    """Extract the (1-based) line from a semgrep finding of any shape."""
    if hasattr(finding, "line"):
        return finding.line or 0
    if isinstance(finding, dict):
        return finding.get("start", {}).get("line", 0) or finding.get("line", 0)
    return 0


def _hypothesis_identifiers(hypothesis: str) -> frozenset:
    """Identifiers explicitly named by a hypothesis.

    Prose words don't count — only tokens marked as code (backticks or
    quotes), call syntax ``name(...)``, member references, or
    code-shaped bare tokens (underscore / digit / mixedCase).  An empty
    result means the hypothesis names nothing concrete and the
    identifier-consistency check does not apply.
    """
    import re

    idents: set = set()
    idents.update(re.findall(
        r"[`'\"]([A-Za-z_][A-Za-z0-9_]*)(?:\(\))?[`'\"]", hypothesis,
    ))
    idents.update(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", hypothesis))
    idents.update(re.findall(r"(?:->|\.)([A-Za-z_][A-Za-z0-9_]*)", hypothesis))
    # \b pins the scan to word starts: unanchored, every position
    # inside one hostile word re-scans the word's remainder —
    # quadratic. A mid-word start was a false token anyway.
    idents.update(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*->", hypothesis))
    for tok in _IDENT_RE.findall(hypothesis):
        if "_" in tok or any(c.isdigit() for c in tok):
            idents.add(tok)
        elif tok[:1].islower() and not tok.islower():
            idents.add(tok)  # mixedCase
    return frozenset(
        i for i in idents
        if len(i) > 1 and i.lower() not in _PROSE_STOP_WORDS
    )


def _filter_identifier_consistent(
    findings: list[Any], full_path: Path, identifiers: frozenset,
) -> list[Any]:
    """Keep findings whose match line ±2 mentions a hypothesis identifier.

    Findings without line information cannot be tied to the hypothesis
    and are dropped (fail closed — the caller caps at inconclusive).
    """
    import re

    from core.source import read_text_capped

    got = read_text_capped(full_path)
    if got is None:
        return []
    file_lines = got[0].splitlines()

    patterns = [
        re.compile(r"\b" + re.escape(ident) + r"\b")
        for ident in identifiers
    ]
    consistent = []
    for finding in findings:
        line = _finding_line(finding)
        if not line:
            continue
        window = "\n".join(file_lines[max(0, line - 3):line + 2])
        if any(p.search(window) for p in patterns):
            consistent.append(finding)
    return consistent


def run_coccinelle_file_sweep(
    *,
    target_path: Path,
    file_path: str,
    cocci_rule: str,
    defines: dict[str, str] | None = None,
    domain_vocab: Any = None,
    language: str | None = None,
    rendered_rule: str | None = None,
) -> SweepResult:
    """Run a Coccinelle rule against a single C file — FILE scope.

    spatch always scans the whole file, so this is the natural memo
    unit: the result depends only on (rule content, file content,
    defines), never on which function the caller is auditing. Per-function
    range filtering and confirmed/refuted classification happen in
    :func:`scope_coccinelle_result` AFTER any memo retrieval, so one
    spatch invocation serves every function in the file.

    Args:
        target_path: Root of the target codebase.
        file_path: Relative path to the C source file.
        cocci_rule: Path to the .cocci rule file. Always recorded as
            ``rule_id`` — never a rendered tempfile path, which would
            poison a memoized result with a path that stops existing.
        language: Canonical language of the file when the caller
            already knows it (inventory-stamped); None detects it via
            the canonical machinery. Non-C-family files yield
            ``outcome="skipped"`` — spatch parses every input as C
            and exits 0 with zero matches on foreign source, so its
            silence there is not evidence.
        defines: Optional spatch -D defines (e.g. {"func": "parse_input"}).
            Defines steer what the rule matches, so they are part of
            the sweep's result identity: a caller memoizing this sweep
            must carry a defines dimension in its memo key before
            passing any defines through the memoized path.
        domain_vocab: DomainVocabulary used to render vocabulary
            placeholders in the rule to a tempfile before running;
            when None the rule file is run as-is.
        rendered_rule: Path to an ALREADY vocab-rendered rule file.
            When set it is run instead of ``cocci_rule`` and
            ``domain_vocab`` is not consulted; the caller owns the
            tempfile's lifecycle (it is not unlinked here). Lets the
            orchestrator render once, hash the rendered bytes for the
            memo key, and skip a second render inside the sweep.

    Returns:
        SweepResult with the FULL unfiltered match set;
        ``outcome="confirmed"`` iff any match anywhere in the file.
        ``function_name`` is ``""`` (file scope).
    """
    escape = _check_path_containment(target_path, file_path, "coccinelle")
    if escape:
        return escape

    full_path = target_path / file_path
    if not full_path.exists():
        return SweepResult(
            tool="coccinelle",
            file_path=file_path,
            function_name="",
            outcome="error",
            errors=[f"file not found: {full_path}"],
        )

    # Substrate license (in-sweep, belt-and-braces behind the
    # dispatcher's pre-dispatch gate so EVERY caller crosses one
    # chokepoint): a provably non-C file is refused before spatch
    # spawns — the channel did not look.
    cov = file_substrate_coverage(
        "coccinelle",
        target_path=target_path,
        file_path=file_path,
        language=language,
    )
    if cov is not None and cov.covered is False:
        return SweepResult(
            tool="coccinelle",
            file_path=file_path,
            function_name="",
            outcome="skipped",
            rule_id=cocci_rule,
            details={"reason": cov.reason, "substrate": cov.as_receipt()},
        )

    try:
        from packages.coccinelle.runner import is_available, run_rule

        if not is_available():
            return SweepResult(
                tool="coccinelle",
                file_path=file_path,
                function_name="",
                outcome="error",
                errors=["coccinelle (spatch) not installed"],
            )

        effective_rule = cocci_rule
        _rendered_tmp = None
        if rendered_rule is not None:
            effective_rule = rendered_rule
        elif domain_vocab is not None:
            # Rendering reads the rule file and writes a tempfile: IO
            # and text-decode errors are the legitimate failure set.
            with contextlib.suppress(OSError, ValueError):
                from engine.coccinelle.vocab_renderer import render as _render_cocci
                _rendered_tmp = _render_cocci(Path(cocci_rule), domain_vocab)
                if _rendered_tmp is not None:
                    effective_rule = str(_rendered_tmp)

        try:
            result = run_rule(
                Path(full_path),
                Path(effective_rule),
                defines=defines or {},
                timeout=120,
                # In-repo engine/coccinelle rules via cwe_dispatch
                # (code trust) — @script:python blocks are trusted.
                allow_scripting=True,
            )
        finally:
            if _rendered_tmp is not None:
                _rendered_tmp.unlink(missing_ok=True)

        # spatch failure / parse errors / timeout (runner reports
        # returncode=-1) → error, never refuted: a rule that failed to
        # run produced no matches for a reason that says NOTHING about
        # the code (mirrors the landed per-hypothesis semgrep semantics
        # and cocci_flow's flow-channel handling).
        spatch_errors = list(getattr(result, "errors", []) or [])
        returncode = getattr(result, "returncode", 0)
        # Matches read before the output was cut are real; the errors name the gap.
        kept = getattr(result, "usable_despite_cut", False) is True
        if (returncode != 0 or spatch_errors) and not kept:
            return SweepResult(
                tool="coccinelle",
                file_path=file_path,
                function_name="",
                outcome="error",
                errors=spatch_errors
                or [f"spatch exited with code {returncode}"],
                rule_id=cocci_rule,
            )

        matches = []
        for f in result.matches:
            if hasattr(f, "to_dict"):
                matches.append(f.to_dict())
            else:
                matches.append({"raw": str(f)})

        confirm_only = is_confirm_only_coccinelle_rule(cocci_rule)
        details: dict[str, Any] | None = None
        if confirm_only:
            details = {"confirm_only": True}
            if not matches:
                details["reason"] = "curated confirm-only rule: no match does not refute the hypothesis"
        return SweepResult(
            tool="coccinelle",
            file_path=file_path,
            function_name="",
            outcome="confirmed" if matches else ("inconclusive" if confirm_only else "refuted"),
            matches=matches,
            errors=spatch_errors,
            rule_id=cocci_rule,
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="coccinelle",
            file_path=file_path,
            function_name="",
            outcome="error",
            errors=[str(exc)],
        )


def scope_coccinelle_result(
    file_result: SweepResult,
    *,
    target_path: Path,
    function_name: str,
    line_start: int | None = None,
    line_end: int | None = None,
    language: str | None = None,
    copy_result: bool = True,
) -> SweepResult:
    """Narrow a file-scoped Coccinelle result to one function.

    Defaults to a deep copy so shared file results can be scoped to
    multiple functions without cross-contamination. Owners of an already
    isolated result can consume it directly to avoid a redundant copy.

    Args:
        file_result: Output of :func:`run_coccinelle_file_sweep`
            (possibly replayed from the sweep memo).
        target_path: Root of the target codebase (substrate-receipt
            recompute).
        function_name: Function being audited — stamped on the
            returned result.
        line_start: Restricts matches to the audited function's span;
            matches outside it are dropped. When ``line_end`` is
            missing, a ``line_start + 50`` window applies (same
            fallback as the semgrep leg). Falsy ``line_start``
            disables the filter (whole-file rules).
        line_end: Upper bound of the match-filter range; see
            ``line_start``.
        language: Canonical language hint for the substrate-receipt
            recompute; None detects it via the canonical machinery.

        copy_result: False consumes a private result from a fresh runner
            or memo retrieval. Never disable copying for a shared result.

    Returns:
        SweepResult with the function-scoped match set and
        confirmed/refuted re-derived from it. Non-match outcomes
        (error / skipped / inconclusive / novel) pass through with
        only ``function_name`` stamped.
    """
    scoped = copy.deepcopy(file_result) if copy_result else file_result
    scoped.function_name = function_name
    if scoped.outcome not in ("confirmed", "refuted"):
        # error / skipped payloads (reasons, substrate receipts) are
        # function-independent — nothing else to narrow.
        return scoped

    matches = scoped.matches
    if line_start:
        # Apply the range filter whenever the caller placed the
        # function at all — requiring BOTH bounds let a match
        # anywhere in the file confirm a per-function hypothesis
        # when production passed line_end=None (the exact
        # wrong-function bug the semgrep leg fixed). Without a
        # real end bound, fall back to the same +50 window the
        # semgrep call sites use.
        effective_end = line_end if line_end else line_start + 50
        matches = [
            m for m in matches
            if _match_in_range(m, line_start, effective_end)
        ]
    # A fallback window excludes distant rows but does not establish where
    # this function ends. A discarded row may belong to a longer function.
    # A genuinely empty file result retains its complete-file negative scope.
    fallback_discarded = bool(line_start and not line_end and scoped.matches and not matches)
    scoped.matches = matches
    if scoped.errors and not matches:
        # The output was cut: a match in this function may be among the lost ones.
        scoped.outcome = "error"
        return scoped
    # Carry the execution-time policy through memoization and function scoping.
    # A hit in another function cannot turn a confirm-only check into refutation.
    confirm_only = bool((scoped.details or {}).get("confirm_only"))
    scoped.outcome = "confirmed" if matches else (
        "inconclusive" if confirm_only or fallback_discarded else "refuted"
    )
    if fallback_discarded:
        scoped.details = {
            **(scoped.details or {}),
            "reason": "function end is unknown: fallback window discarded file matches",
        }
    if confirm_only and not matches:
        scoped.details = {
            **(scoped.details or {}),
            "reason": "curated confirm-only rule: no match does not refute the hypothesis",
        }

    # Recompute the substrate license instead of carrying it in the
    # file result: file_substrate_coverage is deterministic and
    # process-cached, and the file runner already crossed the gate
    # (covered=False never reaches this branch), so this is a cheap
    # cache hit — not a second detection pass.
    try:
        cov = file_substrate_coverage(
            "coccinelle",
            target_path=target_path,
            file_path=scoped.file_path,
            language=language,
        )
    except Exception:  # noqa: BLE001 — receipt is best-effort here
        cov = None
    if cov is not None:
        # Licensed refutations carry their substrate receipt;
        # unknown-language coverage fails open by tier policy.
        return license_refutation(scoped, cov)
    return scoped


def run_coccinelle_sweep(
    *,
    target_path: Path,
    file_path: str,
    function_name: str,
    cocci_rule: str,
    defines: dict[str, str] | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    domain_vocab: Any = None,
    language: str | None = None,
) -> SweepResult:
    """Run a Coccinelle rule against a single C file, function-scoped.

    Composition of :func:`run_coccinelle_file_sweep` and
    :func:`scope_coccinelle_result` — same signature and result
    semantics as the historical single-function sweep. Callers that
    audit many functions per file should memoize the file sweep and
    scope per function instead (the orchestrator's coccinelle leg
    does).

    See the two component functions for argument semantics.
    """
    escape = _check_path_containment(target_path, file_path, "coccinelle")
    if escape:
        # Containment errors historically carry function_name="" —
        # return before the scoper would stamp the function on them.
        return escape

    file_result = run_coccinelle_file_sweep(
        target_path=target_path,
        file_path=file_path,
        cocci_rule=cocci_rule,
        defines=defines,
        domain_vocab=domain_vocab,
        language=language,
    )
    return scope_coccinelle_result(
        file_result,
        target_path=target_path,
        function_name=function_name,
        line_start=line_start,
        line_end=line_end,
        language=language,
        copy_result=False,
    )


# SMT verb names → libexec shim basenames. Only verbs with an actual
# shim on disk belong here; the source-analysis verbs (check-auth-bypass,
# check-lock-discipline, check-resource-leak, check-null-propagation,
# check-integer-narrowing, check-early-release, check-lock-domain,
# check-toctou) have no CLI shim and run in-process via
# run_smt_verb_direct().
_SMT_VERBS = {
    "check-overflow": "raptor-smt-check-overflow",
    "check-oob": "raptor-smt-check-oob",
    "check-null-deref": "raptor-smt-check-null-deref",
    "check-overflow-to-oob": "raptor-smt-check-overflow-to-oob",
    "check-negative-bypass": "raptor-smt-check-negative-bypass",
    "check-encoding-residual": "raptor-smt-check-encoding-residual",
    "validate-path": "raptor-smt-validate-path",
}

# Where the SMT verb shims live. Module-level so hermetic tests can
# point run_smt_sweep at a stub shim; production value is always the
# repo's libexec/.
_SMT_SHIM_DIR = Path(__file__).resolve().parents[2] / "libexec"

# Verbs served only by run_smt_verb_direct() (no libexec shim).
_SMT_DIRECT_ONLY_VERBS = frozenset({
    "check-unary-negation",
    "check-integer-update",
    "check-integer-conversion",
    "check-integer-comparison",
    "check-shift-count",
    "check-integer-division",
    "check-array-bounds",
    "check-alloc-bounds",
    "check-loop-bounds",
    "check-auth-bypass",
    "check-lock-discipline",
    "check-resource-leak",
    "check-null-propagation",
    "check-integer-narrowing",
    "check-early-release",
    "check-lock-domain",
    "check-toctou",
    "check-format-args",
})

# Arithmetic operand/premise extraction also reads source. Scope it through
# the same admission boundary as the line-oriented detectors.
_FUNCTION_SCOPED_SOURCE_VERBS = (_SMT_DIRECT_ONLY_VERBS - {"check-integer-narrowing"}) | {
    "check-overflow", "check-oob", "check-overflow-to-oob", "check-negative-bypass",
}


_SMT_VERB_ROLES = {
    # Invariant-preservation harness (core.audit.invariant_smt): a sat
    # model shows one mutation site can break the stated invariant
    # ASSUMING it held before — real evidence, but blind to caller
    # context and the base case, so it may not promote on its own.
    "invariant-preservation": "detection",
    "check-overflow": "verification",
    "check-array-bounds": "verification",
    "check-alloc-bounds": "verification",
    "check-loop-bounds": "verification",
    "check-integer-division": "verification",
    "check-shift-count": "verification",
    "check-integer-comparison": "detection",
    "check-integer-conversion": "detection",
    "check-unary-negation": "detection",
    "check-integer-update": "detection",
    "check-oob": "detection",
    # A free pointer variable equaling zero does not establish a source dereference.
    "check-null-deref": "detection",
    "check-overflow-to-oob": "detection",
    "check-negative-bypass": "detection",
    "validate-path": "detection",
    # Source-pattern and width observations use lexical ordering and
    # optional guard feasibility, without complete control-flow, ownership
    # or path-coverage proofs. They remain diagnostic even with a model;
    # missing patterns likewise cannot refute a source-level claim.
    "check-auth-bypass": "detection",
    "check-lock-discipline": "detection",
    "check-resource-leak": "detection",
    "check-null-propagation": "detection",
    "check-integer-narrowing": "detection",
    "check-early-release": "detection",
    "check-lock-domain": "detection",
    "check-toctou": "detection",
    # Exact arity counting over a closed literal-format grammar: a
    # counted deficit is UB by construction, but reachability of the
    # call is not modeled, so the verb stays detection-tier.
    "check-format-args": "detection",
    # Detection by construction: z3 models exactly the byte-survival
    # predicate it is asked, but the premises (the emitter's transfer
    # description) are an LLM/orchestrator extraction the verb never
    # verifies against the source — a fired probe corroborates and
    # seeds, it does not convict alone. NOT in VACUOUS_SMT_VERBS: the
    # intrinsic is fully constrained by the supplied escaped/dropped/
    # passed sets, so SAT is meaningful without guard premises. The
    # ``:witness`` suffix must never be stamped for this verb — its
    # model is a byte satisfying the SUPPLIED description, not a
    # source-discriminating witness (is_detection_rule_id withholds
    # the :witness escape accordingly).
    "check-encoding-residual": "detection",
}


def get_smt_verb_role(verb: str) -> str:
    """Return the role of an SMT verb: ``"detection"`` or ``"verification"``.

    Detection verbs identify arithmetic patterns that *could* be
    exploitable but lack domain constraints (e.g. caller-enforced
    ranges).  Verification verbs model enough semantics to be
    authoritative — their findings can promote status directly.

    Unknown verbs default to ``"detection"``.
    """
    if is_diagnostic_smt_rule(verb):
        return "detection"
    bare = verb.split(":", maxsplit=1)[0]
    return _SMT_VERB_ROLES.get(bare, "detection")


def is_detection_rule_id(stamp: str) -> bool:
    """SMT- and symbolic-channel detection-grade stamp classification.

    Symbolic role split: ``symbolic-pc-hijack`` (solver-proved PC
    control) and ``symbolic-reach-crash`` (replayed crash) are
    verification-role; bare ``symbolic-reach`` proves only that SOME
    stdin reaches the address — guard-blind reachability, the exact
    class the joern:live demotion exists for — so it corroborates but
    may not promote or sustain a finding alone.

    The single authority for which smt evidence stamps may not promote
    or sustain a verdict alone — consulted by the evidence-grade
    firewall (``is_tool_evidence`` via ``_DETECTION_CLASSIFIER_MODULES``)
    so the role table above and the firewall can never drift.  Before
    this, the table's demotions were honoured at the promotion sites
    but ``smt:check-toctou``-class stamps still graded as full tool
    evidence and exported ``verification_tier=tool_backed``.

    A ``:witness`` suffix records a concrete solver model and keeps the
    stamp's receipt; verbs the table does not name keep their current
    grading (the firewall only demotes what the channel has explicitly
    classified as detection-role). Diagnostic SMT receipts and
    check-encoding-residual retain detection role even with a model:
    their premises are not verified against source semantics.
    """
    part = stamp.split(":", 1)[1] if ":" in stamp else stamp
    if part.startswith("symbolic-") or stamp.startswith("symbolic"):
        return part == "symbolic-reach"

    if ":" not in stamp:
        return False
    verb = stamp.split(":", 2)[1]
    if is_diagnostic_smt_rule(stamp):
        return True
    if stamp.endswith(":witness"):
        return verb == "check-encoding-residual"
    return _SMT_VERB_ROLES.get(verb) == "detection"


# SMT verbs whose intrinsic predicate is satisfiable for almost any
# unconstrained operand assignment: "can these bitvectors wrap / index
# past a free-variable bound?" — yes, always, unless a guard forbids
# it.  The vacuity policy is centralised HERE (the sweep/SMT layer) so
# every caller inherits it — no per-callsite guard lists:
#
#   * SAT without encoded source-level guard premises is VACUOUS →
#     outcome "inconclusive", never "confirmed".
#   * SAT becomes meaningful only when comparison expressions
#     mentioning the operands are extracted from the source and added
#     as Z3 constraints (premises) — and those premises are themselves
#     jointly satisfiable.
#   * Premises that are jointly UNSAT are vacuous premises → outcome
#     "inconclusive" (never "refuted" — an UNSAT caused by
#     contradictory premises says nothing about the code).
#   * UNSAT of the full query (premises SAT on their own) stays
#     "refuted" — guards proving infeasibility is real information.
VACUOUS_SMT_VERBS = frozenset({
    "check-overflow", "check-oob", "check-overflow-to-oob",
})

# smt_args keys whose shim contract is ONE JSON-array argument rather
# than a repeated flag (``check-encoding-residual --forbidden``).
# Repeating such a flag would hand argparse only the last element —
# silently narrowing the set toward refutation. Keys stay listed here
# per-flag: defaulting ALL lists to JSON arrays would break the
# repeated ``--guard`` / ``--operand`` contract every other shim
# documents.
_SMT_JSON_ARRAY_ARGS = frozenset({"forbidden"})


def _is_vacuous_smt_verb(verb: str) -> bool:
    """True when *verb* (bare or ``smt:``-prefixed) is in the vacuous set.

    Strip the transport prefix only, then classify on the first verb
    segment — rsplit kept just the LAST segment, so a suffixed
    ``smt:check-overflow:v2`` escaped the vacuity policy and its
    guardless SAT could mint a "confirmed".
    """
    return verb.removeprefix("smt:").split(":")[0] in VACUOUS_SMT_VERBS


def run_smt_sweep(
    *,
    file_path: str,
    function_name: str,
    verb: str,
    smt_args: dict[str, Any],
) -> SweepResult:
    """Run an SMT verb shim and classify the result.

    Args:
        file_path: Source file being audited (for logging).
        function_name: Function being audited.
        verb: SMT verb name (e.g. "check-overflow", "validate-path").
        smt_args: Dict of CLI args for the verb (keys become --key
            flags, values become their arguments). List values repeat
            the flag once per item (the ``--guard`` / ``--operand``
            shim contract), EXCEPT keys in
            :data:`_SMT_JSON_ARRAY_ARGS`, which pass one JSON-array
            argument. Dict values pass as one JSON object;
            ``conditions`` is positional (see below).

    Returns:
        SweepResult with outcome ``confirmed`` (sat — the condition is
        feasible) or ``refuted`` (unsat — the condition is infeasible).
    """
    # A shim solves caller-supplied arithmetic, without a source/ABI binding.
    receipt_verb = (f"{verb}:supplied-model" if verb in {
        "check-overflow", "check-oob", "check-overflow-to-oob", "check-negative-bypass",
    } else verb)
    shim_name = _SMT_VERBS.get(verb)
    if not shim_name:
        if verb in _SMT_DIRECT_ONLY_VERBS:
            return SweepResult(
                tool="smt",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    (f"SMT verb {verb!r} has no CLI shim; "
                     "call run_smt_verb_direct() instead"),
                ],
            )
        return SweepResult(
            tool="smt",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"unknown SMT verb {verb!r}; valid: {sorted(_SMT_VERBS)}"],
        )

    shim_path = _SMT_SHIM_DIR / shim_name
    if not shim_path.exists():
        return SweepResult(
            tool="smt",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"shim not found: {shim_path}"],
        )

    # sys.executable, not a PATH-resolved "python3": the shim must run
    # under THIS interpreter (same venv, same installed z3), matching
    # the SMT verb child spawn below.
    cmd = [sys.executable, str(shim_path)]
    stdin_payload: str | None = None
    positional: list[str] = []
    import re as _re
    _safe_key_re = _re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")
    for key, value in smt_args.items():
        if key == "conditions":
            # validate-path takes its predicates as POSITIONAL args
            # (there is no --conditions flag; emitting one made the
            # shim reject every dispatch, so SAT never confirmed and
            # UNSAT never refuted). Entries carrying negation flags
            # ({"text": ..., "negated": true}) go through the shim's
            # documented --stdin JSON-array form instead.
            if isinstance(value, (list, tuple)):
                if all(isinstance(c, str) for c in value):
                    positional.extend(str(c) for c in value)
                else:
                    cmd.append("--stdin")
                    stdin_payload = _json.dumps(list(value))
            else:
                positional.append(str(value))
            continue
        if not _safe_key_re.match(key):
            return SweepResult(
                tool="smt",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    (f"invalid smt_args key {key!r}: "
                     "must be alphanumeric/underscore/hyphen")
                ],
            )
        flag = f"--{key}"
        if isinstance(value, bool):
            if value:
                cmd.append(flag)
        elif isinstance(value, list):
            if key in _SMT_JSON_ARRAY_ARGS:
                cmd.extend([flag, _json.dumps(value)])
            else:
                for item in value:
                    cmd.extend([flag, str(item)])
        elif isinstance(value, dict):
            cmd.extend([flag, _json.dumps(value)])
        else:
            cmd.extend([flag, str(value)])
    if positional:
        # "--" so a predicate that begins with a dash ("-x < 0")
        # cannot be parsed as a flag.
        cmd.append("--")
        cmd.extend(positional)

    try:
        try:
            from core.config import RaptorConfig
            safe_env = RaptorConfig.get_safe_env()
        except ImportError:
            # Fail closed: without the allowlist sanitiser the only
            # safe environment is none at all — a pass-through of
            # os.environ minus a short blocklist contradicts the
            # SAFE_ENV_ALLOWLIST doctrine. Unreachable in-repo
            # (core.config always ships beside this module).
            return SweepResult(
                tool="smt",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    "core.config unavailable; refusing to spawn the "
                    "SMT shim with an unsanitised environment",
                ],
            )

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=safe_env,
            input=stdin_payload,
        )
        raw = proc.stdout.strip()

        if proc.returncode != 0:
            return SweepResult(
                tool="smt",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[proc.stderr.strip() or f"exit code {proc.returncode}"],
                raw_output=raw,
                rule_id=f"smt:{receipt_verb}",
            )

        try:
            result_data = _json.loads(raw)
        except _json.JSONDecodeError:
            result_data = {"raw": raw}

        if "feasible" in result_data:
            # The shims' documented output contract is a ``feasible``
            # key (true | false | null) — parsing a ``result`` key no
            # shim emits classified every real shim run inconclusive.
            feasible = result_data.get("feasible")
            if feasible is True:
                outcome = "confirmed"
            elif feasible is False:
                outcome = "refuted"
            else:
                outcome = "inconclusive"
        else:
            # Legacy / non-shim producers: "result" verdict string.
            smt_result = result_data.get("result", raw.lower())
            if smt_result in ("sat", "satisfiable", "feasible"):
                outcome = "confirmed"
            elif smt_result in ("unsat", "unsatisfiable", "infeasible"):
                outcome = "refuted"
            else:
                outcome = "inconclusive"

        # Centralised vacuity policy (see VACUOUS_SMT_VERBS): for the
        # unconstrained-arithmetic verbs, SAT is near-certain when no
        # guards constrain the model, so it must not read as
        # confirmation.  Guards supplied by the caller (``--guard``
        # flags in smt_args) make SAT meaningful again.
        if outcome == "confirmed" and _is_vacuous_smt_verb(verb) \
                and not _smt_args_have_guards(smt_args):
            outcome = "inconclusive"
            if isinstance(result_data, dict):
                result_data.setdefault(
                    "vacuity_note",
                    "sat without guard constraints is vacuous for "
                    f"{verb}; pass --guard premises to make SAT "
                    "meaningful",
                )

        outcome, scope_details = _scope_smt_observation(receipt_verb, outcome, result_data)
        return SweepResult(
            tool="smt",
            file_path=file_path,
            function_name=function_name,
            outcome=outcome,
            details=scope_details,
            matches=[result_data] if outcome == "confirmed" else [],
            rule_id=f"smt:{receipt_verb}",
            raw_output=raw,
        )
    except subprocess.TimeoutExpired:
        return SweepResult(
            tool="smt",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=["SMT solver timed out (60s)"],
            rule_id=f"smt:{receipt_verb}",
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="smt",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[str(exc)],
            rule_id=f"smt:{receipt_verb}",
        )


def _smt_args_have_guards(smt_args: dict[str, Any]) -> bool:
    """True when the shim CLI args carry at least one non-empty guard."""
    for key in ("guard", "guards"):
        value = smt_args.get(key)
        if isinstance(value, (list, tuple)):
            if any(str(item).strip() for item in value):
                return True
        elif isinstance(value, str) and value.strip():
            return True
    return False


def _verb_vocab(target_path: str | None):
    """Vocab for the SMT verb checkers: target-kind pack (learned
    domain vocabulary is unavailable in the verb child — the pack keeps
    kernel-name coverage at today's level)."""
    from core.audit.condition_smt import _EMPTY_VOCAB, DomainVocabulary
    if not target_path:
        return _EMPTY_VOCAB
    try:
        return DomainVocabulary.from_domain_model(
            None, target_path=target_path,
        )
    except Exception:  # noqa: BLE001 — checker runs on seeds if the pack fails
        return _EMPTY_VOCAB


def _negative_outcome(result) -> str:
    """Compatibility-level outcome for a detector's own pattern query.

    An applied no-match is not a source-level refutation. Source-pattern
    admission caps it at inconclusive; absent prerequisites are already
    inconclusive here. This helper alone grants no claim authority.
    """
    if getattr(result, "applicable", True):
        return "refuted"
    return "inconclusive"


def run_smt_verb_direct(
    *,
    file_path: str,
    function_name: str,
    verb: str,
    source: str,
    hypothesis: str,
    target_path: str | None = None,
    integer_abi=None,
    include_callers: bool = True,
) -> SweepResult:
    """Call an SMT verb directly from Python (no shim subprocess).

    Extracts operands from the hypothesis text and calls the verb
    function.  Falls back to inconclusive if operands can't be extracted
    or Z3 is unavailable.

    ``target_path`` gates the target-kind vocab packs so the mechanical
    checkers keep kernel-API coverage on kernel targets (the checkers'
    hardcoded lists are seed-sized).

    An inconclusive overflow query may be completed by an independently
    checked literal caller, scoped to entry to that wrapper. Set
    ``include_callers=False`` when caching only function-scoped inputs;
    complete caller observations separately against a fresh file snapshot.

    Runs in a forked subprocess so Z3 assertion failures (segfaults in
    the C++ core) return inconclusive instead of killing the parent.
    """
    # Prefer a source safety obligation over a guessed numeric bounds model
    # when the claim names an access and the target integer layout is known.
    if verb == "check-oob":
        from .array_bounds import has_array_write_goal, parse_array_access_claim, pointer_read_claim
        from .integer_abi import resolve_integer_abi
        access_kind = "write" if has_array_write_goal(hypothesis) else "read"
        named_access = parse_array_access_claim(hypothesis, access_kind=access_kind) is not None or (
            access_kind == "read" and pointer_read_claim(hypothesis) is not None)
        if resolve_integer_abi(integer_abi) is not None and named_access:
            bound = _smt_verb_in_subprocess(
                file_path=file_path, function_name=function_name, verb="check-array-bounds",
                source=source, hypothesis=hypothesis, target_path=target_path, integer_abi=integer_abi,
            )
            if (bound.details or {}).get("array_bounds_status") != "unavailable":
                return bound
            # A plain subscript claim the fixed-array oracle cannot bind may
            # still name one locally allocated, symbolic-extent object.
            if access_kind == "read" and parse_array_access_claim(hypothesis) is not None:
                allocated = _smt_verb_in_subprocess(
                    file_path=file_path, function_name=function_name, verb="check-alloc-bounds",
                    source=source, hypothesis=hypothesis, target_path=target_path, integer_abi=integer_abi,
                )
                if (allocated.details or {}).get("alloc_bounds_status") != "unavailable":
                    return allocated
            # A write claim may name a counted-loop store whose progression
            # the closed loop oracle decides.
            if access_kind == "write" and parse_array_access_claim(hypothesis, access_kind="write") is not None:
                looped = _smt_verb_in_subprocess(
                    file_path=file_path, function_name=function_name, verb="check-loop-bounds",
                    source=source, hypothesis=hypothesis, target_path=target_path, integer_abi=integer_abi,
                )
                if (looped.details or {}).get("loop_bounds_status") != "unavailable":
                    return looped
    result = _smt_verb_in_subprocess(
        file_path=file_path,
        function_name=function_name,
        verb=verb,
        source=source,
        hypothesis=hypothesis,
        target_path=target_path, integer_abi=integer_abi,
    )
    if verb == "check-array-bounds" and (result.details or {}).get("array_bounds_status") == "unavailable":
        # Directly requested bounds checks keep the stronger-oracle routing:
        # the symbolic-extent frame binds where no fixed local array exists.
        from .array_bounds import has_array_write_goal, parse_array_access_claim
        from .integer_abi import resolve_integer_abi
        if (resolve_integer_abi(integer_abi) is not None and not has_array_write_goal(hypothesis)
                and parse_array_access_claim(hypothesis) is not None):
            allocated = _smt_verb_in_subprocess(
                file_path=file_path, function_name=function_name, verb="check-alloc-bounds",
                source=source, hypothesis=hypothesis, target_path=target_path, integer_abi=integer_abi,
            )
            if (allocated.details or {}).get("alloc_bounds_status") != "unavailable":
                return allocated
        if (resolve_integer_abi(integer_abi) is not None and has_array_write_goal(hypothesis)
                and parse_array_access_claim(hypothesis, access_kind="write") is not None):
            looped = _smt_verb_in_subprocess(
                file_path=file_path, function_name=function_name, verb="check-loop-bounds",
                source=source, hypothesis=hypothesis, target_path=target_path, integer_abi=integer_abi,
            )
            if (looped.details or {}).get("loop_bounds_status") != "unavailable":
                return looped
    if include_callers:
        from .literal_call_observation import complete_literal_overflow_observation
        return complete_literal_overflow_observation(
            result, target_path=target_path, file_path=file_path, function_name=function_name,
            source=source, hypothesis=hypothesis, integer_abi=integer_abi,
        )
    return result


def _smt_child_env() -> dict:
    """Safe non-LLM environment for the SMT worker broker.

    Retain a pinned RAPTOR_DIR for caller compatibility. The broker strips
    framework markers and the worker resolves imports from its own file.
    User-site dependencies are admitted explicitly after confinement.
    """
    from core.config import RaptorConfig, pin_raptor_dir
    return RaptorConfig.strip_llm_env_vars(
        pin_raptor_dir(RaptorConfig.get_safe_env()))


def _run_smt_verb_inner_json(request: dict) -> dict:
    """Child-side JSON adapter: kwargs dict in, SweepResult dict out.

    The JSON protocol (see :mod:`core.audit.subproc_json`) carries
    only plain data across the process boundary — the parent rebuilds
    the SweepResult from the dict, so child stdout is never unpickled.
    A supplied parent invocation token is echoed only after the checker returns;
    this transport identity does not certify the model or its conclusion.
    """
    from dataclasses import asdict, fields
    from core.audit.condition_smt import DomainVocabulary
    request = dict(request)
    invocation_id = request.pop("_smt_request_id", None)
    if invocation_id is not None:
        if (not isinstance(invocation_id, str) or len(invocation_id) != 32
                or any(char not in "0123456789abcdef" for char in invocation_id)):
            raise ValueError("invalid SMT invocation identity")
    raw = request.pop("vocabulary", None)
    if raw is not None:
        if not isinstance(raw, dict) or set(raw) != {f.name for f in fields(DomainVocabulary)}:
            raise ValueError("invalid vocabulary record")
        converted = {}
        for name, values in raw.items():
            if not isinstance(values, list):
                raise ValueError("invalid vocabulary field")
            entries: list[str | tuple[str, str]] = []
            for value in values:
                if isinstance(value, str):
                    entries.append(value)
                elif isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value):
                    entries.append((value[0], value[1]))
                else:
                    raise ValueError("invalid vocabulary entry")
            converted[name] = frozenset(entries)
        request["vocab"] = DomainVocabulary(**converted)
    # A request path never becomes filesystem authority inside the worker.
    request["target_path"] = None
    result = asdict(_run_smt_verb_inner(**request))
    if invocation_id is not None:
        result["_smt_executed_request_id"] = invocation_id
    return result


def _smt_verb_in_subprocess(
    *,
    file_path: str,
    function_name: str,
    verb: str,
    source: str,
    hypothesis: str,
    timeout: int = 10,
    target_path: str | None = None,
    integer_abi=None,
) -> SweepResult:
    """Run SMT verb in an isolated subprocess.

    fork+exec gives the child a clean, single-threaded process image
    (safe when the parent has worker threads); the JSON child protocol
    keeps object deserialisation out of the parent.
    """
    from .subproc_json import run_json_child
    from dataclasses import fields
    from uuid import uuid4
    from .integer_abi import integer_abi_record
    abi_record = integer_abi_record(integer_abi)
    if verb in {"check-overflow", "check-array-bounds", "check-alloc-bounds", "check-loop-bounds", "check-integer-division", "check-shift-count", "check-integer-comparison", "check-integer-conversion", "check-unary-negation", "check-integer-update"} and abi_record is None:
        return SweepResult(
            tool="smt", file_path=file_path, function_name=function_name,
            outcome="inconclusive", rule_id=f"smt:{verb}",
            details={"integer_abi_status": "unavailable"},
        )
    expected_binding = None
    if verb in _FUNCTION_SCOPED_SOURCE_VERBS:
        from .probe_function_scope import source_for_function, source_binding
        scope, selected = source_for_function(source, file_path, function_name)
        if selected is None:
            return SweepResult(
                tool="smt", file_path=file_path, function_name=function_name,
                outcome="inconclusive", rule_id=f"smt:{verb}",
                details={"source_scope_status": scope.status},
            )
        expected_binding = source_binding(selected, function_name, verb=verb, integer_abi=integer_abi, hypothesis=hypothesis)
    vocab = _verb_vocab(target_path)
    vocabulary = {f.name: sorted(getattr(vocab, f.name)) for f in fields(vocab)}

    request_id = uuid4().hex

    def execution_identity(value=None):
        executed = None
        status = "missing" if value is None else "invalid"
        if (isinstance(value, str) and len(value) == 32
                and all(char in "0123456789abcdef" for char in value)):
            executed = value
            status = "matched" if value == request_id else "mismatched"
        return {"request_id": request_id, "executed_request_id": executed,
                "identity_status": status, "scope": "worker-invocation-only"}

    out = run_json_child(
        "core.audit.sweep:_run_smt_verb_inner_json",
        {
            "_smt_request_id": request_id,
            "file_path": file_path,
            "function_name": function_name,
            "verb": verb,
            "source": source,
            "hypothesis": hypothesis,
            "target_path": None,
            "vocabulary": vocabulary,
            "integer_abi": abi_record,
        },
        env=_smt_child_env(),
        timeout=timeout,
        label=f"smt:{verb}",
    )
    if isinstance(out, dict):
        out = dict(out)
        executed_request_id = out.pop("_smt_executed_request_id", None)
        # Tolerate a child from a slightly different tree revision:
        # unexpected fields degrade to the crash sentinel below.
        with contextlib.suppress(TypeError):
            result = SweepResult(**out)
            if expected_binding is not None and result.outcome != "error":
                details = result.details if isinstance(result.details, dict) else {}
                if (details.get("source_scope") != expected_binding or result.tool != "smt"
                        or result.rule_id != f"smt:{verb}"
                        or result.file_path != file_path or result.function_name != function_name):
                    result.outcome = "inconclusive"
                    result.matches = []
                    result.details = {**details, "source_scope_status": "unbound-worker-result"}
                result.rule_id = f"smt:{verb}"
            if (is_diagnostic_smt_rule(verb) or verb in {"check-array-bounds", "check-alloc-bounds", "check-loop-bounds", "check-integer-division", "check-shift-count"}) and result.outcome != "error":
                result.outcome, result.details = _scope_smt_observation(
                    verb, result.outcome, result.details or {},
                )
                result.rule_id = f"smt:{verb}"
                if result.outcome != "confirmed":
                    result.matches = []
            # Parent-owned identity metadata never certifies model semantics.
            # Replace any worker-supplied lookalike rather than trusting it.
            details = result.details if isinstance(result.details, dict) else {}
            result.details = {**details, "smt_execution": execution_identity(executed_request_id)}
            return result
    logger.warning(
        "SMT subprocess failed for %s:%s verb=%s",
        file_path, function_name, verb,
    )
    return SweepResult(
        tool="smt", file_path=file_path,
        function_name=function_name, outcome="inconclusive",
        errors=["Z3 subprocess crashed or timed out"],
        details={"smt_execution": execution_identity()},
        rule_id=f"smt:{verb}",
    )


def _run_smt_verb_inner(
    *, file_path: str, function_name: str, verb: str, source: str,
    hypothesis: str, target_path: str | None = None, vocab=None, integer_abi=None,
) -> SweepResult:
    """Confined-worker admission for source-derived function observations."""
    from .integer_abi import integer_abi_record
    abi_record = integer_abi_record(integer_abi)
    if verb in {"check-overflow", "check-array-bounds", "check-alloc-bounds", "check-loop-bounds", "check-integer-division", "check-shift-count", "check-integer-comparison", "check-integer-conversion", "check-unary-negation", "check-integer-update"} and abi_record is None:
        return SweepResult(
            tool="smt", file_path=file_path, function_name=function_name,
            outcome="inconclusive", rule_id=f"smt:{verb}",
            details={"integer_abi_status": "unavailable"},
        )
    binding = None
    if verb in _FUNCTION_SCOPED_SOURCE_VERBS:
        from .probe_function_scope import source_for_function, source_binding
        scope, selected = source_for_function(source, file_path, function_name)
        if selected is None:
            return SweepResult(
                tool="smt", file_path=file_path, function_name=function_name,
                outcome="inconclusive", rule_id=f"smt:{verb}",
                details={"source_scope_status": scope.status},
            )
        source = selected
        binding = source_binding(source, function_name, verb=verb, integer_abi=integer_abi, hypothesis=hypothesis)
    result = _run_smt_verb_on_source(
        file_path=file_path, function_name=function_name, verb=verb,
        source=source, hypothesis=hypothesis, target_path=target_path, vocab=vocab, integer_abi=abi_record,
    )
    if binding is not None and (is_diagnostic_smt_rule(verb) or verb in {"check-array-bounds", "check-alloc-bounds", "check-loop-bounds", "check-integer-division", "check-shift-count"}) and result.outcome != "error":
        result.outcome, result.details = _scope_smt_observation(verb, result.outcome, result.details or {})
        if result.outcome != "confirmed":
            result.matches = []
    if binding is not None:
        result.details = {**(result.details or {}), "source_scope": binding}
    return result


def _run_smt_verb_on_source(
    *,
    file_path: str,
    function_name: str,
    verb: str,
    source: str,
    hypothesis: str,
    target_path: str | None = None,
    vocab=None,
    integer_abi=None,
) -> SweepResult:
    """Actual SMT verb execution (runs inside the confined worker)."""
    if vocab is None:
        vocab = _verb_vocab(target_path)
    try:
        if verb == "check-integer-update":
            from .integer_update import check_integer_update
            from .condition_extraction import _language_for_file
            details = check_integer_update(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-unary-negation":
            from .integer_negation import check_integer_negation
            from .condition_extraction import _language_for_file
            details = check_integer_negation(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-integer-conversion":
            from .integer_conversion import check_integer_conversion
            from .condition_extraction import _language_for_file
            details = check_integer_conversion(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("value_loss") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-integer-comparison":
            from .integer_comparison import check_integer_comparison
            from .condition_extraction import _language_for_file
            details = check_integer_comparison(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("matches_claim") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-shift-count":
            from .integer_shift import check_shift_count
            from .condition_extraction import _language_for_file
            details = check_shift_count(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-integer-division":
            from .integer_division import check_integer_division
            from .condition_extraction import _language_for_file
            details = check_integer_division(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-array-bounds":
            from .array_bounds import check_array_bounds
            from .condition_extraction import _language_for_file
            details = check_array_bounds(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-alloc-bounds":
            from .alloc_bounds import check_alloc_bounds
            from .condition_extraction import _language_for_file
            details = check_alloc_bounds(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-loop-bounds":
            from .condition_extraction import _language_for_file
            from .loop_bounds import check_loop_bounds
            details = check_loop_bounds(source, hypothesis, language=_language_for_file(file_path), integer_abi=integer_abi)
            outcome = "confirmed" if details.get("violation") is True else "inconclusive"
            return SweepResult(tool="smt", file_path=file_path, function_name=function_name,
                               rule_id=f"smt:{verb}", outcome=outcome, details=details,
                               matches=[details] if outcome == "confirmed" else [])
        elif verb == "check-negative-bypass":
            from packages.exploit_feasibility.smt_verbs import check_negative_bypass
            value, limit = _extract_negative_bypass_operands(hypothesis, source)
            if not value or not limit:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            result = check_negative_bypass(value, limit, profile="int32", reduce_constraints=False)
        elif verb == "check-null-deref":
            from packages.exploit_feasibility.smt_verbs import check_null_deref
            ptr = _extract_ptr_operand(hypothesis)
            if not ptr:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            result = check_null_deref(ptr, profile="uint64", reduce_constraints=False)
        elif verb == "check-overflow":
            if _lang_has_overflow_safety(file_path):
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            from packages.exploit_feasibility.smt_verbs import check_overflow
            from .arithmetic_claim import parse_overflow_claim
            claim = parse_overflow_claim(hypothesis)
            if claim is None:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                    details={"arithmetic_expression_status": "unavailable"},
                )
            operands, op = list(claim.operands), claim.operator
            from .arithmetic_operation import bind_arithmetic_operation
            from .condition_extraction import _language_for_file
            operation = bind_arithmetic_operation(
                source, operands, op, language=_language_for_file(file_path), integer_abi=integer_abi,
            )
            if operation.status != "bound":
                return SweepResult(
                    tool="smt", file_path=file_path, function_name=function_name,
                    outcome="inconclusive", rule_id=f"smt:{verb}",
                    details={"arithmetic_operation_status": operation.status},
                )
            # Admit only supported branch predicates that hold at this
            # operation, with unchanged values. Whole-file comparisons,
            # disjunctions flattened into conjunctions, and invalidated
            # bounds must never become solver premises.
            if operation.guard_status == "unavailable":
                return SweepResult(
                    tool="smt", file_path=file_path, function_name=function_name,
                    outcome="inconclusive", rule_id=f"smt:{verb}",
                    details={"arithmetic_guard_status": "unavailable", "arithmetic_type_status": operation.type_status},
                )
            if operation.type_status != "bound":
                return SweepResult(
                    tool="smt", file_path=file_path, function_name=function_name,
                    outcome="inconclusive", rule_id=f"smt:{verb}",
                    details={"arithmetic_type_status": "unavailable"},
                )
            premises = list(operation.premises + operation.domains)
            # Retain every reaching-path fact, but unrelated guards alone
            # do not give unconstrained overflow arithmetic evidence value.
            overflow_premises = premises if operation.guard_status != "no-guards" or operation.domains else []
            gate = _premise_gate(overflow_premises, operation.profile)
            if gate is not None:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                    details={"summary": gate},
                )
            result = check_overflow(
                operands, op, profile=operation.profile, guards=premises, kind=operation.kind,
                reduce_constraints=False,
            )
            from .integer_witness import validate_overflow_result
            result = validate_overflow_result(result, operation, operands, op, integer_abi)
        elif verb == "check-oob":
            if _lang_has_overflow_safety(file_path):
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            from packages.exploit_feasibility.smt_verbs import check_oob
            index, size = _extract_oob_operands(hypothesis, source)
            if not index or not size:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            premises = _extract_comparison_premises([index, size], source)
            gate = _premise_gate(premises, "uint64")
            if gate is not None:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                    details={"summary": gate},
                )
            result = check_oob(size, index, profile="uint64", guards=premises, reduce_constraints=False)
        elif verb == "check-overflow-to-oob":
            from packages.exploit_feasibility.smt_verbs import check_overflow_to_oob
            count, elem_size, index = _extract_overflow_to_oob_operands(
                hypothesis, source,
            )
            if not count or not elem_size or not index:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            premises = _extract_comparison_premises(
                [count, elem_size, index], source,
            )
            gate = _premise_gate(premises, "uint32")
            if gate is not None:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                    details={"summary": gate},
                )
            result = check_overflow_to_oob(
                count, elem_size, index, profile="uint32", guards=premises, reduce_constraints=False,
            )
        elif verb == "check-auth-bypass":
            from core.audit.condition_smt import check_auth_bypass
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            auth_result = check_auth_bypass(source, vocab)
            if auth_result.bypass_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=auth_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(auth_result),
                rule_id=f"smt:{verb}",
                details=auth_result.to_dict(),
            )
        elif verb == "check-integer-narrowing":
            from core.audit.condition_smt import check_integer_narrowing
            if not source or not isinstance(function_name, str) or not function_name.strip():
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            from .condition_extraction import _language_for_file
            narr_result = check_integer_narrowing(
                source, function_name=function_name,
                language=_language_for_file(file_path) or "c",
            )
            verdict = "confirmed" if narr_result.narrowing_found else _negative_outcome(narr_result)
            verdict, details = _scope_smt_observation(verb, verdict, narr_result.to_dict())
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name, outcome=verdict,
                rule_id=f"smt:{verb}", details=details,
            )
        elif verb == "check-lock-discipline":
            from core.audit.condition_smt import check_lock_discipline
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            lock_result = check_lock_discipline(source, vocab)
            verdict = "confirmed" if lock_result.violation_found else _negative_outcome(lock_result)
            verdict, details = _scope_smt_observation(verb, verdict, lock_result.to_dict())
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name, outcome=verdict,
                rule_id=f"smt:{verb}", details=details,
            )
        elif verb == "check-null-propagation":
            from core.audit.condition_smt import check_null_propagation
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            null_result = check_null_propagation(source, vocab)
            if null_result.null_deref_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=null_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(null_result),
                rule_id=f"smt:{verb}",
                details=null_result.to_dict(),
            )
        elif verb == "check-resource-leak":
            from core.audit.condition_smt import check_resource_leak
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            leak_result = check_resource_leak(source, vocab)
            if leak_result.leak_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=leak_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(leak_result),
                rule_id=f"smt:{verb}",
                details=leak_result.to_dict(),
            )
        elif verb == "check-early-release":
            from core.audit.condition_smt import check_early_release
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            er_result = check_early_release(source, vocab)
            if er_result.early_release_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=er_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(er_result),
                rule_id=f"smt:{verb}",
                details=er_result.to_dict(),
            )
        elif verb == "check-lock-domain":
            from core.audit.condition_smt import check_lock_domain
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            ld_result = check_lock_domain(source, vocab)
            if ld_result.mismatch_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=ld_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(ld_result),
                rule_id=f"smt:{verb}",
                details=ld_result.to_dict(),
            )
        elif verb == "check-toctou":
            from core.audit.condition_smt import check_toctou
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            tt_result = check_toctou(source, file_path=file_path)
            if tt_result.toctou_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=tt_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(tt_result),
                rule_id=f"smt:{verb}",
                details=tt_result.to_dict(),
            )
        elif verb == "check-format-args":
            from core.audit.format_args import check_format_args
            if not source:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            fa_result = check_format_args(source)
            if fa_result.deficit_found:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="confirmed",
                    rule_id=f"smt:{verb}",
                    details=fa_result.to_dict(),
                )
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name,
                outcome=_negative_outcome(fa_result),
                rule_id=f"smt:{verb}",
                details=fa_result.to_dict(),
            )
        elif verb == "validate-path":
            from packages.exploit_feasibility.smt_path import validate_path
            conditions = _extract_path_conditions(hypothesis, source)
            if not conditions:
                return SweepResult(
                    tool="smt", file_path=file_path,
                    function_name=function_name, outcome="inconclusive",
                    rule_id=f"smt:{verb}",
                )
            result = validate_path(conditions, reduce_constraints=False)
        else:
            return SweepResult(
                tool="smt", file_path=file_path,
                function_name=function_name, outcome="inconclusive",
                errors=[f"no direct caller for verb {verb!r}"],
                rule_id=f"smt:{verb}",
            )

        feasible = result.get("feasible")
        if feasible is True:
            outcome = "confirmed"
        elif feasible is False:
            outcome = "refuted"
        else:
            outcome = "inconclusive"

        outcome, scope_details = _scope_smt_observation(verb, outcome, result)
        if verb == "check-overflow":
            from .integer_witness import source_model_scope
            scope_details.update(source_model_scope())
            scope_details["source_operation"] = {
                "line": operation.line, "column": operation.column,
                "guards": list(operation.premises),
                "profile": operation.profile, "kind": operation.kind,
                "types": dict(operation.types), "domains": list(operation.domains),
                "integer_abi": integer_abi,
            }
        return SweepResult(
            tool="smt", file_path=file_path,
            function_name=function_name, outcome=outcome,
            details=scope_details,
            matches=[result] if outcome == "confirmed" else [],
            rule_id=f"smt:{verb}",
            raw_output=_json.dumps(result),
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="smt", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[str(exc)], rule_id=f"smt:{verb}",
        )


_IDENT_RE = __import__("re").compile(r"[a-z_][a-z0-9_]*", __import__("re").IGNORECASE)


def _extract_negative_bypass_operands(
    hypothesis: str, source: str,
) -> tuple:
    """Read explicit symbolic value/limit roles for a diagnostic lead."""
    from .negative_bypass_operands import extract_negative_bypass_operands

    return extract_negative_bypass_operands(hypothesis, _strip_comments_and_strings(source))


_OVERFLOW_SAFE_EXTS = frozenset({".go", ".py", ".rs", ".java"})


def _lang_has_overflow_safety(file_path: str) -> bool:
    """Languages where unconstrained SMT overflow/OOB checks are meaningless."""
    from pathlib import Path
    return Path(file_path).suffix in _OVERFLOW_SAFE_EXTS


_STRIP_TOKEN_RE = _re.compile(r"//|/\*|[\"']")


def _string_close_index(source: str, body: int,
                        cache: dict[int, int], quote: str) -> int:
    """Index of the unescaped *quote* closing a literal whose body
    starts at *body*, or -1.  The walk (escape pairs consume two
    chars) is deterministic per position, so results are memoized:
    without the cache a run of escaped quotes with no closer makes
    every later opener re-walk the same tail — quadratic in the
    source length."""
    path: list[int] = []
    i = body
    n = len(source)
    close = -1
    while i < n:
        hit = cache.get(i)
        if hit is not None:
            close = hit
            break
        path.append(i)
        ch = source[i]
        if ch == "\\":
            i += 2
        elif ch == quote:
            close = i
            break
        else:
            i += 1
    for pos in path:
        cache[pos] = close
    return close


def _strip_comments_and_strings(source: str) -> str:
    """Blank out comments and string literals so lexical scans don't
    match prose that merely mentions code.

    Single left-to-right token scan with memoized literal walks —
    match-identical to the alternation sub it replaces
    (``//…`` to end of line, lazy ``/*…*/``, escape-aware quoted
    literals; an unterminated opener is not a token and scanning
    resumes right after it), without that sub's quadratic re-walks
    on hostile escaped-quote or unclosed-comment storms."""
    out: list[str] = []
    pos = 0
    no_block_closer = False
    close_cache: dict[str, dict[int, int]] = {'"': {}, "'": {}}
    while True:
        m = _STRIP_TOKEN_RE.search(source, pos)
        if m is None:
            out.append(source[pos:])
            return "".join(out)
        out.append(source[pos:m.start()])
        token = m.group()
        if token == "//":
            end = source.find("\n", m.end())
            out.append(" ")
            pos = end if end != -1 else len(source)
        elif token == "/*":
            end = -1 if no_block_closer else source.find("*/", m.end())
            if end == -1:
                # Never closes: not a comment token (and no later
                # opener can close either).  Keep the chars, resume
                # after them.
                no_block_closer = True
                out.append(token)
                pos = m.end()
            else:
                out.append(" ")
                pos = end + 2
        else:  # '"' or "'"
            close = _string_close_index(
                source, m.end(), close_cache[token], token,
            )
            if close == -1:
                # Unterminated: not a literal — the scan resumes at
                # the next char (a later token may still match).
                out.append(token)
                pos = m.end()
            else:
                out.append(" ")
                pos = close + 1


# Simple relational expression with atomic sides: ``ident OP ident``
# or ``ident OP literal`` (either order).  Lookarounds exclude shift
# operators (``<<`` / ``>>``) and compound assignment fragments so
# ``a << 2`` and ``a <<= b`` never read as comparisons.  Deliberately
# only matches forms the path-condition parser can encode — compound
# expressions would land in the parser's ``unknown`` bucket anyway.
_COMPARISON_PREMISE_RE = _re.compile(
    r"\b([A-Za-z_]\w*|0[xX][0-9a-fA-F]+|\d+)\s*"
    r"(==|!=|<=|>=|(?<![<>])<(?![<=])|(?<![<>])>(?![>=]))\s*"
    r"([A-Za-z_]\w*|0[xX][0-9a-fA-F]+|\d+)\b"
)

# Bound on premises fed to the solver per check — keeps solve time
# and unsat-core noise bounded on comparison-heavy functions.
_MAX_PREMISES = 8


def _extract_comparison_premises(
    operands: list[str], source: str,
) -> list[str]:
    """Extract comparison expressions mentioning *operands* from *source*.

    These become Z3 premises (``guards=``) for the vacuous SMT verbs
    (see ``VACUOUS_SMT_VERBS``): the presence of a source-level guard
    is what makes a SAT verdict on "can this arithmetic wrap?" carry
    information — Z3 must find a wrap *within* the guarded value
    space, not over unconstrained bitvectors.

    Only comparisons with atomic sides are extracted (the same forms
    the path-condition parser accepts).  Comments and string literals
    are stripped first.  Returns a de-duplicated, order-preserving
    list capped at ``_MAX_PREMISES``.
    """
    idents = {op for op in operands if op and _IDENT_RE.fullmatch(op)}
    if not idents or not source:
        return []
    cleaned = _strip_comments_and_strings(source)
    premises: list[str] = []
    seen: set = set()
    for m in _COMPARISON_PREMISE_RE.finditer(cleaned):
        lhs, cmp_op, rhs = m.group(1), m.group(2), m.group(3)
        if lhs not in idents and rhs not in idents:
            continue
        text = f"{lhs} {cmp_op} {rhs}"
        if text in seen:
            continue
        seen.add(text)
        premises.append(text)
        if len(premises) >= _MAX_PREMISES:
            break
    return premises


def _premise_gate(premises: list[str], profile: str) -> str | None:
    """Vet extracted premises before a vacuous-verb SMT call.

    Returns ``None`` only when at least one premise was extracted, all
    premises are encodable, and their conjunction is satisfiable. Otherwise
    returns the inconclusive-reason string.  The premise-vacuity check matters
    because contradictory premises would drive the *full* query UNSAT
    and masquerade as an authoritative "refuted".

    ``profile`` is deliberately the SAME single profile the verb's
    main query uses, even though the extracted premises' true
    signedness is a guess — the gate models the premises exactly as
    the main query will consume them. Both directions of the
    trade-off: relaxing the gate to the dual-signedness check
    (``profile=None``) would pass premises that are contradictory
    under the main query's profile, and the main query's resulting
    UNSAT maps to an authoritative "refuted" — the exact masquerade
    this gate exists to block. Keeping the pin means premises whose
    real signedness differs from the verb's modeling frame degrade to
    "vacuous premises" → inconclusive: lost coverage, never a wrong
    verdict. Widening safely requires dual-profiling the verb layer
    itself (gate + main query agreeing under both profiles), a design
    change, not a gate tweak.
    """
    if not premises:
        return (
            "no source-level guard premises extracted; "
            "unconstrained SAT is vacuous"
        )
    try:
        from packages.exploit_feasibility.smt_path import validate_path
        premise_check = validate_path(premises, profile=profile, reduce_constraints=False)
    except Exception as exc:  # noqa: BLE001 — degrade, never crash the sweep
        return f"premise encoding failed: {exc}"
    # Dropping a required branch predicate would weaken the reaching path
    # and permit a witness that the source condition actually excludes.
    if premise_check.get("unknown") or premise_check.get("unknown_reasons"):
        return "guard premises partially unencodable"
    feasible = premise_check.get("feasible")
    if feasible is False:
        return "vacuous premises"
    if feasible is None:
        # Z3 missing or every premise unparseable — without encoded
        # premises the main query degenerates to the unconstrained
        # (vacuous) form.
        return (
            "premises unencodable; unconstrained SAT is vacuous"
        )
    return None


def _extract_ptr_operand(hypothesis: str) -> str | None:
    """Extract pointer name from hypothesis like 'NULL pointer dereference of ptr'."""
    import re
    # (?<!\w) pins the scan to word starts (mid-word starts were
    # false tokens; unanchored they cost quadratic on hostile text).
    m = re.search(r"(?<!\w)[`'\"]?(\w+)[`'\"]?\s+(?:is\s+)?(?:null|NULL)", hypothesis)
    if m and _IDENT_RE.fullmatch(m.group(1)):
        return m.group(1)
    m = re.search(r"(?:null|NULL)\s+(?:pointer\s+)?(?:dereference\s+)?(?:of\s+)?[`'\"]?(\w+)[`'\"]?", hypothesis)
    if m and _IDENT_RE.fullmatch(m.group(1)):
        return m.group(1)
    return None


def _extract_oob_operands(
    hypothesis: str, source: str,
) -> tuple:
    """Read explicit, case-preserving symbolic roles for a bounds lead."""
    from .bounds_operands import extract_bounds_operands

    return extract_bounds_operands(hypothesis, _strip_comments_and_strings(source))


_PROSE_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can",
    "cause", "check", "could", "do", "does", "for", "from", "has",
    "have", "if", "in", "into", "is", "it", "its", "leading", "may",
    "no", "not", "of", "on", "or", "overflow", "so", "the", "that",
    "then", "this", "to", "via", "was", "when", "which", "will",
    "with", "without", "would", "writes", "integer", "large", "value",
})


def _extract_overflow_to_oob_operands(
    hypothesis: str, source: str,
) -> tuple:
    """Extract (count, element_size, index) for CWE-680 check."""
    import re
    backtick_ids = re.findall(r"`(\w+)`", hypothesis)
    if len(backtick_ids) >= 3:
        valid = [i for i in backtick_ids[:3] if _IDENT_RE.fullmatch(i)]
        if len(valid) == 3:
            return tuple(valid)

    ids = [
        i for i in _IDENT_RE.findall(hypothesis)
        if i.lower() not in _PROSE_STOP_WORDS and len(i) > 1
    ]
    count_kw = ("count", "num", "nelem", "nitems")
    size_kw = ("size", "elem_size", "element_size", "stride", "width")
    idx_kw = ("index", "idx", "offset")

    count = next(
        (i for i in ids if any(k == i.lower() or i.lower().startswith(k + "_") or i.lower().endswith("_" + k) for k in count_kw)), None,
    )
    elem = next(
        (i for i in ids if any(k == i.lower() or i.lower().startswith(k + "_") or i.lower().endswith("_" + k) for k in size_kw)), None,
    )
    index = next(
        (i for i in ids if any(k == i.lower() or i.lower().startswith(k + "_") or i.lower().endswith("_" + k) for k in idx_kw)), None,
    )

    if not count:
        src_ids = [
            i for i in _IDENT_RE.findall(source)
            if i.lower() not in _PROSE_STOP_WORDS and len(i) > 1
        ]
        count = next(
            (i for i in src_ids if any(k == i.lower() or i.lower().startswith(k + "_") or i.lower().endswith("_" + k) for k in count_kw)), None,
        )

    return count, elem, index


def _extract_path_conditions(
    hypothesis: str, _source: str,
) -> list:
    """Extract condition strings for validate-path from hypothesis text.

    Looks for backtick-quoted expressions first, then falls back to
    quoted conditions or simple relational expressions.
    """
    import re
    # The condition body is spelled prefix-without-operators, ONE
    # operator char, then the greedy rest ([^`<>=!]*[<>=!][^`]*): the
    # naive [^`]*[<>=!]+[^`]* overlaps all three repeats on the
    # operator chars, and an unterminated quote followed by an
    # operator run makes the engine try every split of the run
    # between them — cubic in the hypothesis length. Match set
    # unchanged: any between-quote span with at least one operator
    # char, captured whole, in both spellings.
    backtick_conds = re.findall(r"`([^`<>=!]*[<>=!][^`]*)`", hypothesis)
    if backtick_conds:
        return backtick_conds

    quoted_conds = re.findall(r'"([^"<>=!]*[<>=!][^"]*)"', hypothesis)
    if quoted_conds:
        return quoted_conds

    # \b pin — same rationale as the identifier scans above.
    relational = re.findall(
        r"\b(\w+\s*(?:[<>=!]=?|!=)\s*\w+)", hypothesis,
    )
    return relational or []


# Whole-database CodeQL results are identical for every hypothesis
# sharing the same (database, query) pair — the analyze invocation has
# no notion of the audited function; per-hypothesis filtering happens
# on the parsed SARIF. Memoize the parsed whole-DB result set so N
# hypotheses on one DB pay for one CLI/JVM boot per query, not N.
#
# Size trade-off: smaller → repeated multi-minute ``database analyze``
# runs come back as soon as an audit rotates through more (db, query)
# pairs than fit; larger → more whole-DB result lists (potentially
# many MB each on alert-dense targets) held for the memo's lifetime.
# The floor is set by the warm-up (:func:`warm_codeql_memo`): a
# multi-database run pre-fills one entry per (db, dispatchable query),
# and the CWE dispatch menu spans ~27 query IDs across three language
# packs — a 16-entry cap evicted warm-up entries before their
# per-hypothesis lookups arrived, re-buying the analyze the warm-up
# already paid for. 40 = the full menu plus ad-hoc per-run headroom.
# Memory shape under warm-up: each database's pass parks its ENTIRE
# per-rule slice set in the memo at once, so a multi-DB run holds
# every database's slices simultaneously (bounded by this cap times
# the largest whole-DB result list).
#
# Lifetime: the orchestrator passes a per-RUN memo owned by its
# OrchestratorConfig (``codeql_memo``, default_factory — exactly like
# ``sweep_memo``), because the key's correctness argument is
# run-scoped: the manifest stamp pins the database build, but nothing
# hashes the DB's row data, and only the run's read-only-target-tree
# contract bounds it. The module-level instance below serves direct
# callers and tests only; a process outliving one run must not reuse
# it across runs, which the orchestrator wiring guarantees for the
# audit path.
_CODEQL_MEMO_MAX_ENTRIES = 40
_codeql_memo: BoundedMemo[list[dict[str, Any]]] = BoundedMemo(
    _CODEQL_MEMO_MAX_ENTRIES,
)


def _reset_codeql_memo() -> None:
    """Test hook: forget memoized whole-database CodeQL results."""
    _codeql_memo.clear()


# Loud-failure channel state. Per-dispatch CodeQL errors are recorded
# on the SweepResult and surfaced by the orchestrator at DEBUG — the
# right level for a one-off query fault, but a host-posture problem
# (sandbox refusal, broken CLI install) errors EVERY dispatch and a
# debug-only trail loses the whole CodeQL tier with nothing an
# operator would ever see. These emit one WARNING per process: the
# warm-up's on its first failure, the dispatch path's on a sandbox
# setup refusal (host posture — systematic by nature) or once the
# consecutive-error streak reaches the threshold below. Not
# per-hypothesis noise in either direction: streaks reset on any
# successful dispatch, and both flags fire at most once.
_CODEQL_ERROR_STREAK_WARN = 3
_codeql_channel_guard = threading.Lock()
_codeql_channel_warned = False
_codeql_warmup_warned = False
_codeql_error_streak = 0


def _reset_codeql_channel_state() -> None:
    """Test hook: re-arm the once-per-process channel warnings."""
    global _codeql_channel_warned, _codeql_warmup_warned
    global _codeql_error_streak
    with _codeql_channel_guard:
        _codeql_channel_warned = False
        _codeql_warmup_warned = False
        _codeql_error_streak = 0


def _warn_codeql_channel_down(context: str, cause: str) -> None:
    """One WARNING per process when the dispatch path fails systemically."""
    global _codeql_channel_warned
    with _codeql_channel_guard:
        if _codeql_channel_warned:
            return
        _codeql_channel_warned = True
    logger.warning(
        "codeql dispatch failing systematically (%s): %s — every "
        "hypothesis routed at CodeQL records a tool error until the "
        "cause is fixed (per-dispatch detail stays at DEBUG)",
        context, cause,
    )


def _warn_codeql_warmup_failed(cause: str) -> None:
    """One WARNING per process when the whole-run warm-up fails."""
    global _codeql_warmup_warned
    with _codeql_channel_guard:
        if _codeql_warmup_warned:
            return
        _codeql_warmup_warned = True
    logger.warning(
        "codeql warm-up analyze failed (%s) — memo stays cold, "
        "per-hypothesis dispatches each pay a full analyze; if the "
        "cause is host posture (sandbox refusal, CLI fault) they "
        "will error the same way",
        cause,
    )


def _note_codeql_dispatch_error(cause: str) -> None:
    """Count a dispatch error toward the systematic-failure warning."""
    global _codeql_error_streak
    with _codeql_channel_guard:
        _codeql_error_streak += 1
        streak = _codeql_error_streak
    if streak >= _CODEQL_ERROR_STREAK_WARN:
        _warn_codeql_channel_down(
            f"{streak} consecutive dispatch errors", cause,
        )


def _note_codeql_dispatch_ok() -> None:
    """A served result (fresh or memoized) proves the channel works."""
    global _codeql_error_streak
    with _codeql_channel_guard:
        _codeql_error_streak = 0


class _UnreadableSarifError(Exception):
    """Analyze produced SARIF the bounded loader refused (oversize /
    unparseable). Carried out of the memoized compute so the caller
    can keep the historical error SweepResult shape."""


def _codeql_db_stamp(db_path: Path) -> tuple | None:
    """Cheap content stamp for a CodeQL database directory.

    ``codeql-database.yml`` at the DB root carries the creation
    metadata (source root, baseline, creation time) and is rewritten
    when the database is re-created — its content hash plus stat is a
    reliable, cheap change witness. Databases without a readable
    manifest return None and the caller skips memoization entirely:
    the directory's own mtime is NOT an acceptable fallback (it only
    changes on direct-child churn, so an in-place re-extraction that
    rewrites nested files would serve stale cached results).
    """
    import hashlib

    manifest = db_path / "codeql-database.yml"
    try:
        st = manifest.stat()
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()  # raw-open: CodeQL pack manifest (RAPTOR-owned), hashed for the memo key
    except OSError:
        return None
    return ("manifest", st.st_size, st.st_mtime_ns, digest)


def _codeql_query_stamp(query_path: Path) -> tuple | None:
    """Content hash of the query file, or None when unreadable."""
    import hashlib

    try:
        return ("sha256", hashlib.sha256(query_path.read_bytes()).hexdigest())  # raw-open: CodeQL query file (RAPTOR-owned), hashed for the memo key
    except OSError:
        return None


# codeql's IMB disk cache takes an EXCLUSIVE lock on the database:
# two concurrent ``database analyze`` invocations against one DB fail
# hard (OverlappingFileLockException, exit 2). Every in-process
# analyze — the sweep's per-query path and the warm-up's whole-run
# pass — must serialize per database, or a mid-loop dispatch that
# misses the memo while the warm-up holds the DB turns into a tool
# ERROR (losing the CodeQL channel exactly when the warm-up runs).
# Per-process only: cross-process collisions are outside this run's
# control, as before.
_codeql_db_locks: dict[str, threading.Lock] = {}
_codeql_db_locks_guard = threading.Lock()


def _codeql_db_lock_for(db_path: str | Path) -> threading.Lock:
    """The per-database analyze mutex (process-wide, keyed by resolved
    path so every spelling of one DB shares a lock)."""
    key = str(Path(db_path).resolve())
    with _codeql_db_locks_guard:
        return _codeql_db_locks.setdefault(key, threading.Lock())


def _codeql_memo_key(db: Path, qpath: Path) -> tuple | None:
    """Whole-DB memo key for one (database, query) pair, or None.

    Single constructor shared by :func:`run_codeql_sweep` (lookup) and
    :func:`warm_codeql_memo` (pre-fill) — the warm-up only pays off if
    both sides build byte-identical keys. Either side unreadable →
    None → the caller runs uncached.
    """
    db_stamp = _codeql_db_stamp(db)
    query_stamp = _codeql_query_stamp(qpath)
    if db_stamp is None or query_stamp is None:
        return None
    return (
        "codeql",
        str(db.resolve()),
        db_stamp,
        str(qpath.resolve()),
        query_stamp,
    )


def run_codeql_sweep(
    *,
    target_path: Path,
    file_path: str,
    function_name: str,
    query_path: str,
    database_path: str | None = None,
    line_start: int = 0,
    line_end: int = 0,
    memo: BoundedMemo[list[dict[str, Any]]] | None = None,
) -> SweepResult:
    """Run a CodeQL query against a database and classify matches.

    Args:
        target_path: Root of the target codebase.
        file_path: Relative path to the source file being audited.
        function_name: Function being audited.
        query_path: Path to the .ql query file.
        database_path: Path to the CodeQL database. Required in
            practice: None returns an error outcome (in-target DB
            auto-discovery was removed — a database committed inside
            the scanned repo is untrusted).
        line_start: Function start line (for match filtering).
        line_end: Function end line.
        memo: Whole-DB result memo. The orchestrator passes its run's
            ``config.codeql_memo`` so cached results live exactly one
            run; None falls back to the module-level instance (direct
            callers, tests via ``_reset_codeql_memo``).

    Returns:
        SweepResult with outcome based on whether any matches fall
        within the target function.
    """
    qpath = Path(query_path)
    if not qpath.exists():
        return SweepResult(
            tool="codeql",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"query file not found: {query_path}"],
        )

    try:
        from core.dataflow.codeql_augmented_run import analyze

        db = database_path
        if not db:
            # No in-target auto-discovery: a database committed inside
            # the scanned repo (target/codeql-db etc.) has untrusted
            # provenance — a hostile tree can plant a crafted or empty
            # DB that steers every sweep verdict toward refuted or
            # confirmed. Callers must pass a database they provisioned
            # themselves (the orchestrator always does).
            logger.warning(
                "codeql sweep: no database_path given — in-target DB "
                "auto-discovery (codeql-db/.codeql/db/codeql-database "
                "under the target) is disabled because a repo-committed "
                "database is untrusted; provision a database and pass "
                "it explicitly",
            )
            return SweepResult(
                tool="codeql",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    "no CodeQL database provided; in-target "
                    "auto-discovery is disabled (untrusted provenance) "
                    "— build one and pass database_path",
                ],
            )

        # Source-archive membership gate: a file the extractor never
        # ingested (a computed include the buildless extraction could
        # not follow, an orphan fragment no extracted TU pulls in)
        # cannot appear in ANY result row, so zero rows from this
        # database say nothing about the hypothesis — classifying
        # them as refuted turned "the channel could not look" into
        # refutation-grade silence, and the vacuous whole-DB analyze
        # still burned its full run first. The gate sits HERE at the
        # sweep layer, not in the orchestrator leg, so every dispatch
        # path (chain legs, replay, direct callers) crosses one
        # chokepoint. Unknown membership (no src.zip, unreadable or
        # bomb-shaped archive) fails OPEN to the historic behaviour
        # with a debug line — an unreadable archive must not kill the
        # channel for every file; the price is that vacuous
        # refutations survive in that degraded case. Side benefit:
        # SweepMemo.put refuses to store error outcomes, so a
        # mismatched (db, query) pair re-runs a full analyze on every
        # dispatch — skipping before analyze removes most of those
        # dispatches.
        from .codeql_dbs import db_contains_source
        _membership = db_contains_source(db, file_path)
        # The membership decision, re-expressed as a substrate receipt
        # (vocabulary only — every branch's outcome is unchanged):
        # skipped and refuted results carry the evidence the verdict
        # rests on into details/journal/memo.
        if _membership is None:
            logger.debug(
                "codeql sweep: source membership unknown for %s in %s "
                "— proceeding (fail-open)", file_path, db,
            )
            _member_cov = Coverage(
                covered=None,
                tier="db-membership",
                reason=(
                    "codeql: source-archive membership unknown (no "
                    "readable src.zip) — refutation weight kept "
                    "(fail-open)"
                ),
            )
        elif _membership is False:
            _member_cov = Coverage(
                covered=False,
                tier="db-membership",
                reason="file not in this database",
            )
            return SweepResult(
                tool="codeql",
                file_path=file_path,
                function_name=function_name,
                outcome="skipped",
                rule_id=query_path,
                details={
                    "reason": "file not in this database",
                    "substrate": _member_cov.as_receipt(),
                },
            )
        else:
            _member_cov = Coverage(
                covered=True,
                tier="db-membership",
                reason=(
                    "codeql: file present in the database's source "
                    "archive"
                ),
            )

        def _analyze_whole_db() -> list[dict[str, Any]]:
            import tempfile

            with _codeql_db_lock_for(db):
                # The warm-up may have pre-filled this key while we
                # waited for the DB (its analyze holds the exclusive
                # IMB lock). touch=False: get_or_compute re-stores
                # this return as its own (identical) value and books
                # the miss — a touching peek would double-count the
                # same serve as hit AND miss.
                _waited_value, _found = _memo.peek(memo_key, touch=False)
                if _found:
                    return _waited_value  # type: ignore[return-value]
                # Absolute CLI path resolved in the CALLER environment
                # (the sandbox's env scrub drops home-rooted PATH
                # entries, so a bare "codeql" from a home install is
                # unresolvable inside it). When the CLI is missing,
                # nothing can execute on either path — the bare
                # analyze() below raises FileNotFoundError exactly as
                # the sandboxed lane would, so no enforcement is lost.
                import shutil

                _cli = shutil.which("codeql")
                with tempfile.TemporaryDirectory(
                    prefix="codeql-sweep-",
                ) as tmp:
                    sarif_out = Path(tmp) / "sweep.sarif"
                    if _cli:
                        codeql_cli = os.path.realpath(_cli)
                        result = analyze(
                            Path(db),
                            [str(qpath)],
                            sarif_out,
                            codeql_bin=codeql_cli,
                            timeout_seconds=300,
                            runner=_sandboxed_codeql_runner(
                                [str(Path(codeql_cli).parent)],
                                database_dir=Path(db),
                                query_paths=[str(qpath)],
                                scratch_dir=Path(tmp),
                                caller_label="audit-codeql-sweep",
                            ),
                            extra_args=_codeql_cache_args(Path(db)),
                        )
                    else:
                        result = analyze(
                            Path(db),
                            [str(qpath)],
                            sarif_out,
                            timeout_seconds=300,
                        )
                    return _load_whole_db_results(result, sarif_out)

        def _load_whole_db_results(
            result, sarif_out: Path,
        ) -> list[dict[str, Any]]:
            # Canonical bounded SARIF loader (100 MiB cap): the
            # query runs over an untrusted target, so a hostile
            # source tree can inflate the result set — a raw
            # read_text()+loads here buffered the whole artifact
            # before any size check.
            from core.sarif.parser import load_sarif
            sarif = load_sarif(result.sarif_path)
            if sarif is None:
                raise _UnreadableSarifError(str(sarif_out))
            runs = sarif.get("runs") or [{}]
            return runs[0].get("results") or []

        # Memo key embeds content stamps for BOTH sides; either side
        # unreadable → key None → analyze runs uncached. The forced
        # ``--rerun`` / ``--model-packs`` measurement legs
        # (run_baseline_and_augmented) call analyze() directly and
        # never pass through this sweep-layer memo.
        memo_key = _codeql_memo_key(Path(db), qpath)

        _memo = memo if memo is not None else _codeql_memo
        try:
            sarif_results, _memo_hit = _memo.get_or_compute(
                memo_key, _analyze_whole_db,
            )
        except _UnreadableSarifError as exc:
            return SweepResult(
                tool="codeql",
                file_path=file_path,
                function_name=function_name,
                outcome="error",
                errors=[
                    f"unreadable or oversize SARIF output: {exc}",
                ],
                rule_id=query_path,
            )
        _note_codeql_dispatch_ok()

        in_function = []
        for r in sarif_results:
            locs = r.get("locations") or [{}]
            loc = locs[0] if locs else {}
            phys = loc.get("physicalLocation", {})
            art = phys.get("artifactLocation", {}).get("uri", "")
            region = phys.get("region", {})
            rline = region.get("startLine", 0)

            if art.endswith("/" + file_path) or art == file_path:
                if line_start and line_end:
                    if line_start <= rline <= line_end:
                        in_function.append(r)
                else:
                    in_function.append(r)

        # The memo shares one whole-DB result list across callers —
        # hand out copies so a consumer mutating its matches cannot
        # corrupt another hypothesis's view.
        in_function = [copy.deepcopy(r) for r in in_function]

        if not in_function:
            # Refutation needs a POSITIVE extraction witness, the
            # same rule the semgrep leg's files_examined check
            # enforces: a file that never entered the database
            # (buildless C/C++ extraction is partial by design; a
            # traced build only covers what the build command
            # compiled) yields zero rows for EVERY query —
            # indistinguishable from clean. The membership pre-gate
            # above already SKIPS provably-absent files before the
            # analyze; this arm closes the pre-gate's declared
            # fail-open price: with NO readable source archive the
            # dispatch rightly proceeds (confirmations must still
            # land), but the unwitnessed zero-row result may not
            # claim refutation-grade silence — degrade to
            # inconclusive, mirroring the semgrep leg's
            # absent-sidecar arm. Same membership primitive as the
            # pre-gate (one src.zip reader, one cache, one URI-match
            # rule), so the two gates can never disagree on what
            # "present" means.
            extracted = db_contains_source(db, file_path)
            if extracted is not True:
                if extracted is False:
                    # Only reachable when the archive changed between
                    # the pre-gate and here — kept for direct-caller
                    # robustness.
                    capped_reason = (
                        f"no extraction witness: {file_path} absent "
                        "from the CodeQL database source archive — an "
                        "unextracted file yields zero rows for every "
                        "query; a silently skipped extraction cannot "
                        "refute"
                    )
                else:
                    capped_reason = (
                        "no extraction witness: the CodeQL database "
                        "has no readable source archive — an "
                        "unwitnessed zero-row result cannot refute"
                    )
                logger.info(
                    "codeql sweep capped at inconclusive for %s:%s — %s",
                    file_path, function_name, capped_reason,
                )
                return SweepResult(
                    tool="codeql",
                    file_path=file_path,
                    function_name=function_name,
                    outcome="inconclusive",
                    errors=[capped_reason],
                    rule_id=query_path,
                    # The capped verdict keeps the membership receipt:
                    # the degraded evidence stays auditable in
                    # details/journal/memo exactly like the refuted
                    # lane it replaced.
                    details={"substrate": _member_cov.as_receipt()},
                )

        outcome = "confirmed" if in_function else "refuted"
        return SweepResult(
            tool="codeql",
            file_path=file_path,
            function_name=function_name,
            outcome=outcome,
            matches=in_function,
            rule_id=query_path,
            # Refutations carry the membership receipt; a match is
            # its own substrate proof and stays receipt-free.
            details=(
                {"substrate": _member_cov.as_receipt()}
                if outcome == "refuted" else None
            ),
        )
    except ImportError:
        return SweepResult(
            tool="codeql",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=["core.dataflow.codeql_augmented_run not available"],
        )
    except _SandboxSetupError as exc:
        # BaseException by design — never converted to a quiet error
        # verdict. Host posture is systematic: warn once, keep the
        # fail-closed propagation.
        _warn_codeql_channel_down("sandbox setup refusal", str(exc))
        raise
    except Exception as exc:  # noqa: BLE001
        _note_codeql_dispatch_error(str(exc))
        return SweepResult(
            tool="codeql",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[str(exc)],
        )


_CODEQL_QUERY_ID_RE = _re.compile(r"@id\s+(\S+)")


def _codeql_query_id(qpath: Path) -> str | None:
    """The query's declared ``@id`` (header metadata), or None.

    SARIF results reference their producing query by rule ID, so a
    query file without a parseable ``@id`` cannot have its slice of a
    multi-query SARIF attributed back to it.
    """
    try:
        text = qpath.read_text(encoding="utf-8", errors="replace")  # raw-open: CodeQL query file (RAPTOR-owned)
    except OSError:
        return None
    m = _CODEQL_QUERY_ID_RE.search(text)
    return m.group(1) if m else None


# How many directory levels above the query's own directory the pack-
# manifest search may climb. Real pack layouts keep the manifest close:
# the deepest standard-library nesting (<pack>/Security/CWE/CWE-NNN/
# query.ql) puts it 3 levels up, and repo-resident packs sit at 1-2.
# Too low and a legitimately deep pack loses its manifest (the read
# grant shrinks to the query dir and the analyze fails loudly under
# confinement — see the out-of-bound warning below); too high and a
# stray manifest far up the tree silently WIDENS the read grant to
# that whole ancestor. 6 covers every observed layout with headroom.
_PACK_MANIFEST_ASCENT_MAX = 6


def _codeql_pack_root(query_path: Path) -> Path:
    """Enclosing qlpack root for a resolved on-disk query file.

    ``database analyze`` resolves a query THROUGH its pack: it reads
    the enclosing ``qlpack.yml`` / ``codeql-pack.yml`` and the pack's
    sibling files (compiled ``.qlx``, suite metadata), not just the
    ``.ql`` itself, so the sandbox read grant must cover the pack
    directory. Falls back to the query's own directory when no pack
    manifest exists (a bare ``.ql`` compiles standalone).

    The return value becomes a read grant, so the ascent is bounded
    (``_PACK_MANIFEST_ASCENT_MAX``) and never accepts the user's home
    directory or the filesystem root as a pack root — a manifest
    planted there would otherwise convert this lookup into a
    whole-tree read grant. A manifest that exists only beyond the
    bound cannot be honoured; the analyze will fail under confinement,
    so that shape is diagnosed with a loud warning rather than a
    silent per-hypothesis error."""
    parent = query_path.resolve().parent
    home = Path.home()
    candidates = (parent, *parent.parents)
    for candidate in candidates[:_PACK_MANIFEST_ASCENT_MAX + 1]:
        if candidate == home or candidate == candidate.parent:
            break
        if ((candidate / "qlpack.yml").is_file()
                or (candidate / "codeql-pack.yml").is_file()):
            return candidate
    for candidate in candidates[_PACK_MANIFEST_ASCENT_MAX + 1:]:
        if ((candidate / "qlpack.yml").is_file()
                or (candidate / "codeql-pack.yml").is_file()):
            logger.warning(
                "codeql: pack manifest for %s sits at %s — outside "
                "the bounded read grant this sweep confines the "
                "analyze to. The query cannot resolve through its "
                "pack under confinement; re-root the pack closer to "
                "the query.",
                query_path, candidate,
            )
            break
    return parent


_WORKSPACE_MANIFEST_ASCENT_MAX = 5


def _codeql_workspace_root(pack_root: Path) -> Path | None:
    """Walk up from a resolved pack root to find ``codeql-workspace.yml``.

    CodeQL packs using ``${workspace}`` dependencies need the workspace
    manifest AND its sibling packs readable — granting the workspace
    root covers both.  Bounded ascent; refuses home or filesystem root.
    """
    home = Path.home()
    candidate = pack_root.parent
    for _ in range(_WORKSPACE_MANIFEST_ASCENT_MAX):
        if candidate == home or candidate == candidate.parent:
            break
        if (candidate / "codeql-workspace.yml").is_file():
            return candidate
        candidate = candidate.parent
    return None


def _codeql_cache_args(database_dir: Path) -> tuple[str, ...]:
    """Extra ``database analyze`` args redirecting the compilation cache.

    The durable pack trees (installed packs under the CLI's package
    home, the repo's own packs) are READ-ONLY inside the sandbox — a
    JVM compromised by hostile database bytes must not be able to
    rewrite compiled-query caches that every future sweep would
    execute. The CLI's default cache locations live in exactly those
    trees, so they are disabled and the cache is redirected into the
    database directory: already writable (the analyze holds its disk
    cache and evaluation cache there), scoped to this database's
    lifetime, and shared across the run's per-hypothesis dispatches
    so each query compiles at most once per database."""
    cache_dir = database_dir / "raptor-compile-cache"
    try:
        cache_dir.mkdir(exist_ok=True)
    except OSError:
        # The analyze itself needs a writable database dir (disk
        # cache lock); if that premise fails the CLI will surface it.
        pass
    return (
        f"--compilation-cache={cache_dir}",
        "--no-default-compilation-cache",
    )


def _sandboxed_codeql_runner(
    tool_paths: list[str],
    *,
    database_dir: Path,
    query_paths: list[str],
    scratch_dir: Path,
    caller_label: str = "codeql-warmup",
    sandbox_run: Callable[..., Any] | None = None,
) -> Callable[..., Any]:
    """Build a subprocess.run-shaped adapter routing a codeql
    invocation through ``core.sandbox`` — network deny, safe env,
    resource limits, namespace-supervised reaping, and filesystem
    confinement. A bare ``subprocess.run`` would leave an
    unsupervised JVM outside every deny/reap layer (orphaned for up
    to its timeout at interpreter exit), and a sandbox run WITHOUT
    ``target=``/``output=`` applies no filesystem confinement at all
    — the JVM parses attacker-shaped bytes (the database is extracted
    from the scanned repo) with the whole filesystem reachable.

    Filesystem surface, enumerated to what ``database analyze``
    genuinely touches. ``restrict_reads=True`` is what makes the read
    side REAL on every lane: without it the Landlock tier leaves
    reads host-wide and the substrate discards ``readable_paths``
    outright — the grants below would be decorative.

    * ``output=`` — ``scratch_dir``, the invocation's writable
      scratch where the SARIF lands.
    * ``writable_paths`` — the database dir only (analyze holds the
      exclusive IMB disk-cache lock and writes evaluation cache
      inside the db tree; the compilation cache is redirected there
      too — see :func:`_codeql_cache_args`). The durable pack trees
      are deliberately NOT writable: a JVM compromised by hostile
      database bytes could otherwise poison compiled-query caches
      that later sweeps execute.
    * ``readable_paths`` — each query's enclosing pack root (pack
      manifest, compiled-query siblings) plus the CLI's package home
      (``~/.codeql``, read-only) when present, where installed
      dependency packs (``codeql/cpp-all`` etc.) resolve from.
    * ``tool_paths`` — the resolved codeql install dir (the bundled
      standard packs under the distribution resolve through this
      grant). ALSO load-bearing for name resolution: the sandbox's
      child-env scrub drops home-rooted PATH entries, so a bare
      ``codeql`` argv[0] from a home install resolves in the caller
      environment but NOT inside the sandbox — setup refuses and the
      caller degrades (the query_runner's ``_sandbox_tool_paths``
      precedent).

    ``sandbox_run`` pins the spawn callable: a caller whose adapter
    will fire on a thread that outlives it (the whole-run warm-up)
    resolves ``core.sandbox.run`` in its own context and passes it
    here, so a process-wide patch of that seam installed later
    cannot steer the spawn. Omitted, the adapter keeps call-time
    resolution — right for same-thread callers, where the live
    surface IS the caller's context."""
    pack_roots = {_codeql_pack_root(Path(q)) for q in query_paths}
    readable = {str(r) for r in pack_roots}
    for pr in pack_roots:
        ws = _codeql_workspace_root(pr)
        if ws is not None:
            readable.add(str(ws))
    codeql_home = Path.home() / ".codeql"
    if codeql_home.is_dir():
        readable.add(str(codeql_home))
    readable_list = sorted(readable)
    writable = [str(database_dir)]

    def _runner(cmd: list[str], **kwargs: Any):
        run_fn = sandbox_run
        if run_fn is None:
            from core.sandbox import run as run_fn

        # The sandbox applies get_safe_env() itself; forwarding
        # analyze()'s env would fight its sanitisation.
        kwargs.pop("env", None)
        assert run_fn is not None
        return run_fn(
            cmd, block_network=True, caller_label=caller_label,
            tool_paths=tool_paths,
            output=str(scratch_dir),
            restrict_reads=True,
            readable_paths=readable_list,
            writable_paths=writable,
            **kwargs,
        )

    return _runner


def warm_codeql_memo(
    database_path: str,
    query_paths: list[str],
    memo: BoundedMemo[list[dict[str, Any]]] | None = None,
    *,
    timeout_seconds: int = 600,
    sandbox_run: Callable[..., Any] | None = None,
) -> dict[str, int] | None:
    """One whole-run ``database analyze`` pre-filling the per-query memo.

    ``analyze()`` accepts a query list but the sweep path only ever
    passes one — N dispatchable queries therefore pay N CLI/JVM boots
    over the run. This runs them all in ONE invocation up front and
    splits the combined SARIF per rule into the exact per-(db, query)
    memo entries :func:`run_codeql_sweep` looks up, so mid-loop
    dispatches hit instead of re-analyzing.

    Safety rules (a wrong pre-filled entry would serve a wrong verdict):

    * Keys are built by the same :func:`_codeql_memo_key` constructor
      the lookup side uses; stamps are taken BEFORE the analyze so a
      database rewritten mid-warm-up produces a dead key (lookup miss →
      fresh compute), never a stale serve.
    * Queries whose ``@id`` cannot be parsed (or that share an ``@id``
      with another query — ambiguous attribution) are dropped from the
      warm-up entirely.
    * Results whose rule ID matches no included query ("orphans") make
      every EMPTY slice untrustworthy — the orphan could belong to the
      query whose slice would read as a clean refutation — so orphans
      suppress empty-slice pre-fill; matched slices stay safe to store.
    * Pre-fill goes through ``memo.get_or_compute``, so a mid-loop
      dispatch that already computed (or is computing) a key wins and
      the warm-up's slice is discarded — never a double-store.

    Returns ``{"queries": n, "prefilled": k, "orphan_rules": m}`` or
    None when nothing could be warmed. Best-effort by contract: the
    caller runs this on a background thread and every failure must
    degrade to the pre-existing per-query path.

    ``sandbox_run`` is the launcher's submit-time pin of
    ``core.sandbox.run``, threaded to the sandboxed runner so the
    background thread's spawns cannot be steered by a later
    process-wide patch of that seam (see
    :func:`_sandboxed_codeql_runner`); omitted, the runner keeps
    call-time resolution.
    """
    from core.dataflow.codeql_augmented_run import analyze

    db = Path(database_path)
    entries: list[tuple[Path, tuple, str]] = []  # (qpath, key, rule_id)
    ids_seen: dict[str, int] = {}
    for raw in query_paths:
        qpath = Path(raw)
        if not qpath.is_file():
            continue
        key = _codeql_memo_key(db, qpath)
        rule_id = _codeql_query_id(qpath)
        if key is None or rule_id is None:
            continue
        ids_seen[rule_id] = ids_seen.get(rule_id, 0) + 1
        entries.append((qpath, key, rule_id))
    entries = [e for e in entries if ids_seen[e[2]] == 1]
    if not entries:
        return None

    _memo = memo if memo is not None else _codeql_memo
    if all(
        _memo.peek(key, touch=False)[1] for _q, key, _rid in entries
    ):
        # Every menu slice is already memoized (resumed segment,
        # second warm-up call) — a whole-DB analyze would buy nothing.
        return {
            "queries": len(entries), "prefilled": 0, "orphan_rules": 0,
            "skipped_memoized": True,
        }

    # Absolute CLI path, resolved in the CALLER environment: inside
    # the sandbox the scrubbed child env has no home-rooted PATH
    # entries, so a bare "codeql" from the standard home install is
    # unresolvable there and sandbox setup refuses. Loud degrade — a
    # debug-level no-op left the warm-up permanently vacuous on such
    # hosts with nothing an operator would ever see.
    import shutil

    _cli = shutil.which("codeql")
    if not _cli:
        logger.warning(
            "codeql warm-up: codeql CLI not found on PATH — warm-up "
            "skipped (per-query dispatches degrade the same way)",
        )
        return None
    codeql_cli = os.path.realpath(_cli)

    import tempfile

    with tempfile.TemporaryDirectory(prefix="codeql-warmup-") as tmp:
        sarif_out = Path(tmp) / "warmup.sarif"
        # Per-DB analyze mutex: codeql's IMB disk cache lock is
        # exclusive — see _codeql_db_lock_for. A sweep miss arriving
        # while this holds the DB waits there instead of dying on the
        # lock, then re-peeks the memo this call is about to fill.
        with _codeql_db_lock_for(db):
            try:
                result = analyze(
                    db,
                    [str(q) for q, _key, _rid in entries],
                    sarif_out,
                    codeql_bin=codeql_cli,
                    timeout_seconds=timeout_seconds,
                    runner=_sandboxed_codeql_runner(
                        [str(Path(codeql_cli).parent)],
                        database_dir=db,
                        query_paths=[str(q) for q, _key, _rid in entries],
                        scratch_dir=Path(tmp),
                        sandbox_run=sandbox_run,
                    ),
                    extra_args=_codeql_cache_args(db),
                )
            except (Exception, _SandboxSetupError) as exc:  # noqa: BLE001
                # Best-effort by contract (the caller runs this on a
                # background thread and debug-swallows), so a sandbox
                # setup refusal MAY be absorbed here — the warm-up
                # produces no verdict, and the per-hypothesis
                # dispatches hit the same refusal fail-closed. What
                # it must not be is silent: warn once with the cause.
                _warn_codeql_warmup_failed(
                    f"{type(exc).__name__}: {exc}",
                )
                return None
        from core.sarif.parser import load_sarif
        sarif = load_sarif(result.sarif_path)
    if sarif is None:
        return None
    runs = sarif.get("runs") or [{}]
    if len(runs) > 1:
        # A multi-run SARIF has results outside runs[0]; slicing only
        # the first run would pre-fill missing-result slices as clean
        # refutations. Never observed from `database analyze`; refuse
        # rather than guess.
        logger.debug(
            "codeql warm-up: SARIF carries %d runs — refusing to "
            "pre-fill from a shape the splitter cannot attribute",
            len(runs),
        )
        return None
    all_results = runs[0].get("results") or []

    known_ids = {rid for _q, _key, rid in entries}
    by_rule: dict[str, list[dict[str, Any]]] = {}
    orphan_rules: set[str] = set()
    for r in all_results:
        rid = r.get("ruleId") or ""
        if rid in known_ids:
            by_rule.setdefault(rid, []).append(r)
        else:
            orphan_rules.add(rid or "<missing ruleId>")

    prefilled = 0
    for _qpath, key, rule_id in entries:
        slice_ = by_rule.get(rule_id)
        if slice_ is None:
            if orphan_rules:
                continue
            slice_ = []
        _value, was_cached = _memo.get_or_compute(key, lambda s=slice_: s)  # type: ignore[misc]
        if not was_cached:
            prefilled += 1

    if orphan_rules:
        logger.debug(
            "codeql warm-up: %d unattributable rule id(s) — empty "
            "slices not pre-filled: %s",
            len(orphan_rules), sorted(orphan_rules),
        )
    return {
        "queries": len(entries),
        "prefilled": prefilled,
        "orphan_rules": len(orphan_rules),
    }


def run_consistency_check(
    *,
    target_path: Path,
    function_name: str,
    cocci_rule: str,
    domain_vocab: Any = None,
    tree_languages: frozenset[str] | None = None,
) -> SweepResult:
    """Run a Coccinelle consistency check across the entire target.

    The design pattern: "9/10 callers check return, find the 10th."
    Runs a parametric Coccinelle rule with -D func=<function_name>
    against the full target tree to find callers that violate a
    consistency pattern (e.g. unchecked return value).

    Unlike run_coccinelle_sweep (single file), this scans the whole
    codebase — it's the Mode 2 (checker synthesis) pattern applied
    to inconsistency detection.

    Args:
        target_path: Root of the target codebase.
        function_name: Function whose callers to check.
        cocci_rule: Path to the .cocci rule file. Must accept
            -D func=<name> for parametric matching.
        domain_vocab: DomainVocabulary used to render vocabulary
            placeholders in the rule to a tempfile before running;
            when None the rule file is run as-is.
        tree_languages: Canonical languages present in the target
            tree (the inventory's language mix). The result is
            tree-scoped — its file_path is the "<codebase>" sentinel
            — so its refutation license is "the corpus contains
            something spatch can parse": zero C-family languages
            yields ``outcome="skipped"``; None (no inventory to
            answer from) keeps historic behavior by tier policy.

    Returns:
        SweepResult with matches being the inconsistent call sites.
    """
    if not _is_valid_identifier(function_name):
        return SweepResult(
            tool="coccinelle_consistency",
            file_path="<codebase>",
            function_name=function_name,
            outcome="error",
            errors=[f"invalid function name for -D define: {function_name!r}"],
        )

    # Tree-scoped substrate license: this licenses only THIS
    # "<codebase>" result — the dispatching chain leg's pre-dispatch
    # gate keeps the file-scoped predicate on the subject file, so a
    # stray C file elsewhere never licenses a whole-tree refutation
    # against a non-C hypothesis (conjunct, not replacement).
    cov = substrate_covers(
        "coccinelle_consistency", tree_languages=tree_languages,
    )
    if cov.covered is False:
        return SweepResult(
            tool="coccinelle_consistency",
            file_path="<codebase>",
            function_name=function_name,
            outcome="skipped",
            rule_id=cocci_rule,
            details={"reason": cov.reason, "substrate": cov.as_receipt()},
        )

    try:
        from packages.coccinelle.runner import is_available, run_rule

        if not is_available():
            return SweepResult(
                tool="coccinelle_consistency",
                file_path="<codebase>",
                function_name=function_name,
                outcome="error",
                errors=["coccinelle (spatch) not installed"],
            )

        effective_rule = cocci_rule
        _rendered_tmp = None
        if domain_vocab is not None:
            # Rendering reads the rule file and writes a tempfile: IO
            # and text-decode errors are the legitimate failure set.
            with contextlib.suppress(OSError, ValueError):
                from engine.coccinelle.vocab_renderer import render as _render_cocci
                _rendered_tmp = _render_cocci(Path(cocci_rule), domain_vocab)
                if _rendered_tmp is not None:
                    effective_rule = str(_rendered_tmp)

        try:
            result = run_rule(
                Path(target_path),
                Path(effective_rule),
                defines={"func": function_name},
                timeout=300,
                # In-repo engine/coccinelle rules via cwe_dispatch
                # (code trust) — @script:python blocks are trusted.
                allow_scripting=True,
            )
        finally:
            if _rendered_tmp is not None:
                _rendered_tmp.unlink(missing_ok=True)

        # Same policy as run_coccinelle_sweep: a failed / timed-out
        # spatch run (returncode=-1 from the runner) is an error, not a
        # refutation — no-match means nothing when the tool never ran.
        spatch_errors = list(getattr(result, "errors", []) or [])
        returncode = getattr(result, "returncode", 0)
        kept = getattr(result, "usable_despite_cut", False) is True
        if (returncode != 0 or spatch_errors) and not kept:
            return SweepResult(
                tool="coccinelle_consistency",
                file_path="<codebase>",
                function_name=function_name,
                outcome="error",
                errors=spatch_errors
                or [f"spatch exited with code {returncode}"],
                rule_id=cocci_rule,
            )

        matches = []
        for match in result.matches:
            if hasattr(match, "to_dict"):
                matches.append(match.to_dict())
            else:
                matches.append({"raw": str(match)})

        confirm_only = is_confirm_only_coccinelle_rule(cocci_rule)
        details: dict[str, Any] | None = None
        if confirm_only:
            details = {"confirm_only": True}
            if not matches:
                details["reason"] = "curated confirm-only rule: no match does not refute the hypothesis"
        outcome = "confirmed" if matches else ("inconclusive" if confirm_only else "refuted")
        return license_refutation(
            SweepResult(
                tool="coccinelle_consistency",
                file_path="<codebase>",
                function_name=function_name,
                outcome=outcome,
                matches=matches,
                errors=spatch_errors,
                rule_id=cocci_rule,
                details=details,
            ),
            cov,
        )
    except ImportError:
        return SweepResult(
            tool="coccinelle_consistency",
            file_path="<codebase>",
            function_name=function_name,
            outcome="error",
            errors=["coccinelle package not available"],
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="coccinelle_consistency",
            file_path="<codebase>",
            function_name=function_name,
            outcome="error",
            errors=[str(exc)],
        )


# ── Joern CPG sweep ─────────────────────────────────────────────────


def run_joern_sweep(
    *,
    target_path: Path,
    file_path: str,
    function_name: str,
    source_param: str,
    sink_call: str,
    cpg=None,
    timeout: int = 300,
) -> SweepResult:
    """Run a Joern taint query for a specific function.

    If cpg is provided, reuses it. If not, returns an error (CPG
    should be built once per run via run_joern_pre_sweep).
    """
    escape = _check_path_containment(target_path, file_path, "joern")
    if escape:
        return escape

    if not _is_valid_identifier(function_name):
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"invalid function name: {function_name!r}"],
        )

    if not _is_valid_qualified(source_param):
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"invalid source_param: {source_param!r}"],
        )

    if not _is_valid_qualified(sink_call):
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=[f"invalid sink_call: {sink_call!r}"],
        )

    try:
        from packages.joern.runner import run_taint_query_result
    except ImportError:
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=["joern package not available"],
        )

    if cpg is None:
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=["no CPG provided (build via run_joern_pre_sweep)"],
        )

    # Use per-language max_call_depth_targeted instead of the
    # hardcoded default (2) -- deeper languages like C need depth 3.
    try:
        from packages.joern.lang_config import detect_language, profile_for
        _lang = detect_language(file_path)
        _depth = profile_for(_lang).max_call_depth_targeted
    except Exception:  # noqa: BLE001
        _depth = 2

    result = run_taint_query_result(
        cpg,
        function_name,
        sink_call,
        source_param=source_param,
        timeout=timeout,
        max_call_depth=_depth,
    )

    if result.flows:
        matches = [f.to_dict() for f in result.flows]
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="confirmed",
            matches=matches,
            rule_id=f"joern:taint:{function_name}->{sink_call}",
        )

    # No flows AND errors = the query failed (timeout, server crash,
    # validation reject) — the tool never analysed the code, so this
    # is an error, never a refutation (same failure-vs-refutation doctrine, mirrored
    # from the semgrep/coccinelle paths).
    if result.errors:
        return SweepResult(
            tool="joern",
            file_path=file_path,
            function_name=function_name,
            outcome="error",
            errors=list(result.errors),
            rule_id=f"joern:taint:{function_name}->{sink_call}",
        )

    return SweepResult(
        tool="joern",
        file_path=file_path,
        function_name=function_name,
        outcome="refuted",
        rule_id=f"joern:taint:{function_name}->{sink_call}",
    )


# Interruption-class pre-sweep errors: the query did not fail on its
# own merits — the shared single-threaded server was restarted (stuck
# query recovery, possibly triggered by ANOTHER worker's query), died,
# or the transport was cut. These are re-queueable once the server is
# back; script/compile errors are not.
_PRE_SWEEP_INTERRUPTION_MARKERS = (
    "restarting",            # _RESTARTING_ERROR fail-fast
    "server process exited",
    "timed out",             # sync post timeout (restart already fired)
    "timeout (async poll)",  # async poll timeout (restart already fired)
    "cancelled",
    "connection failed",
    "connection refused",
    "server did not respond",
    "no cpg loaded",         # restart gap / failed reload
)

#: Bounded re-queue attempts for an interrupted pre-sweep window.
_PRE_SWEEP_MAX_REQUEUES = 2

# The bulk pre-sweep window runs the full standard-sink catalog's
# whole-CPG dataflow solves in ONE submission, so its runtime scales
# with graph size while the configured query timeout is sized for a
# single query. Scale the window's budget by the serialized CPG size
# (the only mechanical size signal available client-side) through the
# central tuning derivation. Too small a budget and the window
# straddles the boundary on big CPGs — each straddle fires a server
# restart plus a multi-minute CPG re-import that the re-queue
# machinery then has to wait out, and the run's taint evidence is
# lost outright when the re-queues run out (a fixed 4x multiple of
# the per-query timeout still starved a kernel-scale graph). Too
# large (hence the derivation's hard cap) and one genuinely wedged
# window holds the single-threaded REPL — and every review worker's
# query behind it — for a large slice of the run.

# Below this remaining-wall-budget floor a pre-sweep window (or a
# re-queue of one) is not worth starting: the window would be clamped
# so hard it can only time out, and the timeout then fires a server
# restart the rest of the run pays for.
_PRE_SWEEP_MIN_WINDOW_S = 30


def _presweep_bulk_timeout_s(
    query_timeout: int, cpg_bytes: int | None,
) -> int:
    """Budget for the bulk pre-sweep window, scaled by CPG size.

    Delegates to :func:`core.tuning.derive_joern_presweep_timeout_s`:
    floor = the configured per-query timeout (small/unknown CPGs and
    an operator-raised budget keep the configured value), linear in
    the serialized CPG size, hard absolute cap. Non-positive timeouts
    pass through unchanged (degenerate/test paths).
    """
    from core.tuning import derive_joern_presweep_timeout_s
    return derive_joern_presweep_timeout_s(query_timeout, cpg_bytes)


def _presweep_error_reason(errors: list | None) -> str:
    """Machine-readable WHY for an errored, non-interrupted sweep.

    A fatal-with-zero-flows status must name what died: a window
    killed by the query budget reads ``query_timeout`` (remedy:
    joern_query_timeout_s / the CPG-size derivation), anything else
    reads ``query_error``.
    """
    for err in errors or []:
        if "timed out" in str(err).lower():
            return "query_timeout"
    return "query_error"
#: How long to wait for the restarted server before each re-queue.
#: Covers a JVM boot + CPG reload (~1-2 min on big targets).
_PRE_SWEEP_RECOVERY_WAIT_S = 300
_PRE_SWEEP_RECOVERY_POLL_S = 5


def _presweep_interrupted(errors: list[str] | None) -> bool:
    """True when the pre-sweep result carries an interruption-class
    error (re-queueable) rather than a query/script failure."""
    for err in errors or []:
        low = str(err).lower()
        if any(marker in low for marker in _PRE_SWEEP_INTERRUPTION_MARKERS):
            return True
    return False


def _wait_for_presweep_server(
    server,
    *,
    deadline_s: float,
    poll_s: float,
    on_progress: Callable | None = None,
) -> bool:
    """Wait for a restarting/dead Joern server to come back with a CPG.

    Feeds ``on_progress`` each poll so the orchestrator's stall
    detector sees activity while the re-queue is pending. Returns True
    when the server is alive with a loaded CPG, False on deadline.
    """
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        try:
            if not getattr(server, "restarting", False):
                alive = True
                ensure = getattr(server, "ensure_alive", None)
                if callable(ensure):
                    alive = bool(ensure())
                if alive and getattr(server, "_cpg_loaded", False):
                    return True
        except Exception:  # noqa: BLE001 — probe must not kill the sweep thread
            logger.debug("pre-sweep recovery probe failed", exc_info=True)
        if on_progress:
            waited = int(time.monotonic() - start)
            on_progress(
                f"Joern pre-sweep interrupted — waiting for server "
                f"recovery to re-queue ({waited}s)"
            )
        time.sleep(poll_s)
    return False


def run_joern_pre_sweep(
    target_path: Path,
    _checklist: dict,
    cache_dir: Path | None = None,
    on_progress: Callable | None = None,
    stall_timeout: int = 600,
    query_timeout: int = 300,
    heap_mb: int | None = None,
    heap_is_derived: bool = False,
    server=None,
    status_out: dict | None = None,
    exclude_dirs: tuple[str, ...] = (),
    scope_exclude_dirs: tuple[str, ...] = (),
    abort_check: Callable[[], bool] | None = None,
    deadline_monotonic: float | None = None,
) -> dict[str, list]:
    """Run standard taint queries before the LLM loop.

    Builds the CPG once and runs the standard_sinks.sc query.
    Returns per-function flows keyed by "file:function".
    When cache_dir is set, reuses a cached CPG if fresh.
    When server is provided, uses the already-running JoernServer.
    ``exclude_dirs`` are caller-declared exclusion roots (a run's
    output dir inside the target) forwarded to the CPG build so run
    artifacts stay out of both the content key and the graph.
    ``scope_exclude_dirs`` (the run's scope complement) additionally
    keys the CPG cache slot — see
    :func:`packages.joern.runner.build_cpg_cached`. Server mode
    ignores both: the server's already-imported CPG carries its own
    exclusion contract.
    ``abort_check`` is polled at step boundaries (before the CPG
    build, before each query, on re-queue): True aborts with ``{}`` —
    the consumer has discarded the result.

    Server mode shares the single-threaded REPL with the review loop's
    verification queries: a stuck query ANYWHERE restarts the server,
    which interrupts an in-flight pre-sweep window. Interruption-class
    failures are re-queued (bounded) against the restarted server
    instead of dropped; ``status_out`` (when provided) records
    ``interrupted`` / ``requeued`` / ``recovered`` / ``errors`` so the
    run summary and critique can surface what happened.

    Returns {} when joern is unavailable.
    """
    try:
        from packages.joern.prereqs import is_available
        from packages.joern.runner import (
            build_cpg,
            build_cpg_cached,
            cleanup_cpg,
            run_query,
        )
    except ImportError:
        logger.debug("joern package not importable; skipping pre-sweep")
        return {}

    if server is None and not is_available():
        logger.debug("joern not available on PATH; skipping pre-sweep")
        return {}

    def _aborted(step: str) -> bool:
        # Consumer-discard signal (empty-gaps run): stop at the next
        # step boundary instead of paying the CPG build / query for a
        # result nobody will read.
        if abort_check is not None and abort_check():
            logger.debug("joern pre-sweep aborted before %s", step)
            return True
        return False

    if _aborted("script checks"):
        return {}

    target_path = Path(target_path)
    if not target_path.is_dir():
        return {}

    queries_dir = Path(__file__).resolve().parents[2] / "packages" / "joern" / "queries"
    tiered_script = queries_dir / "tiered_taint.sc"
    if not tiered_script.exists():
        logger.warning("tiered_taint.sc not found at %s", tiered_script)
        return {}

    from packages.joern.lang_config import detect_language, profile_for
    lang_profile = profile_for(detect_language(str(target_path)))

    if server is not None:
        if _aborted("server taint query"):
            return {}
        cpg_bytes: int | None = None
        _size_fn = getattr(server, "cpg_size_bytes", None)
        if callable(_size_fn):
            try:
                cpg_bytes = _size_fn()
            except Exception:  # noqa: BLE001 — size is advisory only
                cpg_bytes = None
        bulk_timeout = _presweep_bulk_timeout_s(query_timeout, cpg_bytes)
        if bulk_timeout != query_timeout:
            logger.info(
                "joern pre-sweep window budget scaled to %ds "
                "(CPG %.0f MB; per-query default %ds)",
                bulk_timeout, (cpg_bytes or 0) / (1024 * 1024),
                query_timeout,
            )

        # Composed worst case (initial window + bounded re-queues +
        # recovery waits) must never overrun the run's wall budget:
        # clamp every wait leg to the remaining time, and refuse to
        # start a window the clamp would doom to a timeout (a timed-
        # out window fires a server restart the rest of the run pays
        # for).
        def _remaining_s() -> float | None:
            if deadline_monotonic is None:
                return None
            return deadline_monotonic - time.monotonic()

        _rem = _remaining_s()
        if _rem is not None:
            if _rem < _PRE_SWEEP_MIN_WINDOW_S:
                logger.warning(
                    "joern pre-sweep skipped — remaining run budget "
                    "(%.0fs) below the minimum window (%ds)",
                    max(_rem, 0.0), _PRE_SWEEP_MIN_WINDOW_S,
                )
                return {}
            bulk_timeout = min(bulk_timeout, int(_rem))

        def _submit_sweep(timeout: int):
            return server.run_tiered_sweep(
                timeout=timeout,
                lang_profile=lang_profile,
                cancel_check=abort_check,
            )

        result = _submit_sweep(bulk_timeout)
        requeued = 0
        interrupted = 1 if _presweep_interrupted(result.errors) else 0
        # Scale-aware re-queue budget: a timeout-class interruption
        # proved the window's wall insufficient, so its re-queue must
        # never re-buy the identical wall (doubled, capped at the
        # derivation ceiling — beyond it the re-queue is abandoned
        # with an honest status instead of parking the REPL for
        # another ceiling-length window). Externally interrupted
        # windows (server restarted under someone else's query) keep
        # their budget: the wall said nothing about THIS window.
        window_budget = bulk_timeout
        try:
            from core.tuning import derived_max_joern_presweep_timeout_s
            window_cap: int | None = (
                derived_max_joern_presweep_timeout_s(query_timeout)
            )
        except Exception:  # noqa: BLE001 — sizing must not cost the sweep
            logger.debug("pre-sweep re-queue cap unavailable",
                         exc_info=True)
            window_cap = None
        while (
            _presweep_interrupted(result.errors)
            and requeued < _PRE_SWEEP_MAX_REQUEUES
            and not _aborted("pre-sweep re-queue")
        ):
            logger.warning(
                "joern pre-sweep window interrupted (%s) — re-queueing "
                "against the restarted server (attempt %d/%d)",
                "; ".join(str(e) for e in result.errors)[:300],
                requeued + 1, _PRE_SWEEP_MAX_REQUEUES,
            )
            if _presweep_error_reason(result.errors) == "query_timeout":
                if window_cap is not None and window_budget >= window_cap:
                    logger.warning(
                        "joern pre-sweep window timed out at the "
                        "derived ceiling (%ds) — no larger re-queue "
                        "budget exists, abandoning; raise "
                        "joern_query_timeout_s to exceed the ceiling",
                        window_budget,
                    )
                    break
                window_budget = window_budget * 2
                if window_cap is not None:
                    window_budget = min(window_budget, window_cap)
                logger.info(
                    "joern pre-sweep re-queue window raised to %ds "
                    "(the timed-out wall is proven insufficient)",
                    window_budget,
                )
            _rem = _remaining_s()
            _recovery_wait: float = _PRE_SWEEP_RECOVERY_WAIT_S
            if _rem is not None:
                if _rem < _PRE_SWEEP_MIN_WINDOW_S:
                    logger.warning(
                        "joern pre-sweep re-queue abandoned — "
                        "remaining run budget (%.0fs) below the "
                        "minimum window", max(_rem, 0.0),
                    )
                    break
                _recovery_wait = min(_recovery_wait, _rem)
            if not _wait_for_presweep_server(
                server,
                deadline_s=_recovery_wait,
                poll_s=_PRE_SWEEP_RECOVERY_POLL_S,
                on_progress=on_progress,
            ):
                logger.warning(
                    "joern pre-sweep re-queue abandoned — server did "
                    "not recover within %.0fs", _recovery_wait,
                )
                break
            requeued += 1
            _rem = _remaining_s()
            _window = window_budget
            if _rem is not None:
                if _rem < _PRE_SWEEP_MIN_WINDOW_S:
                    logger.warning(
                        "joern pre-sweep re-queue abandoned — "
                        "remaining run budget (%.0fs) below the "
                        "minimum window", max(_rem, 0.0),
                    )
                    break
                _window = min(_window, int(_rem))
            result = _submit_sweep(_window)
            if _presweep_interrupted(result.errors):
                interrupted += 1

        recovered = interrupted > 0 and not _presweep_interrupted(
            result.errors,
        )
        if status_out is not None:
            status_out["interrupted"] = interrupted
            status_out["requeued"] = requeued
            status_out["recovered"] = recovered
            status_out["errors"] = [str(e) for e in (result.errors or [])]
            # Failure honesty (ADDITIVE fields — readers tolerate
            # absence and presence): the window budget the LAST
            # attempt ran with and the size it was derived from, plus
            # a machine-readable WHY when the sweep ends degraded.
            status_out["query_timeout_s"] = window_budget
            status_out["cpg_bytes"] = cpg_bytes
            if result.errors:
                # Timeout outranks the generic interruption class: it
                # names the binding ceiling (the window's own wall),
                # where window_interrupted means the server restarted
                # underneath the window for someone else's reasons.
                reason_val = _presweep_error_reason(result.errors)
                if (reason_val != "query_timeout"
                        and _presweep_interrupted(result.errors)):
                    reason_val = "window_interrupted"
                status_out["reason"] = reason_val
        if result.errors:
            if _presweep_interrupted(result.errors):
                logger.warning(
                    "joern pre-sweep window LOST after %d re-queue "
                    "attempt(s): %s — taint flows for this run are "
                    "incomplete", requeued, result.errors,
                )
            else:
                logger.warning("joern pre-sweep errors: %s", result.errors)
        elif recovered:
            logger.info(
                "joern pre-sweep recovered after %d re-queue attempt(s)",
                requeued,
            )

        if (result.errors and not result.flows
                and not _presweep_interrupted(result.errors)
                and _presweep_error_reason(result.errors) == "query_error"
                and not _aborted("per-sink fallback")):
            logger.info(
                "joern tiered sweep crashed — falling back to per-sink "
                "queries (%d sinks)", len(lang_profile.sinks),
            )
            current_heap = getattr(server, "_heap_mb", None)
            if current_heap:
                try:
                    from core.tuning import derived_max_joern_heap_mb
                    max_heap = derived_max_joern_heap_mb()
                except Exception:  # noqa: BLE001
                    max_heap = None
                if max_heap and current_heap < max_heap:
                    logger.info(
                        "joern heap at %d MB (ceiling %d MB) — if per-"
                        "sink fallback also fails, '/tune max' raises "
                        "the heap",
                        current_heap, max_heap,
                    )
                else:
                    logger.info(
                        "joern heap at %d MB (already at ceiling)",
                        current_heap,
                    )
            from dataclasses import replace as _replace
            per_sink_flows: list = []
            per_sink_errors: list[str] = []
            per_sink_timeout = max(
                60, bulk_timeout // max(len(lang_profile.sinks), 1),
            )
            for sink_name in lang_profile.sinks:
                if _aborted("per-sink:" + sink_name):
                    break
                _rem = _remaining_s()
                if _rem is not None and _rem < _PRE_SWEEP_MIN_WINDOW_S:
                    break
                single_timeout = per_sink_timeout
                if _rem is not None:
                    single_timeout = min(single_timeout, int(_rem))
                single_profile = _replace(
                    lang_profile, sinks=(sink_name,),
                )
                sink_result = server.run_tiered_sweep(
                    timeout=single_timeout,
                    lang_profile=single_profile,
                )
                if sink_result.flows:
                    per_sink_flows.extend(sink_result.flows)
                if sink_result.errors:
                    per_sink_errors.append(
                        f"{sink_name}: "
                        f"{sink_result.errors[0][:80]}"
                    )
                    logger.debug(
                        "per-sink query for %s: %s",
                        sink_name, sink_result.errors,
                    )
            if per_sink_flows:
                from packages.joern.models import JoernResult as _JR
                result = _JR(
                    query="per-sink-fallback",
                    flows=per_sink_flows,
                    errors=[],
                )
                logger.info(
                    "per-sink fallback recovered %d flows from %d sinks",
                    len(per_sink_flows), len(lang_profile.sinks),
                )
                if status_out is not None:
                    status_out["errors"] = []
                    status_out.pop("reason", None)
            elif per_sink_errors:
                logger.warning(
                    "per-sink fallback: all sinks failed (%d errors)",
                    len(per_sink_errors),
                )

        flows_by_key: dict[str, list] = {}  # type: ignore[no-redef]
        for flow in result.flows:
            if flow.steps:
                step_file = flow.steps[0].file
                if _safe_join(target_path, step_file) is None:
                    logger.debug("joern flow step has unsafe path: %s", step_file)
                    continue
                key = f"{step_file}:{flow.source_method}"
                flows_by_key.setdefault(key, []).append(flow)
        if status_out is not None:
            # The taint query ran through to a flow set — distinguishes
            # a genuinely empty sweep (cacheable) from the early-return
            # skip cases above (joern missing, no script), which leave
            # status_out untouched. Residual errors (a lost window, a
            # query failure) block the marker: an errored sweep's
            # zero/partial flows must never read as a genuinely empty
            # ("not tainted") result.
            status_out["completed"] = not result.errors
        return flows_by_key

    build_kwargs: dict[str, Any] = {
        "timeout": stall_timeout, "on_progress": on_progress,
    }
    if heap_mb is not None:
        build_kwargs["heap_mb"] = heap_mb
        build_kwargs["heap_is_derived"] = heap_is_derived
    if exclude_dirs:
        build_kwargs["exclude_dirs"] = exclude_dirs
    # Pin the joern-parse frontend to the detected dominant language
    # (curated per-profile joern_parse_language) instead of trusting
    # parse-side guessing on mixed-language repos.
    from packages.joern.lang_config import parse_languages_for
    parse_langs = parse_languages_for(str(target_path))
    if parse_langs:
        build_kwargs["languages"] = parse_langs

    if _aborted("CPG build"):
        return {}
    if cache_dir is not None:
        if scope_exclude_dirs:
            build_kwargs["scope_exclude_dirs"] = scope_exclude_dirs
        cpg = build_cpg_cached(target_path, cache_dir, **build_kwargs)
    else:
        if scope_exclude_dirs:
            # No cache slot to key on the uncached path — the scope
            # complement still shapes the graph (analysis parity).
            build_kwargs["exclude_dirs"] = tuple(
                build_kwargs.get("exclude_dirs", ())
            ) + tuple(scope_exclude_dirs)
        cpg = build_cpg(target_path, **build_kwargs)
    if not cpg.exists() or getattr(cpg, "build_failed", False):
        logger.warning("CPG build produced no output")
        if status_out is not None:
            # Nothing was swept: say so, or the report reads "no flows".
            status_out["errors"] = ["Joern built no usable graph of the target"]
            status_out["errors_fatal"] = True
            status_out["reason"] = "cpg_build_failed"
        return {}

    try:
        if _aborted("taint query"):
            return {}
        cpg_bytes: int | None = None  # type: ignore[no-redef]
        try:
            cpg_bytes = cpg.path.stat().st_size
        except OSError:
            cpg_bytes = None
        # This subprocess path's single wall covers importCpg PLUS the
        # taint solve (the query wrapper script loads the CPG itself),
        # so the derivation includes the import slope and widens its
        # cap accordingly — a static per-query budget starved a
        # kernel-scale graph before the solve even started. Floor: the
        # configured per-query timeout; unknown size keeps the floor.
        local_timeout = query_timeout
        try:
            from core.tuning import derive_joern_presweep_timeout_s
            local_timeout = derive_joern_presweep_timeout_s(
                query_timeout, cpg_bytes, include_import=True,
            )
        except Exception:  # noqa: BLE001 — sizing must not cost the sweep
            logger.debug("pre-sweep budget derivation failed",
                         exc_info=True)
        if local_timeout != query_timeout:
            logger.info(
                "joern pre-sweep window budget scaled to %ds "
                "(CPG %.0f MB incl. import; per-query default %ds)",
                local_timeout, (cpg_bytes or 0) / (1024 * 1024),
                query_timeout,
            )
        from packages.joern.escaping import escape_scala_string
        sink_items = ", ".join(
            f'"{escape_scala_string(s)}"' for s in lang_profile.sinks
        )
        tiered_subst = {
            "__DANGEROUS_SINKS__": f"List({sink_items})",
            "__EFFECTIVE_DEPTH__": str(lang_profile.max_call_depth),
            "__MAX_ARGS__": str(lang_profile.max_args_to_allow),
            "__MAX_OUTPUT_ARGS__": str(lang_profile.max_output_args_expansion),
            "__SEMANTICS_DECL__\n": "",
            "__CTX_SEMANTICS__": "",
        }
        result = run_query(
            cpg, str(tiered_script), timeout=local_timeout,
            substitutions=tiered_subst,
        )
        if result.errors:
            logger.warning(
                "joern pre-sweep errors: %s — flow set is incomplete; "
                "this sweep will not read as completed (missing flows "
                "mean 'not swept', not 'no flows')", result.errors,
            )
        if status_out is not None:
            status_out["errors"] = [str(e) for e in (result.errors or [])]
            # Failure honesty (ADDITIVE fields): the window that
            # actually ran and the size it was derived from, plus a
            # machine-readable WHY on a degraded end — errors_fatal
            # beside zero flows previously recorded no reason at all.
            status_out["query_timeout_s"] = local_timeout
            status_out["cpg_bytes"] = cpg_bytes
            if result.errors:
                status_out["errors_fatal"] = True
                status_out["reason"] = _presweep_error_reason(
                    result.errors)

        flows_by_key: dict[str, list] = {}  # type: ignore[no-redef]
        for flow in result.flows:
            if flow.steps:
                step_file = flow.steps[0].file
                if _safe_join(target_path, step_file) is None:
                    logger.debug("joern flow step has unsafe path: %s", step_file)
                    continue
                key = f"{step_file}:{flow.source_method}"
                flows_by_key.setdefault(key, []).append(flow)

        if status_out is not None:
            # completed marks a query that ran through cleanly. An
            # errored query's zero/partial flows must stay
            # distinguishable from a genuinely empty sweep — "no
            # flows" from a degraded run means "not swept", never
            # "not tainted" — so errors block the completed marker
            # (the flow-cache gate treats not-completed as
            # uncacheable).
            status_out["completed"] = not result.errors
        return flows_by_key
    finally:
        cleanup_cpg(cpg)


# Patterns must contain NO ``//``-comment lines: semgrep strips
# comments from patterns before matching, so a comment-bearing
# pattern silently degenerates to just its code lines (the old
# ``// ERROR: …`` annotation lines turned every entry into a bare
# presence matcher while READING like a constraint). These shapes are
# presence-level BY CONSTRUCTION. The chain carries presence_only
# so their evidence limit does not depend on a negative-control
# fixture existing for the keyword/language. Matches stay available
# to the reviewer, but never stamp promotion-grade evidence.
_MECHANICAL_CHECK_PATTERNS: dict[str, str] = {
    "unchecked return": "$X = $FUNC(...);",
    "missing null check": "$X = $FUNC(...);",
    "missing bounds check": "$BUF[$IDX]",
    "format string": "printf($FMT, ...);",
}


def mechanical_check_to_semgrep_keyed(check: str) -> tuple[str, str] | None:
    """Map a mechanical_check string to ``(pattern, keyword)``.

    The keyword travels with the pattern into the tool-chain config so
    the semgrep consumer treats the entry as a dynamic per-hypothesis
    rule: identifier-consistency filtering against the hypothesis and
    the negative-control fixture check both stay armed (a chain entry
    without a keyword disables both caps).
    """
    check_lower = check.lower().strip()
    for keyword, pattern in _MECHANICAL_CHECK_PATTERNS.items():
        if keyword in check_lower:
            return pattern, keyword
    return None


def mechanical_check_to_semgrep(check: str) -> str | None:
    """Map a mechanical_check string to a Semgrep pattern.

    Returns the pattern string if the check maps to a known shape,
    None otherwise.
    """
    keyed = mechanical_check_to_semgrep_keyed(check)
    return keyed[0] if keyed else None


# ── symbolic (angr) channel ─────────────────────────────────────────

#: CWE families where the unconstrained-PC (control-flow hijack)
#: solve applies; everything else gets plain reachability.
HEAP_COPY_CWES = frozenset({
    "CWE-120", "CWE-122", "CWE-131", "CWE-787",
})

SYMBOLIC_HIJACK_CWES = frozenset({
    "CWE-120", "CWE-121", "CWE-122", "CWE-124",
    "CWE-131", "CWE-193", "CWE-787",
})

_SYMBOLIC_TIMEOUT_S = 90.0


def symbolic_applicable(cwe: str, file_path: str = "") -> bool:
    """The symbolic channel runs on BINARY items only (the substrate
    models the compiled artifact, not source), and only when angr is
    installed. Any CWE is eligible — the solve mode differs.
    """
    from core.inventory.binary_builder import BINARY_PATH_PREFIX
    if not file_path.startswith(BINARY_PATH_PREFIX):
        return False
    try:
        from core.symbolic._availability import angr_available
        return angr_available()
    except ImportError:
        return False


def run_symbolic_sweep(
    *,
    target_path: Path,
    file_path: str,
    function_name: str,
    out_dir: Path,
    cwe: str = "",
    address: int | None = None,
    replay: bool = False,
) -> SweepResult:
    """angr witness solve for a binary checklist item.

    ``target_path`` is the analysed binary (binary audits run with
    the ELF as the target). The item's address comes from the
    checklist when not passed. Outcomes:

    - ``confirmed`` — a concrete input was solved (and, when replay
      is authorised and crashes, the receipt carries the signal);
    - ``inconclusive`` — no witness within the budget. NEVER
      ``refuted``: the substrate models stdin-driven execution under
      a solver budget, so absence of a witness is not absence of the
      bug.
    """
    from core.inventory.binary_builder import BINARY_PATH_PREFIX

    if not file_path.startswith(BINARY_PATH_PREFIX):
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=["symbolic sweep applies to binary: items only"],
        )
    if not symbolic_applicable(cwe, file_path):
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=["angr not installed — symbolic channel unavailable"],
        )
    binary = Path(target_path)
    if not binary.is_file():
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"target binary not found: {binary}"],
        )

    # Address resolution — ANGR's address space, not the checklist
    # producer's: Ghidra rebases PIE images to 0x100000 and r2 uses
    # file offsets, while angr maps PIE at its own base. Symbol
    # lookup is exact; a checklist address is rebased via the modal
    # delta over shared names, and used raw only for non-PIE (where
    # the spaces coincide).
    try:
        from core.symbolic import load_binary
        info = load_binary(binary)
    except Exception as e:  # noqa: BLE001 — hostile binary
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"could not load binary: {e}"],
        )
    base_name = function_name
    if "@0x" in base_name:
        base_name = base_name.rpartition("@")[0]
    resolved = info.symbols.get(base_name)
    if resolved is None:
        checklist_addr = address
        if checklist_addr is None:
            checklist_addr = _checklist_address(
                out_dir, file_path, function_name,
            )
        if checklist_addr is not None:
            if not info.is_pie:
                resolved = checklist_addr
            else:
                delta = _producer_to_angr_delta(
                    info, out_dir, file_path,
                )
                if delta is not None:
                    resolved = checklist_addr + delta
    address = resolved
    if address is None:
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[
                f"no angr-space address for {function_name}: not in "
                "the symbol table and the checklist address could "
                "not be rebased (stripped PIE) — the symbolic "
                "channel cannot target this item"
            ],
        )

    hijack = cwe in SYMBOLIC_HIJACK_CWES
    rule_id = "symbolic-pc-hijack" if hijack else "symbolic-reach"
    try:
        if hijack:
            from core.symbolic import find_overflow_reaching_input
            result = find_overflow_reaching_input(
                binary, address, timeout=_SYMBOLIC_TIMEOUT_S,
            )
        else:
            from core.symbolic import find_reaching_input
            result = find_reaching_input(
                binary, address, timeout=_SYMBOLIC_TIMEOUT_S,
            )
    except Exception as e:  # noqa: BLE001 — solver layer must not kill the sweep
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="error",
            rule_id=rule_id, errors=[f"solve failed: {e}"],
        )

    if not result.succeeded or result.concrete_input is None:
        return SweepResult(
            tool="symbolic", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            rule_id=rule_id,
            details={"reason": (
                "no witness within budget — not a refutation: "
                + result.reason[:200]
            )},
        )

    details: dict[str, Any] = {
        "mode": "pc_hijack" if hijack else "reach",
        "target_address": address,
        "input_len": len(result.concrete_input),
        "solve_seconds": round(result.wall_seconds, 2),
    }
    message = (
        f"concrete stdin witness ({len(result.concrete_input)} "
        f"bytes) reaches {function_name} at {address:#x}"
    )

    meta = getattr(result, "metadata", None) or {}
    canary_caveat = None
    if hijack and meta.get("canary_present"):
        # The engine's stack guard is a free symbolic value the
        # solver chooses — no real attacker can. A protector build
        # must never mint an uncaveated pc-hijack confirmation.
        from packages.exploitability_validation.symbolic_witness import (
            CANARY_CAVEAT,
        )
        canary_caveat = CANARY_CAVEAT
        details["canary_caveat"] = canary_caveat
        message += (
            " — caveat: target has a stack protector; the model "
            "chose the guard value (pc control is model-optimistic)"
        )

    stored = _store_sweep_witness(
        binary, result.concrete_input, out_dir,
        function_name=function_name, address=address,
        cwe=cwe, file_path=file_path, replay=replay,
        canary_caveat=canary_caveat,
    )
    if stored:
        details.update(stored)
        if stored.get("replay_outcome") == "exit_signal":
            if stored.get("signal_provenance") == "waitstatus":
                message += (
                    f" — replay crashed with signal "
                    f"{stored.get('replay_signal')}"
                )
                if not hijack:
                    # A kernel-reported crash (mechanical wait status)
                    # upgrades bare reachability to execution evidence
                    # (verification role).
                    rule_id = "symbolic-reach-crash"
            else:
                # Signal number decoded from a 128+N exit code: the
                # target can mint it with exit(139). Heuristic
                # evidence never earns the crash-grade rule id.
                message += (
                    f" — replay exit code decodes to signal "
                    f"{stored.get('replay_signal')} (exit-code "
                    f"inference, target-forgeable; not crash-grade)"
                )

    if hijack:
        # The solve constrains PC to the audited function's address —
        # the function is the LANDING target, not necessarily the
        # vulnerable frame. Confirming the per-function finding needs
        # the hijack SITE (where control was lost) to match; a witness
        # minted in some other frame proves PC control exists, not
        # that THIS function's finding is real.
        from core.security.log_sanitisation import sanitise_for_terminal
        sites = [
            s for s in (meta.get("hijack_sites") or [])
            if isinstance(s, dict)
        ]
        details["hijack_sites"] = sites
        # Symbol names come from the analysed binary — attacker-chosen
        # bytes; render them inert before they reach any report line.
        named = list(dict.fromkeys(
            sanitise_for_terminal(str(s["symbol"]), max_len=200)
            for s in sites if s.get("symbol")
        ))
        if base_name not in named:
            where = (
                f"control was lost in {', '.join(named)}"
                if named else
                "the hijack site could not be attributed to any "
                "sized symbol"
            )
            details["reason"] = (
                "witness proves input controls pc, but "
                f"{where} — not in {base_name}; the per-function "
                "hijack claim is unconfirmed (witness kept for review)"
            )
            return SweepResult(
                tool="symbolic", file_path=file_path,
                function_name=function_name, outcome="inconclusive",
                rule_id=rule_id,
                details=details,
            )

    return SweepResult(
        tool="symbolic", file_path=file_path,
        function_name=function_name, outcome="confirmed",
        rule_id=rule_id,
        matches=[{"rule_id": rule_id, "message": message}],
        details=details,
    )


def _producer_to_angr_delta(info, out_dir, file_path):
    """Modal (angr_symbol - checklist_address) delta over shared
    function names — rebases producer-space checklist addresses into
    angr's load space for PIE targets. None without >=3 agreeing
    names (a coincidental single match must not rebase)."""
    from collections import Counter
    try:
        from core.audit.gaps import load_checklist
        cl = load_checklist(Path(out_dir))
    except Exception:  # noqa: BLE001 — best-effort
        return None
    votes = Counter()
    for fe in (cl or {}).get("files", []):
        if fe.get("path") != file_path:
            continue
        for item in fe.get("items", fe.get("functions", [])) or []:
            name = item.get("name") or ""
            if "@0x" in name:
                name = name.rpartition("@")[0]
            addr = item.get("address")
            if addr is None:
                continue
            sym = info.symbols.get(name)
            if sym is not None:
                votes[sym - addr] += 1
    if not votes:
        return None
    delta, count = votes.most_common(1)[0]
    return delta if count >= 3 else None


def _checklist_address(out_dir, file_path, function_name):
    try:
        from core.audit.gaps import load_checklist
        cl = load_checklist(Path(out_dir))
        for fe in (cl or {}).get("files", []):
            if fe.get("path") != file_path:
                continue
            for item in fe.get("items", fe.get("functions", [])) or []:
                if item.get("name") == function_name:
                    addr = item.get("address")
                    if addr is None:
                        addr = (item.get("metadata") or {}).get("address")
                    return addr
    except Exception:  # noqa: BLE001 — checklist read is best-effort
        logger.debug("checklist address lookup failed", exc_info=True)
    return None


def _store_sweep_witness(
    binary, witness_bytes, out_dir, *,
    function_name, address, cwe, file_path, replay,
    canary_caveat=None,
):
    """Store the solved bytes; optionally replay (dynamic-gated)."""
    try:
        from packages.exploitability_validation.symbolic_witness import (
            replay_witness,
            store_witness,
        )
        record = {
            "mode": "sweep",
            "target_function": function_name,
            "target_address": address,
            "_input_bytes": witness_bytes,
        }
        if canary_caveat:
            # Parity with the Stage E witness producer: the stored
            # record says the guard was solver-chosen, so later runs
            # reading the store inherit the caveat too.
            record["canary_caveat"] = canary_caveat
        if replay:
            record.update(replay_witness(Path(binary), witness_bytes))
        else:
            record["replay_outcome"] = "not_run"
        finding = {"function": function_name, "cwe": cwe, "file": file_path}
        digest = store_witness(finding, record, Path(binary), Path(out_dir))
        out = {
            "replay_outcome": record.get("replay_outcome"),
            "witness_hash": digest,
        }
        if record.get("replay_signal") is not None:
            out["replay_signal"] = record["replay_signal"]
        # The replay stamps discriminate a kernel-reported wait status
        # from a signal number decoded out of a 128+N exit code, which
        # the target can forge with exit(). Consumers grading the
        # replay need them verbatim.
        for stamp in ("signal_provenance", "evidence_grade"):
            if record.get(stamp) is not None:
                out[stamp] = record[stamp]
        return out
    except Exception:  # noqa: BLE001 — storage is best-effort
        logger.debug("sweep witness store failed", exc_info=True)
        return None


def run_heap_copy_sweep(
    *,
    file_path: str,
    function_name: str,
    source: str,
    cwe: str = "",
) -> SweepResult:
    """Static heap-size-to-copy-size mismatch check.

    Runs the pattern matcher on decompiled (or original) C source.
    CWE filtering: only fires for heap/buffer CWEs to avoid noise on
    unrelated hypotheses.
    """
    if cwe and cwe not in HEAP_COPY_CWES:
        return SweepResult(
            tool="heap-copy", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[f"CWE {cwe} not in heap-copy scope"],
            rule_id="heap-copy",
        )
    try:
        from core.audit.heap_copy_checker import (
            check_decompiled_function,
            copy_sites_present,
        )
        findings = check_decompiled_function(
            function_name, source, file=file_path,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="heap-copy", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"heap_copy_checker raised: {exc}"],
            rule_id="heap-copy",
        )
    if findings:
        return SweepResult(
            tool="heap-copy", file_path=file_path,
            function_name=function_name, outcome="confirmed",
            matches=[f.to_dict() for f in findings],
            rule_id="heap-copy",
        )
    if not copy_sites_present(source):
        # The _negative_outcome doctrine, applied at the wrapper: no
        # copy site means the model never matched — an analysis that
        # did not run cannot refute.
        return SweepResult(
            tool="heap-copy", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[
                "no copy sites in the analysed source — the checker's "
                "prerequisites never matched; a model miss cannot "
                "refute",
            ],
            rule_id="heap-copy",
        )
    return SweepResult(
        tool="heap-copy", file_path=file_path,
        function_name=function_name, outcome="inconclusive",
        details={"reason": "No detector finding is not a refutation of the submitted claim",
                 "negative_evidence_scope": "non-exhaustive-pattern-model"},
        rule_id="heap-copy",
    )


INTEGER_TRUNC_CWES = frozenset({
    "CWE-190", "CWE-195", "CWE-680",
})

PROTO_LENGTH_CWES = frozenset({
    "CWE-120", "CWE-131", "CWE-805",
})

STRUCT_FIELD_CWES = frozenset({
    "CWE-120", "CWE-131", "CWE-805",
})


def run_integer_truncation_sweep(
    *,
    file_path: str,
    function_name: str,
    source: str,
    cwe: str = "",
    xref_source: str | None = None,
) -> SweepResult:
    """Static integer-truncation → undersized-allocation check."""
    if cwe and cwe not in INTEGER_TRUNC_CWES:
        return SweepResult(
            tool="integer-truncation", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[f"CWE {cwe} not in integer-truncation scope"],
            rule_id="integer-truncation",
        )
    try:
        from core.audit.integer_truncation_checker import (
            check_integer_truncation,
            narrowing_sites_present,
        )
        findings = check_integer_truncation(
            function_name, source, file=file_path,
            xref_source=xref_source,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="integer-truncation", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"integer_truncation_checker raised: {exc}"],
            rule_id="integer-truncation",
        )
    if findings:
        return SweepResult(
            tool="integer-truncation", file_path=file_path,
            function_name=function_name, outcome="confirmed",
            matches=[f.to_dict() for f in findings],
            rule_id="integer-truncation",
        )
    if not narrowing_sites_present(source, xref_source):
        return SweepResult(
            tool="integer-truncation", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[
                "no narrowing sites in the analysed source — the "
                "checker's prerequisites never matched; a model miss "
                "cannot refute",
            ],
            rule_id="integer-truncation",
        )
    return SweepResult(
        tool="integer-truncation", file_path=file_path,
        function_name=function_name, outcome="inconclusive",
        details={"reason": "No detector finding is not a refutation of the submitted claim",
                 "negative_evidence_scope": "non-exhaustive-pattern-model"},
        rule_id="integer-truncation",
    )


def run_proto_length_sweep(
    *,
    file_path: str,
    function_name: str,
    source: str,
    cwe: str = "",
    xref_source: str | None = None,
) -> SweepResult:
    """Static protocol-parser length discipline check."""
    if cwe and cwe not in PROTO_LENGTH_CWES:
        return SweepResult(
            tool="proto-length", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[f"CWE {cwe} not in proto-length scope"],
            rule_id="proto-length",
        )
    try:
        from core.audit.proto_length_checker import (
            check_proto_length,
            length_sites_present,
        )
        findings = check_proto_length(
            function_name, source, file=file_path,
            xref_source=xref_source,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="proto-length", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"proto_length_checker raised: {exc}"],
            rule_id="proto-length",
        )
    if findings:
        return SweepResult(
            tool="proto-length", file_path=file_path,
            function_name=function_name, outcome="confirmed",
            matches=[f.to_dict() for f in findings],
            rule_id="proto-length",
        )
    if not length_sites_present(source, xref_source):
        return SweepResult(
            tool="proto-length", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[
                "no protocol length-candidate sites in the analysed "
                "source — the checker's prerequisites never matched; "
                "a model miss cannot refute",
            ],
            rule_id="proto-length",
        )
    return SweepResult(
        tool="proto-length", file_path=file_path,
        function_name=function_name, outcome="inconclusive",
        details={"reason": "No detector finding is not a refutation of the submitted claim",
                 "negative_evidence_scope": "non-exhaustive-pattern-model"},
        rule_id="proto-length",
    )


def run_struct_field_sweep(
    *,
    file_path: str,
    function_name: str,
    source: str,
    cwe: str = "",
    re_types: list[dict] | None = None,
    xref_source: str | None = None,
) -> SweepResult:
    """Static struct-field-size vs copy-length check."""
    if cwe and cwe not in STRUCT_FIELD_CWES:
        return SweepResult(
            tool="struct-field", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[f"CWE {cwe} not in struct-field scope"],
            rule_id="struct-field",
        )
    try:
        from core.audit.struct_field_checker import (
            check_struct_field_copy,
            struct_sites_present,
        )
        findings = check_struct_field_copy(
            function_name, source, file=file_path,
            re_types=re_types, xref_source=xref_source,
        )
    except Exception as exc:  # noqa: BLE001
        return SweepResult(
            tool="struct-field", file_path=file_path,
            function_name=function_name, outcome="error",
            errors=[f"struct_field_checker raised: {exc}"],
            rule_id="struct-field",
        )
    if findings:
        return SweepResult(
            tool="struct-field", file_path=file_path,
            function_name=function_name, outcome="confirmed",
            matches=[f.to_dict() for f in findings],
            rule_id="struct-field",
        )
    if not struct_sites_present(source, re_types, xref_source):
        return SweepResult(
            tool="struct-field", file_path=file_path,
            function_name=function_name, outcome="inconclusive",
            errors=[
                "no struct layouts, offset accesses, or bound RE-typed "
                "fields in the analysed source — the checker's "
                "prerequisites never matched; a model miss cannot "
                "refute",
            ],
            rule_id="struct-field",
        )
    return SweepResult(
        tool="struct-field", file_path=file_path,
        function_name=function_name, outcome="inconclusive",
        details={"reason": "No detector finding is not a refutation of the submitted claim",
                 "negative_evidence_scope": "non-exhaustive-pattern-model"},
        rule_id="struct-field",
    )
