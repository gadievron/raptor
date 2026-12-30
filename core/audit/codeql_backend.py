"""CodeQL pre-sweep and taint/sink discovery backend for /audit.

Runs CodeQL suites before the LLM loop and builds sink/taint
summaries from the target.  Separated from orchestrator.py.
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat as stat_mod
from pathlib import Path

from core.paths import confine
from core.source import open_regular, read_text_capped
from core.source.streams import preserving_stream_error
from typing import Any

logger = logging.getLogger(__name__)

# Byte budgets for the taint-summary walk over the (target-controlled)
# source tree. Per-file: real source files this large are generated
# code, not worth summarising; the multi-language pass historically
# skipped >500k-char files AFTER reading them fully — now the lstat
# size gate fires before any read.
_TAINT_PER_FILE_CAP = 500_000
# Aggregate ceiling, both directions: LOWER silently starves large
# targets — monorepo-scale JS/Python trees carry well past the old
# 128 MiB, which exhausted mid-walk and every later function simply
# had no taint summary (downstream reads absence as "nothing
# tainted"). HIGHER lets a hostile tree of cap-sized files grind the
# pre-sweep: measured throughput is ~2.0 MB/s for the multi-language
# extractor and ~0.2 MB/s for the Python callgraph+summary pass, so
# 1 GiB bounds the worst case at roughly 10–85 min depending on mix —
# accepted because exhaustion is no longer silent: the walk stamps
# the in-band "_truncation" record below, so operators see exactly
# what was dropped instead of a quietly smaller summary set.
_TAINT_AGGREGATE_CAP = 1024 * 1024 * 1024


def _admit_taint_file(path: Path, budget: dict[str, int]) -> bool:
    """lstat-based admission for one candidate file.

    Refuses symlinks and non-regular files (lstat, never follows),
    over-cap files, and files that would exceed the remaining
    aggregate budget. Mutates ``budget["remaining"]`` on admission
    and counts budget-exhaustion skips into
    ``budget["skipped_files"]``/``budget["skipped_bytes"]`` (via
    ``.get`` so pre-existing ``{"remaining", "warned"}`` dicts stay
    valid inputs) — those counters feed the walk's in-band
    ``"_truncation"`` record.
    """
    try:
        st = path.lstat()
    except OSError:
        return False
    if not stat_mod.S_ISREG(st.st_mode):
        return False
    if st.st_size > _TAINT_PER_FILE_CAP:
        return False
    if st.st_size > budget["remaining"]:
        if not budget["warned"]:
            budget["warned"] = True
            logger.warning(
                "taint_summary: aggregate byte budget (%d) exhausted; "
                "remaining files skipped", _TAINT_AGGREGATE_CAP,
            )
        # Only aggregate-budget refusals count as truncation — the
        # per-file cap above is a per-file policy (generated code),
        # not a sign the walk stopped seeing the tree.
        budget["skipped_files"] = budget.get("skipped_files", 0) + 1
        budget["skipped_bytes"] = (
            budget.get("skipped_bytes", 0) + st.st_size
        )
        return False
    budget["remaining"] -= st.st_size
    return True


def _detect_db_language(stdout: str) -> str | None:
    """Language of a database from ``codeql resolve database`` output.

    The CLI prints JSON: the language lives in ``primaryLanguage``
    (older CLIs) or the ``languages`` array (current CLIs).  The old
    ``primaryLanguage:`` line scan never matched the JSON shape, so
    detection always failed and the whole pre-sweep silently skipped.
    YAML-style line output kept as a fallback for ancient CLIs.
    """
    import json as _json

    try:
        db_info = _json.loads(stdout or "{}")
    except _json.JSONDecodeError:
        db_info = None
    if isinstance(db_info, dict):
        language = db_info.get("primaryLanguage")
        if isinstance(language, str) and language:
            return language
        langs = db_info.get("languages")
        if isinstance(langs, list) and langs and isinstance(langs[0], str):
            return langs[0]
    for line in stdout.splitlines():
        if line.startswith("primaryLanguage:"):
            return line.split(":", 1)[1].strip()
    return None


def codeql_pre_sweep(
    codeql_db_path, out_dir, sarif_cache, target_path=None,
) -> None:
    """Step 0g: run standard CodeQL suites before the LLM loop."""
    try:
        from packages.codeql.query_runner import QueryRunner
        from packages.codeql.tool_paths import codeql_tool_paths
    except ImportError:
        logger.debug("codeql runner not importable; skipping pre-sweep")
        return

    db_path = Path(codeql_db_path)
    if not db_path.is_dir():
        logger.warning("codeql_pre_sweep: database not found: %s", db_path)
        return

    # The resolve step parses database content that can live under the
    # scanned repo, so it runs inside core.sandbox (network denied,
    # writes confined to a scratch dir) with a sanitised environment.
    # Sandbox unavailable or refusing means the pre-sweep is skipped —
    # never a bare subprocess over target-derived paths.
    import shutil as _shutil
    import subprocess as _sp
    try:
        from core.config import RaptorConfig
        from core.run.scratch import scratch_dir
        from core.sandbox.context import run as _sandbox_run
        from core.sandbox.errors import SandboxSetupError as _SandboxSetupError
    except ImportError:
        logger.warning(
            "codeql_pre_sweep: sandbox unavailable — refusing to resolve "
            "the database unsandboxed; skipping pre-sweep",
        )
        return
    codeql_bin = _shutil.which("codeql")
    if not codeql_bin:
        logger.debug("codeql_pre_sweep: codeql CLI not on PATH; skipping")
        return
    codeql_bin = os.path.realpath(codeql_bin)
    try:
        with scratch_dir("codeql_resolve_") as workdir:
            info = _sandbox_run(
                [codeql_bin, "resolve", "database", str(db_path)],
                block_network=True,
                # Resolution needs the database and the CodeQL distribution.
                restrict_reads=True,
                tool_paths=codeql_tool_paths(codeql_bin),
                target=str(db_path),
                output=str(workdir),
                cwd=str(workdir),
                env=RaptorConfig.get_safe_env(),
                env_caller_filtered=True,
                capture_output=True, text=True, timeout=30, check=False,
                caller_label="audit-codeql-resolve",
            )
        language = _detect_db_language(info.stdout or "")
        if not language:
            logger.warning("codeql_pre_sweep: could not detect language")
            return
    except (OSError, ValueError, _sp.TimeoutExpired) as exc:
        logger.warning("codeql_pre_sweep: resolve database failed: %s", exc)
        return
    except _SandboxSetupError as exc:
        logger.warning(
            "codeql_pre_sweep: sandbox refused the resolve step (%s) — "
            "skipping pre-sweep", exc,
        )
        return

    scan_dir = Path(out_dir) / "scan"
    scan_dir.mkdir(parents=True, exist_ok=True)

    try:
        runner = QueryRunner()
        result = runner.run_suite(
            database_path=db_path,
            language=language,
            out_dir=scan_dir,
            use_extended=True,
        )
    except Exception as exc:
        logger.warning("codeql_pre_sweep: suite run failed: %s", exc)
        return

    if not result.success or not result.sarif_path:
        logger.warning(
            "codeql_pre_sweep: suite returned success=%s sarif=%s errors=%s",
            result.success, result.sarif_path, result.errors,
        )
        return

    if target_path is not None:
        from .scan_results import save_source_state
        save_source_state(Path(result.sarif_path), Path(target_path), database=db_path)

    ingested = _ingest_pre_sweep_sarif(result.sarif_path, sarif_cache)
    if ingested is None:
        return

    logger.info(
        "codeql_pre_sweep: %s findings=%d ingested=%d duration=%.1fs",
        language, result.findings_count, ingested,
        result.duration_seconds,
    )


def _ingest_pre_sweep_sarif(sarif_path, sarif_cache) -> int | None:
    """Feed one suite SARIF into the run's cache.

    Bounded load (``load_sarif``'s 100 MiB cap — same rationale as
    codeql_validation's usage: CodeQL SARIF over a large target can
    be huge) and the cache's public :meth:`SarifCache.ingest` path.
    Returns the ingested count, or None when the file could not be
    loaded (missing, over-budget, malformed) — nothing is ingested.
    """
    from core.sarif.parser import load_sarif

    data = load_sarif(Path(sarif_path))
    if not isinstance(data, dict):
        logger.warning(
            "codeql_pre_sweep: failed to read SARIF: %s", sarif_path,
        )
        return None
    ingested = 0
    for run in data.get("runs", []):
        for r in run.get("results", []):
            locs = r.get("locations") or [{}]
            loc = locs[0] if locs else {}
            phys = loc.get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            if sarif_cache.ingest(uri, r):
                ingested += 1
    return ingested


_SINK_CACHE_FILENAME = "sink-discovery-cache.json"


def _sink_discovery_fingerprint(target_path, scope_dirs) -> str | None:
    """Deterministic fingerprint of the discovery inputs: the file
    set + contents the discovery walk would read, enumerated by the
    walk's metadata gate chain (:func:`iter_discovery_source_files`).
    Read-policy version and caps invalidate prior-policy cached results. Hashing the bytes
    is a small fraction of re-extracting every call graph."""
    try:
        from core.inventory.sink_discovery import (
            iter_discovery_source_files, _PER_FILE_CAP, _AGGREGATE_CAP,
        )

        from core.hash import sha256_fileobj

        from .prep_cache import content_fingerprint_from_hashes

        # Hash whole contents in bounded chunks on the verified descriptor.
        # Keep the existing empty-content digest on open refusal.
        def _whole_digest(p: Path) -> str:
            fh = open_regular(p, "rb")
            if fh is None:
                return hashlib.sha256(b"").hexdigest()
            with preserving_stream_error(fh):
                return sha256_fileobj(fh, chunk_size=65_536)

        base_fingerprint = content_fingerprint_from_hashes(
            (rel, _whole_digest(path))
            for path, rel, _lang in iter_discovery_source_files(
                Path(target_path), scope_dirs=scope_dirs,
            )
        )
        policy = f"sink-read-admission-v1:{_PER_FILE_CAP}:{_AGGREGATE_CAP}\0".encode("ascii")
        return hashlib.sha256(policy + bytes.fromhex(base_fingerprint)).hexdigest()
    except Exception:
        logger.debug("sink-discovery fingerprint failed", exc_info=True)
        return None


def build_sink_results(
    target_path, taint_approx_results=None,
    *, checklist=None, out_dir=None, scope=None,
):
    """Run sink discovery on the target.

    The discovery result (a pure function of the source tree) rides
    the prep-cache reload seam: a resumed segment reloads it on an
    unchanged tree instead of re-extracting every call graph. The
    heuristic project-sink pass below stays live every run — it also
    consumes this run's taint approximation, and it is cheap next to
    the tree parse.
    """
    if not target_path or not Path(target_path).is_dir():
        return None

    scope_dirs = (
        [str(Path(target_path) / s) for s in scope]
        if scope else None
    )

    result = None
    fingerprint: str | None = None
    if out_dir is not None:
        from .prep_cache import load_prep_cache

        fingerprint = _sink_discovery_fingerprint(target_path, scope_dirs)
        if fingerprint is not None:
            cached = load_prep_cache(
                out_dir, _SINK_CACHE_FILENAME, fingerprint,
                label="sink discovery",
            )
            if isinstance(cached, dict):
                try:
                    from core.inventory.sink_discovery import (
                        SinkDiscoveryResult,
                    )

                    result = SinkDiscoveryResult.from_full_dict(cached)
                    logger.info(
                        "sink discovery: reloaded %d direct / %d "
                        "transitive sinks from the prep cache (tree "
                        "fingerprint match) — call-graph re-extraction "
                        "skipped",
                        len(result.direct_sinks),
                        len(result.transitive_reach),
                    )
                    if result.truncation is not None:
                        # The cached extraction was budget-truncated;
                        # the marker round-trips so a resumed segment
                        # inherits the degradation honestly (its
                        # eligible verdicts were already fail-closed
                        # at build time).
                        logger.warning(
                            "sink discovery: reloaded cache is "
                            "truncated (%s) — sink_unreachable "
                            "scope-narrowing stays disabled",
                            result.truncation.get("reason"),
                        )
                except Exception:
                    result = None
                    logger.debug(
                        "sink-discovery cache reload failed — "
                        "re-extracting", exc_info=True,
                    )

    if result is None:
        try:
            from core.inventory.sink_discovery import (
                discover_sinks_for_target,
            )
            result = discover_sinks_for_target(
                Path(target_path), scope_dirs=scope_dirs,
            )
        except ImportError:
            return None
        except Exception:
            logger.debug("sink discovery failed", exc_info=True)
            return None
        if out_dir is not None and fingerprint is not None:
            from .prep_cache import write_prep_cache

            # Persist BEFORE the heuristic merge below mutates the
            # result — the cache holds the pure function of the tree.
            write_prep_cache(
                out_dir, _SINK_CACHE_FILENAME, fingerprint,
                result.to_full_dict(), label="sink discovery",
            )

    call_graphs: dict[str, Any] | None = None
    if checklist:
        call_graphs = {}
        for fi in checklist.get("files", []):
            cg = fi.get("call_graph")
            if isinstance(cg, dict) and cg.get("calls"):
                call_graphs[fi["path"]] = cg

    try:
        from .sink_heuristics import discover_project_sinks, merge_discovered_sinks
        heuristic = discover_project_sinks(
            result,
            call_graphs=call_graphs,
            taint_approx=taint_approx_results,
        )
        if heuristic.discovered:
            merge_discovered_sinks(result, heuristic)
            logger.info(
                "sink_heuristics: %d project-specific sinks "
                "(wrapper=%d, naming=%d, side_effect=%d)",
                len(heuristic.discovered),
                heuristic.wrapper_count,
                heuristic.naming_count,
                heuristic.side_effect_count,
            )
            if out_dir:
                from core.json import save_json
                hp = Path(out_dir) / "discovered-sinks.json"
                save_json(hp, heuristic.to_dict())
    except Exception:
        logger.debug("sink heuristics failed", exc_info=True)

    return result


def _path_in_scope_dirs(p, scope_dirs) -> bool:
    """Separator-anchored scope containment.

    A bare ``startswith`` on the resolved-path string admitted sibling
    directories — scope ``src`` matched ``src2/...``. Anchor on
    ``os.sep`` (or exact equality) instead. ``scope_dirs`` holds
    resolved directory strings; falsy means unscoped (everything in).
    """
    if not scope_dirs:
        return True
    rp = str(Path(p).resolve())
    return any(
        rp == d or rp.startswith(d + os.sep) for d in scope_dirs
    )


def build_taint_summary(
    target_path,
    scope=None,
) -> dict[str, Any] | None:
    """Build taint summaries for all supported languages."""
    if not target_path or not Path(target_path).is_dir():
        return None

    target_path = Path(target_path)
    scope_dirs = (
        tuple(str((target_path / s).resolve()) for s in scope)
        if scope else None
    )
    results: dict[str, Any] = {}

    def _in_scope(p):
        return _path_in_scope_dirs(p, scope_dirs)

    # Shared across both language passes: total bytes admitted.
    budget = {"remaining": _TAINT_AGGREGATE_CAP, "warned": False}

    try:
        from core.analysis.python_module_callgraph import build_python_module_callgraph
        from core.analysis.taint_summaries import build_taint_summaries

        for path in target_path.rglob("*.py"):
            if not _in_scope(path):
                continue
            if not _admit_taint_file(path, budget):
                continue
            try:
                cg = build_python_module_callgraph(path)
            except Exception:
                continue
            if cg is None:
                continue
            try:
                summaries = build_taint_summaries(cg, path)
            except Exception:
                continue
            rel = str(path.relative_to(target_path))
            for func_name, summary in summaries.items():
                results[f"{rel}:{func_name}"] = summary
    except ImportError:
        pass

    try:
        from core.analysis.taint_multi_lang import (
            extract_summaries_for_file,
            _LANG_EXTENSIONS,
        )
        multi_lang_count = 0
        for path in target_path.rglob("*"):
            # Cheap name-based filters first, then the lstat-based
            # admission (symlink refusal + per-file cap + aggregate
            # budget) — nothing is read before every gate passes.
            if path.suffix.lower() not in _LANG_EXTENSIONS:
                continue
            if not _in_scope(path):
                continue
            if not _admit_taint_file(path, budget):
                continue
            resolved = confine(target_path, path)
            if resolved is None:
                continue
            got = read_text_capped(resolved)
            if got is None:
                continue
            content = got[0]
            rel = str(path.relative_to(target_path))
            try:
                summaries = extract_summaries_for_file(content, rel)
            except Exception:
                continue
            for func_name, summary in summaries.items():
                results[f"{rel}:{func_name}"] = summary
                multi_lang_count += 1
        if multi_lang_count:
            logger.info(
                "taint_summary: %d multi-language functions analysed "
                "(Java/JS/Go/Rust/PHP)",
                multi_lang_count,
            )
    except ImportError:
        pass

    if budget.get("skipped_files"):
        # In-band honest-incomplete marker. Every real key in this
        # mapping is f"{rel}:{func_name}" — at least one colon — so a
        # colon-free reserved key can never collide with a summary.
        # Consumers already tolerate a dict value: per-key lookups use
        # the colon keys, and .values() walks use
        # getattr(x, "callees", []) / hasattr(x, "to_dict"), both of
        # which treat a plain dict as inert. The marker therefore
        # rides into summaries.json unchanged.
        results["_truncation"] = {
            "reason": "aggregate_byte_budget",
            "budget_bytes": _TAINT_AGGREGATE_CAP,
            "admitted_bytes": (
                _TAINT_AGGREGATE_CAP - budget["remaining"]
            ),
            "skipped_files": budget["skipped_files"],
            "skipped_bytes": budget.get("skipped_bytes", 0),
        }
        logger.warning(
            "taint_summary: walk truncated by aggregate byte budget "
            "(%d files / %d bytes skipped) — summaries are partial",
            budget["skipped_files"], budget.get("skipped_bytes", 0),
        )

    if results:
        py_count = sum(
            1 for k in results if k.rsplit(":", 1)[0].endswith(".py")
        )
        if py_count:
            logger.info("taint_summary: %d Python functions analysed", py_count)
    return results or None
