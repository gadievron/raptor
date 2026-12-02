"""Enrich context-map.json with mechanically-discovered sinks.

Uses :mod:`core.inventory.sink_discovery` to compute:

1. **Reverse sink reachability** — which entry points and internal
   functions can transitively reach a dangerous sink through the call
   graph. Each sink_detail gains a ``reverse_reachable_from`` field
   listing the functions that can reach it, and each entry_point gains
   a ``reachable_sinks`` field listing the dangerous targets reachable
   from it.

2. **Mechanically-discovered sinks** — dangerous call sites that the
   LLM's MAP-3 may have missed. Merged into ``sink_details`` with
   ``source: "mechanical"`` to distinguish from LLM-emitted entries.

3. **Framework APIs** — autonomously discovered high-frequency call
   targets that span many files. Added to ``meta.frameworks`` in the
   context map, complementing or seeding the LLM's MAP-4 output.

4. **Heuristic project sinks** — wrapper/naming/side-effect sinks from
   audit's sink-heuristics engine (``core.audit.sink_heuristics``),
   merged at HIGH/MEDIUM confidence with ``source: "heuristic"``.

5. **Macro-hidden sinks** — for C targets, the fidelity-3
   preprocessor-expanded view is scanned for dangerous calls invisible
   in source-as-written (allocator/lock wrappers hidden behind
   macros); merged with ``source: "mechanical-expanded"``.

6. **Audit-run discovered sinks** — a co-located or project-sibling
   audit run's ``discovered-sinks.json`` (whose taint-approx evidence
   the map-side heuristics cannot reproduce) is imported with
   ``source: "audit-heuristic"``.

Runs as MAP-5f after the normaliser and forward-reachable enrichment.
Idempotent — safe to re-run.
"""

from __future__ import annotations

import logging
import re
from typing import Any, TYPE_CHECKING

from core.inventory.sink_discovery import (
    SinkDiscoveryResult,
    discover_sinks_for_target,
)
from core.json import load_json
from core.orchestration.llm_json import dict_rows

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# discovered-sinks.json is RAPTOR-written run output — the
# audit-artifact budget class.
_MAX_SINKS_BYTES = 64 * 1024 * 1024

DEFAULT_MAX_DEPTH = 10
DEFAULT_FRAMEWORK_THRESHOLD = 5
DEFAULT_FRAMEWORK_MIN_FILES = 3
MAX_FRAMEWORK_APIS = 30

# Bounds for the fidelity-3 expanded-view sink scan.
EXPANDED_SINK_FILE_CAP = 20
EXPANDED_SINK_MAX_ADDED = 40
# Candidate observations are separate from the legacy sink catalog. Bounds
# cover the complete enrichment operation, not each translation unit alone.
EXPANDED_OBSERVATION_VIEW_CAP = 8
EXPANDED_OBSERVATION_CALL_CAP = 4000
EXPANDED_OBSERVATION_BYTE_CAP = 1024 * 1024
_C_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
# An ALL_CAPS macro invocation with arguments — the textual prefilter
# for "this file may hide calls behind macros".
_MACRO_CALL_RE = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\s*\(")

# Only HIGH/MEDIUM heuristic discoveries enter the catalog — LOW is
# naming-only guesswork.
_HEURISTIC_CONFIDENCES = ("high", "medium")


def enrich_with_sink_discovery(
    context_map: dict[str, Any],
    target_path: Path,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    framework_threshold: int = DEFAULT_FRAMEWORK_THRESHOLD,
    framework_min_files: int = DEFAULT_FRAMEWORK_MIN_FILES,
    run_dir: Path | None = None,
    expand_macros: bool = True,
    extra_sinks: Any = None,
    source_inventory: dict | None = None,
) -> int:
    """Enrich a context-map dict in place with sink discovery results.

    ``extra_sinks`` is an iterable of project-sink function names from
    the promoted IRIS taint-spec store (``core.iris.api.
    get_project_sinks``); they enter the catalog with ``source:
    "iris"`` provenance so flows through project-specific wrappers are
    visible to the map.

    ``source_inventory`` supplies pre-existing source hashes for a separate,
    bounded candidate-expansion lane. It does not authenticate compiler inputs.

    Returns the number of entries enriched (sinks + entry points + candidate views).
    """
    call_graphs: dict[str, Any] = {}
    result = discover_sinks_for_target(
        target_path,
        max_depth=max_depth,
        framework_threshold=framework_threshold,
        framework_min_files=framework_min_files,
        collect_call_graphs=call_graphs,
    )

    modified = 0

    # 1. Merge mechanically-discovered sinks into sink_details
    modified += _merge_discovered_sinks(context_map, result)

    # 2. Annotate entry points with reachable sinks
    modified += _annotate_entry_points(context_map, result)

    # 3. Add framework APIs to meta
    modified += _merge_framework_apis(context_map, result)

    # 4. Populate the simple `sinks` array for consumers that don't
    # read `sink_details` (e.g. audit orchestrator's sink-reachability gate)
    modified += _populate_sinks_array(context_map, result)

    # 5. Heuristic project sinks (audit's wrapper/naming/side-effect
    # discovery engine, run over the same call graphs)
    try:
        modified += _merge_heuristic_sinks(context_map, result, call_graphs)
    except Exception:
        logger.debug("heuristic sink merge failed", exc_info=True)

    # 6. Macro-hidden sinks from the fidelity-3 expanded view (C only)
    previous_expansion = (context_map.get("expanded_observations"),
                          context_map.get("expanded_observation_loss"))
    if expand_macros:
        try:
            modified += _merge_expanded_view_sinks(
                context_map, target_path, source_inventory=source_inventory)
        except Exception:
            logger.debug("expanded-view sink merge failed", exc_info=True)
    elif any(value is not None for value in previous_expansion):
        context_map["expanded_observations"] = []
        context_map["expanded_observation_loss"] = {"expansion_disabled": 1}
    if previous_expansion != (context_map.get("expanded_observations"),
                              context_map.get("expanded_observation_loss")):
        modified = max(modified, 1)

    # 7. Import a sibling audit run's discovered sinks
    if run_dir is not None:
        try:
            modified += _import_audit_discovered_sinks(context_map, run_dir)
        except Exception:
            logger.debug("audit discovered-sinks import failed", exc_info=True)

    # 7b. Promoted IRIS taint-spec sinks (provenance: iris store)
    if extra_sinks:
        try:
            modified += _merge_iris_sinks(context_map, extra_sinks)
        except Exception:
            logger.debug("iris sink merge failed", exc_info=True)

    # 8. Add the summary to context_map root (always counts as modified
    # so the caller persists the result even if only framework APIs
    # or the summary changed)
    context_map["sink_discovery"] = result.as_dict()
    if result.direct_sinks or result.framework_apis:
        modified = max(modified, 1)

    return modified


def _merge_discovered_sinks(
    context_map: dict[str, Any],
    result: SinkDiscoveryResult,
) -> int:
    """Merge mechanically-discovered direct sinks into sink_details.

    Only adds sinks not already present (by file+line match).
    """
    sink_details = context_map.get("sink_details")
    if not isinstance(sink_details, list):
        # None, or an LLM-shape-drifted scalar/string: the merge below
        # appends, so normalise to a list rather than crash the stage.
        sink_details = []
        context_map["sink_details"] = sink_details

    existing: set[tuple] = set()
    for sd in sink_details:
        if not isinstance(sd, dict):
            continue
        f = sd.get("file", "")
        line = sd.get("line") or 0
        existing.add((f, line))

    added = 0
    next_id = _next_sink_id(sink_details)
    for sink in result.direct_sinks:
        if (sink.file, sink.line) in existing:
            continue
        sink_details.append({
            "id": f"SINK-{next_id:03d}",
            "file": sink.file,
            "line": sink.line,
            "name": sink.function,
            "type": _classify_sink_type(sink.target),
            "dangerous_target": sink.target,
            "source": "mechanical",
            "description": (
                f"Calls {sink.target} — mechanically discovered from "
                f"call graph analysis"
            ),
        })
        next_id += 1
        added += 1

    if added:
        logger.info("sink enrichment: added %d mechanical sinks", added)
    return added


def _annotate_entry_points(
    context_map: dict[str, Any],
    result: SinkDiscoveryResult,
) -> int:
    """Add reachable_sinks to entry points that can reach dangerous sinks."""
    # dict_rows: LLM output routinely renders entry_points as a list
    # of strings (or a scalar) — a bare .get() iteration crashed on
    # the first ep.get(), silently dropping the whole stage under the
    # shim's except-Exception wrapper.
    entry_points = dict_rows(context_map, "entry_points")
    if not entry_points:
        return 0

    # Build lookup: (file, function) → sinks reachable
    reach_map: dict[tuple, list[str]] = {}
    for sink in result.direct_sinks:
        key = (sink.file, sink.function)
        reach_map.setdefault(key, []).append(sink.target)
    for tr in result.transitive_reach:
        key = (tr.file, tr.function)
        reach_map.setdefault(key, []).extend(tr.sinks)

    enriched = 0
    for ep in entry_points:
        ep_file = ep.get("file", "")
        ep_name = ep.get("name", "")
        key = (ep_file, ep_name)
        sinks = reach_map.get(key)
        if sinks:
            ep["reachable_sinks"] = sorted(set(sinks))
            enriched += 1

    if enriched:
        logger.info(
            "sink enrichment: annotated %d entry points with reachable sinks",
            enriched,
        )
    return enriched


def _merge_framework_apis(
    context_map: dict[str, Any],
    result: SinkDiscoveryResult,
) -> int:
    """Add discovered framework APIs to meta.frameworks.

    Returns the number of new framework APIs added.
    """
    if not result.framework_apis:
        return 0

    meta = context_map.get("meta")
    if not isinstance(meta, dict):
        # LLM-shape-drifted scalar/string meta: normalise to a dict,
        # matching the sink_details handling in _merge_discovered_sinks
        # — crash-free enrichment beats preserving an unusable scalar.
        meta = {}
        context_map["meta"] = meta

    # Only dedup against LLM-emitted frameworks, not prior mechanical
    # entries (those get replaced wholesale below for idempotency).
    existing_fw = set()
    for fw in meta.get("frameworks", []):
        if isinstance(fw, str):
            existing_fw.add(fw.lower())
        elif isinstance(fw, dict):
            existing_fw.add((fw.get("name") or "").lower())

    fresh_mechanical = [{
                "name": api.name,
                "caller_count": api.caller_count,
                "source": "mechanical",
            } for api in result.framework_apis[:MAX_FRAMEWORK_APIS] if api.name.lower() not in existing_fw]

    # Replace ALL prior mechanical entries with the fresh set.
    # Keeps non-mechanical entries intact. Idempotent: running
    # twice with the same codebase produces the same list.
    prev = meta.get("frameworks_discovered", [])
    kept = [
        e for e in prev
        if not (isinstance(e, dict) and e.get("source") == "mechanical")
    ]
    if fresh_mechanical:
        kept.extend(fresh_mechanical)
    if kept:
        meta["frameworks_discovered"] = kept
    elif "frameworks_discovered" in meta:
        del meta["frameworks_discovered"]

    added = len(fresh_mechanical)
    if added:
        logger.info(
            "sink enrichment: added %d discovered framework APIs to meta",
            added,
        )
    return added


def _populate_sinks_array(
    context_map: dict[str, Any],
    result: SinkDiscoveryResult,
) -> int:
    """Populate the simple ``sinks`` array from discovery results.

    The ``sinks`` array uses a flat format (file, function, target, direct)
    that consumers like the audit orchestrator's sink-reachability gate
    read directly.  Includes BOTH the caller function (which calls the
    dangerous target) AND the dangerous target itself — so any function
    that calls e.g. ``strcpy`` is transitively reachable to a sink.

    Merges with any existing ``sinks`` entries (e.g. from LLM MAP-3).
    Deduplicates by (file, function, target).
    """
    sinks = context_map.get("sinks")
    if not isinstance(sinks, list):
        sinks = []
        context_map["sinks"] = sinks

    existing: set[tuple] = set()
    for s in sinks:
        if not isinstance(s, dict):
            continue
        existing.add((s.get("file", ""), s.get("function", ""), s.get("target", "")))

    added = 0
    for sink in result.direct_sinks:
        key = (sink.file, sink.function, sink.target)
        if key not in existing:
            existing.add(key)
            # ``source`` marks machine provenance: the size-budget
            # enforcer may shed these (regenerable by re-running this
            # enricher), and only stamped entries are candidates.
            sinks.append({
                "file": sink.file,
                "function": sink.function,
                "target": sink.target,
                "direct": sink.direct,
                "source": "mechanical",
            })
            added += 1

        target_key = ("", sink.target, sink.target)
        if target_key not in existing:
            existing.add(target_key)
            sinks.append({
                "file": "",
                "function": sink.target,
                "target": sink.target,
                "direct": True,
                "source": "mechanical",
            })
            added += 1

    if added:
        logger.info("sink enrichment: added %d entries to sinks array", added)
    return added


def _sink_detail_index(
    context_map: dict[str, Any],
) -> tuple:
    """(sink_details list, {(file, name)} and {(file, line)} dedup sets)."""
    sink_details = context_map.get("sink_details")
    if not isinstance(sink_details, list):
        # None, or an LLM-shape-drifted scalar/string: the merge below
        # appends, so normalise to a list rather than crash the stage.
        sink_details = []
        context_map["sink_details"] = sink_details
    by_name: set[tuple] = set()
    by_line: set[tuple] = set()
    for sd in sink_details:
        if not isinstance(sd, dict):
            continue
        by_name.add((sd.get("file", ""), sd.get("name", "")))
        by_line.add((sd.get("file", ""), sd.get("line") or 0))
    return sink_details, by_name, by_line


def _append_flat_sink(
    context_map: dict[str, Any],
    *,
    file: str,
    function: str,
    target: str,
    direct: bool,
) -> None:
    """Append to the flat ``sinks`` array with dedup."""
    sinks = context_map.setdefault("sinks", [])
    if not isinstance(sinks, list):
        sinks = []
        context_map["sinks"] = sinks
    for s in sinks:
        if isinstance(s, dict) and (
            s.get("file", ""), s.get("function", ""), s.get("target", ""),
        ) == (file, function, target):
            return
    sinks.append({
        "file": file,
        "function": function,
        "target": target,
        "direct": direct,
    })


def _merge_heuristic_sinks(
    context_map: dict[str, Any],
    result: SinkDiscoveryResult,
    call_graphs: dict[str, Any],
) -> int:
    """Merge audit's heuristic project-sink discoveries into the catalog.

    Runs ``core.audit.sink_heuristics.discover_project_sinks`` over the
    taxonomy result + call graphs and merges HIGH/MEDIUM-confidence
    wrapper/naming/side-effect sinks with ``source: "heuristic"``.
    """
    try:
        from core.audit.sink_heuristics import discover_project_sinks
    except ImportError:
        return 0

    heuristics = discover_project_sinks(result, call_graphs)
    if not heuristics.discovered:
        return 0

    sink_details, by_name, _ = _sink_detail_index(context_map)
    next_id = _next_sink_id(sink_details)
    added = 0
    for sink in heuristics.discovered:
        if sink.confidence not in _HEURISTIC_CONFIDENCES:
            continue
        key = (sink.file, sink.function)
        if key in by_name:
            continue
        wraps = ", ".join(sink.wraps) if sink.wraps else ""
        sink_details.append({
            "id": f"SINK-{next_id:03d}",
            "file": sink.file,
            "line": 0,
            "name": sink.function,
            "type": "project_sink",
            "dangerous_target": wraps,
            "source": "heuristic",
            "confidence": sink.confidence,
            "description": (
                f"Project sink wrapper: wraps {wraps} "
                f"({sink.caller_count} callers)"
                if wraps else
                f"Project sink ({sink.reason} heuristic, "
                f"{sink.caller_count} callers)"
            ),
        })
        _append_flat_sink(
            context_map,
            file=sink.file,
            function=sink.function,
            target=f"[project] {wraps}" if wraps else "[project]",
            direct=False,
        )
        by_name.add(key)
        next_id += 1
        added += 1

    if added:
        logger.info("sink enrichment: added %d heuristic project sinks", added)
    return added


def _merge_expanded_view_sinks(
    context_map: dict[str, Any],
    target_path: Path,
    *,
    source_inventory: dict | None = None,
) -> int:
    """Catalog dangerous calls only visible after macro expansion.

    For C-family files carrying ALL_CAPS macro invocations, expand the
    translation unit at fidelity 3 and scan the expanded text for
    taxonomy sink calls whose originating source line does NOT show the
    call — allocator/lock wrappers hidden behind macros. Bounded
    (EXPANDED_SINK_FILE_CAP files, EXPANDED_SINK_MAX_ADDED entries);
    degrades silently when the preprocessor toolchain is unavailable.
    """
    # Replace the previous operation, rather than accumulating stale snapshots.
    context_map["expanded_observations"] = []
    context_map["expanded_observation_loss"] = {"no_prepared_views": 1}
    try:
        from core.audit.preprocessor_view import expand_translation_unit
    except ImportError:
        return 0
    from core.inventory.sink_discovery import DANGEROUS_TARGETS

    c_targets = sorted(
        t for t in DANGEROUS_TARGETS if "." not in t and t.isidentifier()
    )
    if not c_targets:
        return 0
    call_re = re.compile(
        r"\b(" + "|".join(re.escape(t) for t in c_targets) + r")\s*\("
    )

    # The walk runs over the SCANNED (untrusted) target in the
    # unsandboxed parent: use the symlink-safe capped enumerator (a
    # hostile ``dir -> /`` symlink must not steer the walk across the
    # host fs) and cap each read (a planted multi-GB .c file must not
    # be loaded whole). Sorted for deterministic candidate selection
    # under the file cap, as the rglob-sorted predecessor was.
    from core.inventory._walk import iter_regular_files
    from core.source import read_text_capped

    candidates: list[tuple] = []
    try:
        source_files = sorted(iter_regular_files(target_path, _C_SUFFIXES))
    except OSError:
        return 0
    for f in source_files:
        if len(candidates) >= EXPANDED_SINK_FILE_CAP:
            break
        got = read_text_capped(f)
        if got is None:
            continue
        raw = got[0]
        if _MACRO_CALL_RE.search(raw):
            candidates.append((str(f.relative_to(target_path)), raw))

    if not candidates:
        return 0

    sink_details, _, by_line = _sink_detail_index(context_map)
    next_id = _next_sink_id(sink_details)
    raw_cache: dict[str, list[str] | None] = {
        rel: raw.splitlines() for rel, raw in candidates
    }
    added = 0
    capture_remaining = [8 * 1024 * 1024]

    for rel, _raw in candidates:
        if added >= EXPANDED_SINK_MAX_ADDED:
            break
        try:
            view = expand_translation_unit(
                target_path=target_path, file_path=rel,
            )
        except Exception:
            logger.debug("expansion failed for %s", rel, exc_info=True)
            loss = context_map["expanded_observation_loss"]
            loss["expanded_view_failed"] = loss.get("expanded_view_failed", 0) + 1
            continue
        if view is None or not view.ok:
            loss = context_map["expanded_observation_loss"]
            loss["expanded_view_unavailable"] = loss.get("expanded_view_unavailable", 0) + 1
            continue

        _append_prepared_expansion_observations(
            context_map, target_path, view, source_inventory=source_inventory,
            capture_remaining=capture_remaining)

        for idx, line in enumerate(view.lines(), start=1):
            if added >= EXPANDED_SINK_MAX_ADDED:
                break
            m = call_re.search(line)
            if not m:
                continue
            target = m.group(1)
            origin = view.origin_of(idx)
            if not origin:
                continue  # system header
            ofile, oline = origin
            orig_lines = _raw_lines_for(ofile, target_path, raw_cache)
            if orig_lines is None or not (0 < oline <= len(orig_lines)):
                continue
            if call_re.search(orig_lines[oline - 1]):
                continue  # visible in source-as-written — not macro-hidden
            if (ofile, oline) in by_line:
                continue
            sink_details.append({
                "id": f"SINK-{next_id:03d}",
                "file": ofile,
                "line": oline,
                "name": "",
                "type": _classify_sink_type(target),
                "dangerous_target": target,
                "source": "mechanical-expanded",
                "description": (
                    f"Calls {target} via macro expansion (fidelity-3 "
                    f"preprocessor view) — invisible in source-as-written"
                ),
            })
            _append_flat_sink(
                context_map,
                file="",
                function=target,
                target=target,
                direct=True,
            )
            by_line.add((ofile, oline))
            next_id += 1
            added += 1

    if added:
        logger.info(
            "sink enrichment: added %d macro-hidden sinks from the "
            "expanded view", added,
        )
    return added + len(context_map["expanded_observations"])


def _append_prepared_expansion_observations(
    context_map: dict, target_path: Path, view, *, source_inventory: dict | None,
    capture_remaining: list[int],
) -> None:
    """Observe an existing view without granting source or compiler authority.

    The inventory predates these anchored reads. Matching its hashes can bind
    candidate source attribution; it cannot prove those bytes were compiler inputs.
    """
    from dataclasses import asdict

    from core.audit.preprocessor_view import ExpandedView
    from core.inventory.expanded_graph import (
        ExpandedGraphObservations, ExpansionContext, observe_expanded_graph,
    )
    from core.json import dumps_canonical
    from core.source import read_contained_bytes

    envelopes = context_map["expanded_observations"]
    operation_loss = context_map["expanded_observation_loss"]
    operation_loss.pop("no_prepared_views", None)

    def lose(reason: str) -> None:
        operation_loss[reason] = operation_loss.get(reason, 0) + 1

    if len(envelopes) >= EXPANDED_OBSERVATION_VIEW_CAP:
        lose("consumer_view_budget")
        return

    def refused(reason: str) -> dict:
        return asdict(ExpandedGraphObservations(
            "refused", "", None, None, "", loss=((reason, 1),)))

    if source_inventory is None:
        envelope = refused("source_inventory_unavailable")
    elif (not isinstance(view, ExpandedView) or not isinstance(view.file_path, str)
          or not isinstance(view.source_files, (tuple, list))
          or len(view.source_files) > 64):
        envelope = refused("expanded_view_shape")
    else:
        try:
            paths = tuple(dict.fromkeys((view.file_path, *view.source_files)))
            if len(paths) > 64:
                envelope = refused("source_capture_budget")
            else:
                texts = {}
                capture_loss = None
                for path in paths:
                    # The anchored reader refuses traversal and symlink escape.
                    if capture_remaining[0] <= 0:
                        capture_loss = "source_capture_budget"
                        break
                    got = read_contained_bytes(
                        target_path, path, min(1024 * 1024, capture_remaining[0]))
                    if got is None or got[1]:
                        capture_loss = "source_capture_unavailable"
                        break
                    capture_remaining[0] -= len(got[0])
                    # Strict decode keeps inventory byte hashes meaningful.
                    texts[path] = got[0].decode("utf-8")
                if capture_loss:
                    envelope = refused(capture_loss)
                else:
                    language = "c" if view.file_path.endswith(".c") else "cpp"
                    envelope = asdict(observe_expanded_graph(
                        view, language=language, context=ExpansionContext(),
                        source_inventory=source_inventory, source_texts=texts,
                    ))
        except Exception:
            logger.debug("prepared expansion observation refused", exc_info=True)
            envelope = refused("consumer_observation_failed")

    remaining = max(0, EXPANDED_OBSERVATION_CALL_CAP - sum(
        len(row["observations"]) for row in envelopes))
    omitted = len(envelope["observations"]) - remaining
    if omitted > 0:
        envelope["observations"] = envelope["observations"][:remaining]
        envelope["loss"] = [*envelope["loss"], ("consumer_observation_budget", omitted)]
        envelope["status"] = "partial"
    # Bound serialised output across all TUs; even a refusal must fit.
    if len(dumps_canonical([*envelopes, envelope]).encode()) > EXPANDED_OBSERVATION_BYTE_CAP:
        lose("consumer_output_budget")
        return
    envelopes.append(envelope)


def _raw_lines_for(
    rel: str,
    target_path: Path,
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    if rel in cache:
        return cache[rel]
    # ``rel`` comes from preprocessor ``#line`` markers in the
    # target's own TUs — attacker-shaped. String-prefix containment
    # let a crafted marker escape to a SIBLING of the target
    # (``/tmp/target-evil`` passes ``startswith("/tmp/target")``);
    # the shared confine() does real containment. The capped read
    # keeps a marker pointed at a multi-GB file from being loaded
    # whole in the unsandboxed parent — the same hardening the
    # candidate walk above already has.
    from core.paths import confine
    from core.source import read_text_capped

    lines: list[str] | None = None
    candidate = confine(target_path, rel)
    if candidate is not None:
        got = read_text_capped(candidate)
        if got is not None:
            lines = got[0].splitlines()
    cache[rel] = lines
    return lines


def _import_audit_discovered_sinks(
    context_map: dict[str, Any],
    run_dir: Path,
) -> int:
    """Import an audit run's ``discovered-sinks.json`` into the catalog.

    Search order mirrors the cross-command bridges: co-located file
    first, then project siblings (``run_dir.parent``, newest first).
    Only HIGH/MEDIUM confidence discoveries are merged, with
    ``source: "audit-heuristic"`` provenance.
    """
    data = _find_discovered_sinks(run_dir)
    if not data:
        return 0

    sink_details, by_name, _ = _sink_detail_index(context_map)
    next_id = _next_sink_id(sink_details)
    added = 0
    for sink in data.get("discovered_sinks", []):
        if not isinstance(sink, dict):
            continue
        if sink.get("confidence") not in _HEURISTIC_CONFIDENCES:
            continue
        file = sink.get("file", "")
        name = sink.get("function", "")
        if not file or not name or (file, name) in by_name:
            continue
        wraps = ", ".join(sink.get("wraps", []) or [])
        sink_details.append({
            "id": f"SINK-{next_id:03d}",
            "file": file,
            "line": 0,
            "name": name,
            "type": "project_sink",
            "dangerous_target": wraps,
            "source": "audit-heuristic",
            "confidence": sink.get("confidence", ""),
            "description": (
                f"Audit-discovered project sink "
                f"({sink.get('reason', 'heuristic')}"
                + (f", wraps {wraps}" if wraps else "")
                + ")"
            ),
        })
        _append_flat_sink(
            context_map,
            file=file,
            function=name,
            target=f"[project] {wraps}" if wraps else "[project]",
            direct=False,
        )
        by_name.add((file, name))
        next_id += 1
        added += 1

    if added:
        logger.info(
            "sink enrichment: imported %d audit-discovered sinks", added,
        )
    return added


def _merge_iris_sinks(
    context_map: dict[str, Any],
    sink_names: Any,
) -> int:
    """Merge promoted IRIS taint-spec sinks into the catalog.

    Each name is a project-specific sink function from the persistent
    IRIS store; entries are marked ``source: "iris"``.
    """
    sink_details, by_name, _ = _sink_detail_index(context_map)
    known_names = {name for _file, name in by_name}
    next_id = _next_sink_id(sink_details)
    added = 0
    for fn in sorted(str(n) for n in sink_names if n):
        if fn in known_names:
            continue
        sink_details.append({
            "id": f"SINK-{next_id:03d}",
            "file": "",
            "line": 0,
            "name": fn,
            "type": "project_sink",
            "dangerous_target": fn,
            "source": "iris",
            "description": (
                "Promoted IRIS taint spec: project-specific sink"
            ),
        })
        _append_flat_sink(
            context_map, file="", function=fn, target=fn, direct=False,
        )
        known_names.add(fn)
        next_id += 1
        added += 1

    if added:
        logger.info("sink enrichment: added %d IRIS spec sinks", added)
    return added


def _find_discovered_sinks(run_dir: Path) -> dict[str, Any] | None:
    """Locate discovered-sinks.json: co-located, then project siblings.

    Siblings pass the recorded-target gate — the pre-fix raw
    newest-first parent scan merged another TARGET's audit sink
    catalog into this target's context map whenever standalone runs
    shared the out root, poisoning /understand → /validate.
    """
    candidates = [run_dir / "discovered-sinks.json"]
    parent = run_dir.parent
    own_target = None
    try:
        from core.run.metadata import load_run_metadata
        meta = load_run_metadata(run_dir)
        own_target = ((meta or {}).get("target_path")
                      if isinstance(meta, dict) else None)
    except Exception:  # noqa: BLE001 — gate degrades to legacy
        own_target = None
    try:
        if parent.is_dir():
            from core.orchestration.run_discovery import (
                recorded_target_matches,
            )

            def _mtime_ns(p: Path) -> int:
                try:
                    return p.stat().st_mtime_ns
                except OSError:
                    return -1

            # Newest first by mtime — a lexicographic-descending NAME
            # sort only matches recency for timestamp-named dirs, and
            # project-mode run dirs carry arbitrary names.
            for sibling in sorted(parent.iterdir(), key=_mtime_ns,
                                  reverse=True):
                if sibling == run_dir or not sibling.is_dir():
                    continue
                if own_target and not recorded_target_matches(
                        sibling, own_target):
                    continue
                candidates.append(sibling / "discovered-sinks.json")
    except OSError:
        pass

    for path in candidates:
        try:
            if not path.is_file():
                continue
            data = load_json(path, max_bytes=_MAX_SINKS_BYTES)
            if isinstance(data, dict) and data.get("discovered_sinks"):
                return data
        except OSError:
            continue
    return None


def _next_sink_id(sink_details: list) -> int:
    """Find the next available SINK-NNN id number."""
    max_id = 0
    for sd in sink_details:
        if not isinstance(sd, dict):
            continue
        sid = sd.get("id")
        # LLM-authored maps render ids as ints or other scalars; only
        # string ids can carry the SINK-NNN scheme — skip the rest
        # rather than crash the enrichment stage.
        if not isinstance(sid, str):
            continue
        if sid.startswith("SINK-"):
            try:
                max_id = max(max_id, int(sid[5:]))
            except ValueError:
                pass
    return max_id + 1


def _classify_sink_type(target: str) -> str:
    """Map a dangerous target to a sink type category."""
    shell_targets = {
        "os.execute", "os.system", "os.popen", "io.popen",
        "subprocess.call", "subprocess.run", "subprocess.Popen",
        "subprocess.check_output", "subprocess.check_call",
        "popen", "system", "nixio.exec", "nixio.execp",
        "Kernel.system", "Kernel.exec", "exec.Command",
        "os/exec.Command",
        "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "WinExec",
    }
    code_exec_targets = {
        "eval", "loadstring", "dofile", "loadfile",
    }
    deser_targets = {
        "pickle.loads", "pickle.load", "yaml.load", "marshal.loads",
    }
    exec_targets = {
        "execl", "execle", "execlp", "execv", "execve", "execvp",
        "execvpe", "fexecve", "posix_spawn", "posix_spawnp",
        "CreateProcessA", "CreateProcessW",
        "CreateProcessAsUserA", "CreateProcessAsUserW",
        "CreateProcessWithLogonW",
    }

    if target in shell_targets:
        return "shell_execution"
    if target in code_exec_targets:
        return "code_execution"
    if target in deser_targets:
        return "deserialization"
    if target in exec_targets:
        return "process_execution"
    return "dangerous_call"


def _merge_prepared_expanded_graph(
    context_map: dict, view, *, language: str, context, source_inventory: dict, source_texts,
) -> dict:
    """Return a map with a separate, bounded prepared-expansion evidence lane.

    Uses only the caller's already prepared view and captured source bytes. No
    discovery or compiler invocation occurs here. Consumers must explicitly query
    this envelope; source calls, sink authority and review credit are unchanged.
    """
    from core.inventory.expanded_graph import merge_expanded_graph, observe_expanded_graph

    evidence = observe_expanded_graph(
        view, language=language, context=context,
        source_inventory=source_inventory, source_texts=source_texts,
    )
    return merge_expanded_graph(context_map, evidence)
