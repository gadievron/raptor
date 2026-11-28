"""Ingest /understand artefacts into the internal graph store.
Truncation or ambiguous identity must be reported in the log and in
the snapshot's ``props_json.ingest`` metadata. Partial memory must never
be silently presented as complete.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import sys
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from core.json import load_json as _load_json_uncapped
from core.security.capped_read import read_capped

# Run-dir artifacts are producer-written but live beside scanned-tree
# output; a runaway or hostile artifact must cost a skipped ingest,
# not memory. Same ceiling as the coverage readers
# (core.coverage.record.RUN_ARTIFACT_MAX_BYTES).
from core.coverage.record import RUN_ARTIFACT_MAX_BYTES as _ARTIFACT_MAX_BYTES


def load_json(path, **kwargs):
    """Module-wide capped load_json: every ingest reader takes the
    shared run-artifact budget unless the caller overrides it."""
    kwargs.setdefault("max_bytes", _ARTIFACT_MAX_BYTES)
    return _load_json_uncapped(path, **kwargs)


from .schema import (
    EDGE_KINDS,
    EDGE_PROVENANCE_LLM,
    NODE_KINDS,
    content_hash,
    function_ref,
    json_dumps,
    short_hash,
    snapshot_id as make_snapshot_id,
    stable_edge_id,
    stable_key,
    stable_node_id,
    utc_now_iso,
)
from .store import (
    INGEST_SKIP_EXCEPTIONS,
    graph_path_for_run,
    graph_sidecar_paths,
    graph_write_txn,
    open_graph,
    remove_graph_db,
)


def ingest_run(run_dir: Path, target_path: Optional[str] = None,
               *, graph_path: Optional[Path] = None) -> Optional[Path]:
    """Best-effort ingest of a run directory.

    Returns the graph path when something was ingested, otherwise
    ``None``. Sibling envelope like every newer producer: shape
    guards, one immediate transaction, junk artifacts cost a skipped
    ingest — never a crash into the caller. ``graph_path`` pins the
    destination store (rebuild uses it); default resolution rides
    :func:`graph_path_for_run`.
    """
    run_dir = Path(run_dir)
    # Accessor read (sharded layout + flock): junk shapes read as {}
    # — not a reason to drop the other artifacts, but they must never
    # reach .get() calls.
    from core.inventory import read_checklist
    checklist = read_checklist(run_dir)
    context_map = load_json(run_dir / "context-map.json")
    variants = load_json(run_dir / "variants.json")
    trace_paths = sorted(run_dir.glob("flow-trace-*.json"))
    result_paths = [run_dir / "hunt-result.json", run_dir / "trace-result.json"]

    if not any([isinstance(context_map, dict), isinstance(variants, (dict, list)), trace_paths, any(p.exists() for p in result_paths)]):
        return None

    # Shape-guarded pre-envelope reads: a truthy non-dict context-map
    # (or a non-dict meta) must not AttributeError out of the function
    # before the ingest envelope even opens.
    meta = context_map.get("meta") if isinstance(context_map, dict) else None
    target = str(
        target_path
        or checklist.get("target_path")
        or (meta.get("target", "") if isinstance(meta, dict) else "")
        or ""
    )
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)
    checklist_hash = _hash_json(checklist)
    snap_id = make_snapshot_id(target, checklist_hash, str(run_dir.resolve()))

    # Load artifact JSON and compute sha256 digests BEFORE opening the
    # write transaction: multi-second file reads/hashes inside it hold
    # the write lock against every concurrent reader for their whole
    # duration.
    traces = [(tp, load_json(tp)) for tp in trace_paths]
    results = [(rp, load_json(rp)) for rp in result_paths]
    digests = {
        path: _artifact_digest(path)
        for path in [
            run_dir / "context-map.json",
            *trace_paths,
            run_dir / "variants.json",
            *result_paths,
        ]
        if path.exists()
    }

    try:
        with graph_write_txn(graph_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO snapshots
                (id, target_path, target_hash, git_sha, checklist_hash, created_at, producer_run, props_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snap_id,
                    target,
                    _target_hash(checklist),
                    str(checklist.get("git_sha") or checklist.get("commit") or ""),
                    checklist_hash,
                    utc_now_iso(),
                    str(run_dir.resolve()),
                    json_dumps({"total_files": checklist.get("total_files"), "total_items": checklist.get("total_items")}),
                ),
            )
            _ingest_checklist(conn, snap_id, checklist)
            if isinstance(context_map, dict):
                _ingest_context_map(conn, snap_id, context_map)
                cm_path = run_dir / "context-map.json"
                _artifact(conn, snap_id, "context_map", cm_path, run_dir,
                          digest=digests.get(cm_path, ""))
            for trace_path, trace in traces:
                if isinstance(trace, dict):
                    _ingest_flow_trace(conn, snap_id, trace)
                    _artifact(conn, snap_id, "flow_trace", trace_path, run_dir,
                              digest=digests.get(trace_path, ""))
            if variants is not None:
                _ingest_variants(conn, snap_id, variants)
                v_path = run_dir / "variants.json"
                _artifact(conn, snap_id, "variants", v_path, run_dir,
                          digest=digests.get(v_path, ""))
            for path, result in results:
                if isinstance(result, dict):
                    _ingest_multimodel_result(conn, snap_id, result)
                    _artifact(conn, snap_id, result.get("mode") or path.stem, path, run_dir,
                              digest=digests.get(path, ""))
    except INGEST_SKIP_EXCEPTIONS as exc:
        print(f"graph: understand ingest skipped ({exc})", file=sys.stderr)
        return None
    return graph_path


def _hash_json(value: Any) -> str:
    return hashlib.sha256(json_dumps(value).encode("utf-8", "surrogateescape")).hexdigest()


def _target_hash(checklist: dict[str, Any]) -> str:
    file_hashes = []
    for f in checklist.get("files") or []:
        if isinstance(f, dict) and f.get("path") and f.get("sha256"):
            file_hashes.append((f["path"], f["sha256"]))
    return _hash_json(file_hashes)


# Warn once per unknown kind per process: a producer drifting off the
# schema vocabulary degrades loudly, not per-row.
_UNKNOWN_KINDS_WARNED: set[str] = set()


def _validate_kind(kind: str, vocabulary: set[str], what: str) -> None:
    """Warn-tier write validation against the schema vocabulary.

    The row is still written — breaking ingest (or silently dropping
    rows) over a vocabulary miss would be worse than the miss — but an
    unqueryable kind no longer enters the store silently.
    """
    if kind in vocabulary or kind in _UNKNOWN_KINDS_WARNED:
        return
    _UNKNOWN_KINDS_WARNED.add(kind)
    print(
        f"graph: {what} kind {kind!r} is not in the schema vocabulary; "
        "written but no query reads it — extend core.understand_graph."
        "schema or fix the producer",
        file=sys.stderr,
    )


def _upsert_node(conn, snapshot_id: str, kind: str, key: str, props: dict[str, Any]) -> str:
    _validate_kind(kind, NODE_KINDS, "node")
    file = str(props.get("file") or props.get("path") or "")
    line = _int_or_none(props.get("line") or props.get("line_start") or props.get("start_line"))
    line_end = _int_or_none(props.get("line_end") or props.get("end_line"))
    name = str(props.get("name") or props.get("id") or props.get("entry") or props.get("type") or "")
    node_id = stable_node_id(kind, snapshot_id, key)
    node_stable_key = stable_key(kind, key)
    conn.execute(
        """
        INSERT INTO nodes (id, kind, stable_key, name, file, line_start, line_end, snapshot_id, props_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            kind=excluded.kind,
            stable_key=excluded.stable_key,
            name=excluded.name,
            file=excluded.file,
            line_start=excluded.line_start,
            line_end=excluded.line_end,
            snapshot_id=excluded.snapshot_id,
            stale=0,
            props_json=excluded.props_json
        """,
        (node_id, kind, node_stable_key, name, file, line, line_end, snapshot_id, json_dumps(props)),
    )
    return node_id


def _upsert_edge(conn, snapshot_id: str, kind: str, src_id: str, dst_id: str, *, confidence: str = "", evidence: Any = None, props: Any = None, provenance: str = EDGE_PROVENANCE_LLM) -> str:
    """Upsert one edge row.

    ``provenance`` defaults to ``llm``: the in-place upsert lanes
    ingest run artifacts whose reachability claims are LLM-authored
    (/understand output and its derivatives). Mechanical provenance is
    opt-in per call site and grants nothing by itself — verdict-feeding
    consumers additionally require a verifying integrity token, which
    only the batched call-edge lane mints.
    """
    _validate_kind(kind, EDGE_KINDS, "edge")
    edge_id = stable_edge_id(kind, src_id, dst_id, evidence or props or "")
    conn.execute(
        """
        INSERT INTO edges (id, src_id, dst_id, kind, confidence, snapshot_id, evidence_json, props_json, provenance)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            confidence=excluded.confidence,
            snapshot_id=excluded.snapshot_id,
            stale=0,
            evidence_json=excluded.evidence_json,
            props_json=excluded.props_json,
            provenance=excluded.provenance
        """,
        (edge_id, src_id, dst_id, kind, confidence, snapshot_id, json_dumps(evidence), json_dumps(props), provenance),
    )
    return edge_id


def _graph_evidence(source: str, section: str, item: dict[str, Any], *, confidence: str = "") -> dict[str, Any]:
    return {
        "oracle": "understand",
        "source": source,
        "section": section,
        "confidence": confidence or str(item.get("confidence") or item.get("severity") or "candidate"),
        "confirmed": bool(item.get("confirmed")),
        "reproducible": False,
        "cwe": item.get("cwe") or item.get("cwe_id") or item.get("cwes") or [],
    }


def _with_graph_evidence(source: str, section: str, item: dict[str, Any]) -> dict[str, Any]:
    props = dict(item)
    props.setdefault("graph_evidence", _graph_evidence(source, section, props))
    return props


def _ingest_checklist(conn, snapshot_id: str, checklist: dict[str, Any]) -> None:
    for f in checklist.get("files") or []:
        if not isinstance(f, dict):
            continue
        path = f.get("path")
        if not path:
            continue
        file_id = _upsert_node(conn, snapshot_id, "file", path, f)
        for item in (f.get("items") or f.get("functions") or []):
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not name:
                continue
            props = dict(item)
            props.setdefault("file", path)
            fn_id = _upsert_node(conn, snapshot_id, "function", function_ref(path, name), props)
            _upsert_edge(conn, snapshot_id, "CONTAINS", file_id, fn_id)


def _ingest_context_map(conn, snapshot_id: str, context_map: dict[str, Any]) -> None:
    ids: dict[str, str] = {}
    for kind, section in (
        ("entry_point", "entry_points"),
        ("source", "sources"),
        ("trust_boundary", "trust_boundaries"),
        ("trust_boundary", "boundary_details"),
        ("sink", "sinks"),
        ("sink", "sink_details"),
        ("finding", "hardcoded_secrets"),
    ):
        for entry in _list(context_map.get(section)):
            key = entry.get("id") or entry.get("name") or entry.get("entry") or entry.get("location") or short_hash(entry)
            props = _with_graph_evidence("context-map.json", section, entry)
            props["_context_section"] = section
            node_id = _upsert_node(conn, snapshot_id, kind, key, props)
            if entry.get("id"):
                ids[str(entry["id"])] = node_id

    for i, flow in enumerate(_list(context_map.get("unchecked_flows"))):
        key = flow.get("id") or f"unchecked-flow-{i + 1}:{flow.get('entry_point')}->{flow.get('sink')}"
        flow_props = _with_graph_evidence("context-map.json", "unchecked_flows", flow)
        flow_id = _upsert_node(conn, snapshot_id, "unchecked_flow", key, flow_props)
        entry_id = ids.get(str(flow.get("entry_point") or ""))
        sink_id = ids.get(str(flow.get("sink") or ""))
        evidence = _graph_evidence("context-map.json", "unchecked_flows", flow)
        evidence["flow"] = flow
        if entry_id:
            _upsert_edge(conn, snapshot_id, "HAS_SOURCE", flow_id, entry_id, evidence=evidence)
        if sink_id:
            _upsert_edge(conn, snapshot_id, "HAS_SINK", flow_id, sink_id, evidence=evidence)
        if entry_id and sink_id:
            _upsert_edge(
                conn,
                snapshot_id,
                "REACHES",
                entry_id,
                sink_id,
                evidence=evidence,
                confidence=str(flow.get("confidence") or flow.get("severity") or "candidate"),
            )

    # Dependency imports — create dependency nodes + IMPORTS edges.
    for imp in _list(context_map.get("imports")):
        module = imp.get("module") or imp.get("name")
        imp_file = imp.get("file") or ""
        if not module:
            continue
        dep_id = _upsert_node(conn, snapshot_id, "dependency", module, {
            "name": module, "file": imp_file,
            "line": imp.get("line"),
        })
        file_key = stable_key("file", imp_file)
        file_row = conn.execute(
            "SELECT id FROM nodes WHERE stable_key=? AND stale=0 AND snapshot_id=? LIMIT 1",
            (file_key, snapshot_id),
        ).fetchone()
        if file_row:
            _upsert_edge(conn, snapshot_id, "IMPORTS", file_row["id"], dep_id,
                          evidence={"source": "context-map.json", "section": "imports"})


def _ingest_flow_trace(conn, snapshot_id: str, trace: dict[str, Any]) -> None:
    trace_props = _with_graph_evidence("flow-trace", "flow_trace", trace)
    trace_id = _upsert_node(conn, snapshot_id, "flow_trace", trace.get("id") or trace.get("name") or short_hash(trace), trace_props)
    prev = trace_id
    for step in _list(trace.get("steps")):
        key = f"{trace.get('id', 'trace')}::{step.get('step')}::{step.get('definition') or step.get('call_site') or short_hash(step)}"
        step_props = _with_graph_evidence("flow-trace", "steps", step)
        step_id = _upsert_node(conn, snapshot_id, "trace_step", key, step_props)
        _upsert_edge(conn, snapshot_id, "DERIVED_FROM", step_id, trace_id, evidence=step_props)
        if prev != trace_id:
            _upsert_edge(conn, snapshot_id, "REACHES", prev, step_id, evidence=step_props, confidence=str(step.get("confidence") or ""))
        prev = step_id


def _ingest_variants(conn, snapshot_id: str, variants: Any) -> None:
    items: Iterable[Any]
    if isinstance(variants, dict):
        items = variants.get("variants") or variants.get("items") or variants.get("matches") or []
    elif isinstance(variants, list):
        items = variants
    else:
        items = []
    for i, item in enumerate(items):
        if isinstance(item, dict):
            props = _with_graph_evidence("variants.json", "variants", item)
            _upsert_node(conn, snapshot_id, "variant", item.get("id") or item.get("file") or f"variant-{i + 1}", props)


def _ingest_multimodel_result(conn, snapshot_id: str, result: dict[str, Any]) -> None:
    mode = result.get("mode") or "understand"
    for i, item in enumerate(result.get("items") or []):
        if isinstance(item, dict):
            kind = "variant" if mode == "hunt" else "flow_trace"
            props = _with_graph_evidence(f"{mode}-result", "items", item)
            _upsert_node(conn, snapshot_id, kind, item.get("id") or f"{mode}-{i + 1}", props)


def _artifact_digest(path: Path) -> str:
    """sha256 of an artifact file, bounded by the shared budget
    (oversized/unreadable degrade to an empty digest)."""
    raw = read_capped(path, _ARTIFACT_MAX_BYTES)
    if raw is None:
        return ""
    return hashlib.sha256(raw).hexdigest()


def _artifact(conn, snapshot_id: str, kind: str, path: Path, run_dir: Path,
              digest: str | None = None) -> None:
    """Record an artifact row. Pass ``digest`` when calling inside a
    write transaction — hashing the file there holds the write lock
    through the whole read."""
    if not path.exists():
        return
    if digest is None:
        digest = _artifact_digest(path)
    conn.execute(
        """
        INSERT OR REPLACE INTO artifacts
        (id, kind, path, run_dir, snapshot_id, sha256, created_at, props_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"artifact:{short_hash(str(path.resolve()))}",
            kind,
            str(path.resolve()),
            str(run_dir.resolve()),
            snapshot_id,
            digest,
            utc_now_iso(),
            "{}",
        ),
    )


def _scan_snapshot_id(run_dir: Path, target: str, findings: list) -> str:
    """One identity constructor for ingest and exact-snapshot consumers."""
    return make_snapshot_id(target, _hash_json(findings), str(Path(run_dir).resolve()))


def ingest_scan_findings(run_dir: Path, target_path: Optional[str] = None,
                         *, graph_path: Optional[Path] = None,
                         findings: Any = None) -> Optional[Path]:
    """Ingest /scan or /agentic findings into the graph.

    Creates scan_finding nodes linked to function nodes via AFFECTS edges.
    Reads findings.json — the findings artifact scan-family runs write.
    """
    run_dir = Path(run_dir)
    if findings is None:
        findings = load_json(run_dir / "findings.json")
    if isinstance(findings, dict):
        findings = findings.get("findings")
    if not findings or not isinstance(findings, list):
        return None

    target = _resolve_ingest_target(run_dir, target_path, "scan")
    if not target:
        return None
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)
    snap_id = _scan_snapshot_id(run_dir, target, findings)

    try:
        with graph_write_txn(graph_path) as conn:
            _upsert_snapshot(conn, snap_id, target, run_dir, producer="scan")
            from .queries import _latest_snapshot, _stale_files_for_snapshot
            snapshot = _latest_snapshot(conn, target, producer="understand")
            stale_files = (_stale_files_for_snapshot(conn, snapshot, target)
                           if snapshot else set())
            for f in _list(findings):
                f = dict(f)
                meta = f.get("metadata")
                meta = meta if isinstance(meta, dict) else {}
                fn_name = str(f.get("function") or f.get("function_name")
                              or meta.get("name") or f.get("name") or "?")
                file_path = str(f.get("file") or f.get("file_path") or f.get("path") or "?")
                from core.paths import strip_file_uri
                file_path = strip_file_uri(file_path)
                if Path(file_path).is_absolute():
                    try:
                        file_path = str(Path(file_path).relative_to(Path(target)))
                    except ValueError:
                        pass
                f["file"] = file_path
                line = _int_or_none(f.get("line") or f.get("startLine") or f.get("start_line"))
                f["line"] = line
                fn_key = stable_key("function", function_ref(file_path, fn_name))
                # A project may contain multiple targets and older revisions
                # with identical function names. Link only into this target's
                # latest /understand snapshot, never an arbitrary first row.
                fn_row = None
                if snapshot and file_path not in stale_files:
                    fn_row = conn.execute(
                        "SELECT id FROM nodes WHERE stable_key=? AND stale=0 AND snapshot_id=? LIMIT 1",
                        (fn_key, snapshot["id"]),
                    ).fetchone()
                    if fn_row is None and line is not None:
                        candidates = conn.execute(
                            "SELECT id, name FROM nodes WHERE kind='function' AND file=? "
                            "AND snapshot_id=? AND stale=0 AND line_start<=? AND line_end>=?",
                            (file_path, snapshot["id"], line, line),
                        ).fetchall()
                        if len(candidates) == 1:
                            fn_row = candidates[0]
                            fn_name = fn_row["name"]
                f["function"] = fn_name
                key = f"{f.get('rule_id', '?')}::{file_path}::{fn_name}::{content_hash(f)}"
                node_id = _upsert_node(conn, snap_id, "scan_finding", key, f)
                if fn_row:
                    _upsert_edge(conn, snap_id, "AFFECTS", node_id, fn_row["id"])
    except INGEST_SKIP_EXCEPTIONS as exc:
        print(f"graph: scan ingest skipped ({exc})", file=sys.stderr)
        return None
    return graph_path


def ingest_codeql_sarif(run_dir: Path, target_path: Optional[str] = None,
                        *, graph_path: Optional[Path] = None) -> Optional[Path]:
    """Ingest CodeQL SARIF results into the graph.

    Creates codeql_result nodes. SARIF codeFlows are mapped to TAINTS edges.
    """
    run_dir = Path(run_dir)
    sarif_paths = sorted(run_dir.glob("*.sarif")) + sorted(run_dir.glob("*.sarif.json"))
    if not sarif_paths:
        return None

    target = _resolve_ingest_target(run_dir, target_path, "codeql")
    if not target:
        return None
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)
    ingested = False

    for sarif_path in sarif_paths:
        sarif = load_json(sarif_path)
        if not isinstance(sarif, dict):
            continue
        for run_data in sarif.get("runs") or []:
            if not isinstance(run_data, dict):
                continue
            results = run_data.get("results") or []
            if not results:
                continue
            snap_id = make_snapshot_id(target, _hash_json(results), str(sarif_path.resolve()))
            try:
                with graph_write_txn(graph_path) as conn:
                    _upsert_snapshot(conn, snap_id, target, run_dir, producer="codeql")
                    for result in results:
                        if not isinstance(result, dict):
                            continue
                        _ingest_sarif_result(conn, snap_id, result)
                ingested = True
            except INGEST_SKIP_EXCEPTIONS as exc:
                print(f"graph: codeql ingest skipped ({exc})", file=sys.stderr)
                continue
    return graph_path if ingested else None


def ingest_validation_outcomes(run_dir: Path, target_path: Optional[str] = None,
                               *, graph_path: Optional[Path] = None) -> Optional[Path]:
    """Ingest /validate outcomes into the graph.

    Creates verified_outcome nodes linked to findings via VALIDATES
    edges. A VALIDATES edge is suppression authority — it retires the
    joined path from ``coverage_residual`` — and the outcomes file
    lives in the target-writable run dir, so every row is verified
    against this run's MAC binding
    (``journal_mac.validation_outcome_provenance``) before any edge
    mints. Unverified rows (pre-stamp legacy, planted, edited, or
    replayed from another run's file) still mint their
    ``verified_outcome`` node as examination telemetry, with the
    graded ``provenance`` tier recorded in props for query-side
    filters, but never a VALIDATES edge: the path stays in the
    residual and re-earns on its next live /validate run, which
    stamps.

    The MAC alone is necessary but not sufficient: only a TERMINAL
    validated status (``TERMINAL_VALIDATED_STATUSES`` — the confirm
    family plus receipted rule-outs) mints a VALIDATES edge. A
    verified row whose status is non-terminal (``inconclusive``, a
    ``*_unverified`` quarantine tier) records that the finding was
    looked at, not that the path was resolved — suppressing the
    residual on it would retire a path nothing actually validated.
    The writer already withholds the stamp from unanchored terminal
    claims; this gate is the belt for rows minted by older writers.
    """
    from core.coverage import journal_mac
    from core.status import normalize_status
    from core.witness.provenance import TERMINAL_VALIDATED_STATUSES

    run_dir = Path(run_dir)
    outcomes = load_json(run_dir / "validation-outcomes.json")
    if not outcomes or not isinstance(outcomes, list):
        return None

    target = _resolve_ingest_target(run_dir, target_path, "validation")
    if not target:
        return None
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)
    snap_id = make_snapshot_id(target, _hash_json(outcomes), str(run_dir.resolve()))

    try:
        with graph_write_txn(graph_path) as conn:
            _upsert_snapshot(conn, snap_id, target, run_dir, producer="validate")
            from .queries import _latest_snapshot
            # Display finding ids may repeat across targets and revisions.
            # Resolve each kind only within this target's current producer
            # snapshot, using the same scope as the graph read lanes.
            finding_snapshots = {
                kind: _latest_snapshot(conn, target, producer=producer)
                for kind, producer in (
                    ("scan_finding", "scan"),
                    ("codeql_result", "codeql"),
                    ("unchecked_flow", "understand"),
                )
            }
            run_binding = journal_mac.audit_log_run_binding(run_dir)
            unverified_refs = 0
            non_terminal_refs = 0
            for outcome in _list(outcomes):
                status = str(outcome.get("status") or outcome.get("verdict") or "inconclusive")
                finding_ref = outcome.get("finding_id") or outcome.get("finding") or ""
                provenance = journal_mac.validation_outcome_provenance(
                    outcome, run_binding)
                key = f"{status}::{finding_ref}::{content_hash(outcome)}"
                props = dict(outcome)
                props["status"] = status
                # Set AFTER dict(outcome): the row is attacker-shaped,
                # so a planted "provenance" key must never survive into
                # the graded field query-side filters trust.
                props["provenance"] = provenance
                vo_id = _upsert_node(conn, snap_id, "verified_outcome", key, props)
                if finding_ref and provenance != journal_mac.ROW_VERIFIED:
                    # Telemetry node only — no suppression authority.
                    unverified_refs += 1
                    continue
                if (finding_ref
                        and (normalize_status(status) or "")
                        not in TERMINAL_VALIDATED_STATUSES):
                    # Verified but non-terminal: the row attests
                    # examination, not resolution — no VALIDATES edge,
                    # the path stays in the residual.
                    non_terminal_refs += 1
                    continue
                if finding_ref:
                    # Exact-identity join, never substring LIKE: a short
                    # or numeric finding id used to substring-match an
                    # unrelated unchecked_flow, minting a VALIDATES edge
                    # that falsely suppressed a never-validated path from
                    # coverage_residual (the query-side comment there
                    # names this exact idiom). Identity = the composed
                    # stable_key or a props-extracted id; a rule id shared
                    # across findings is NOT an identity, so no exact
                    # match mints no edge. The props extracts CAST to
                    # TEXT: a JSON integer id (7) must equal the ref
                    # string ('7') instead of silently never joining.
                    ref = str(finding_ref)
                    for kind, snapshot in finding_snapshots.items():
                        if snapshot is None:
                            continue
                        row = conn.execute(
                            """
                            SELECT id FROM nodes
                            WHERE kind=? AND stale=0 AND snapshot_id=?
                              AND (stable_key=?
                                   OR CAST(json_extract(props_json, '$.id') AS TEXT)=?
                                   OR CAST(json_extract(props_json, '$.finding_id') AS TEXT)=?)
                            LIMIT 1
                            """,
                            (kind, snapshot["id"], stable_key(kind, ref), ref, ref),
                        ).fetchone()
                        if row:
                            _upsert_edge(conn, snap_id, "VALIDATES", vo_id, row["id"])
        if unverified_refs:
            print(
                f"graph: validation ingest: {unverified_refs} outcome "
                f"row(s) without run-bound provenance — recorded as "
                f"telemetry, VALIDATES suppression withheld (affected "
                f"paths stay in the residual; a live /validate re-earns "
                f"and stamps)",
                file=sys.stderr,
            )
        if non_terminal_refs:
            print(
                f"graph: validation ingest: {non_terminal_refs} outcome "
                f"row(s) with a non-terminal status — recorded as "
                f"telemetry, VALIDATES suppression withheld (only a "
                f"terminal validated verdict retires a path from the "
                f"residual)",
                file=sys.stderr,
            )
    except INGEST_SKIP_EXCEPTIONS as exc:
        print(f"graph: validation ingest skipped ({exc})", file=sys.stderr)
        return None
    return graph_path


def ingest_audit_hypotheses(run_dir: Path, target_path: Optional[str] = None,
                            *, graph_path: Optional[Path] = None) -> Optional[Path]:
    """Ingest /audit review-journal rows into the graph.

    The vocabulary is derived from the journal's REAL producer
    (core.coverage.journal.ReviewJournalEntry via append_entry):
    hypotheses live in each row's nested ``hypotheses`` list and tool
    receipts in ``evidence_tools``. The pre-fix dispatch keyed on a
    ``type``/``kind`` field no producer writes, so every real journal
    ingested 0 nodes while still committing an empty producer='audit'
    snapshot — the only rows it COULD ingest were planted ones.

    Rows load through the journal subsystem's own tolerant reader
    (per-row quarantine — a torn tail from an interrupted append
    costs that row, never the whole ingest; size-capped like every
    other run-artifact read) and each minted node records the row's
    MAC provenance (verified / unstamped / tampered) so
    authority-tier consumers can filter; the graph's own grain is
    hint-tier prompt seeding. When nothing review-shaped ingests, the
    snapshot upsert rolls back — no junk empty snapshots in
    snapshot-ordered consumers.
    """
    from core.coverage import journal_mac
    from core.coverage.journal import JOURNAL_FILENAME, load_entries

    run_dir = Path(run_dir)
    if not (run_dir / JOURNAL_FILENAME).exists():
        return None

    target = _resolve_ingest_target(run_dir, target_path, "audit")
    if not target:
        return None
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)

    entries = load_entries(run_dir)
    if not entries:
        return None
    try:
        from core.coverage.journal_sidecar import hydrate_entry
    except ImportError:
        hydrate_entry = None  # type: ignore[assignment]

    snap_id = make_snapshot_id(
        target, _hash_json([e.to_dict() for e in entries]),
        str(run_dir.resolve()),
    )
    minted = 0
    conn = open_graph(graph_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        _upsert_snapshot(conn, snap_id, target, run_dir, producer="audit")
        for entry in entries:
            # Provenance graded on the row AS LOADED (a verified
            # slim-tier stub's token covers the stub, not the
            # hydrated view); THEN hydrate so the graph mints the
            # same hypothesis nodes it would have pre-slim.
            # Unresolvable stubs keep their inline view (tool_verdict
            # nodes still mint; that row's hypothesis nodes degrade
            # away with the offloaded field).
            provenance = journal_mac.entry_provenance(entry)
            if hydrate_entry is not None \
                    and getattr(entry, "body_offload", None):
                entry = hydrate_entry(run_dir, entry) or entry
            minted += _ingest_journal_row(
                conn, snap_id, entry, provenance)
        if not minted:
            conn.execute("ROLLBACK")
            return None
        conn.execute("COMMIT")
    except (sqlite3.Error, KeyError, TypeError, ValueError) as exc:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        print(f"graph: audit ingest skipped ({exc})", file=sys.stderr)
        return None
    finally:
        conn.close()
    return graph_path


def _ingest_journal_row(conn, snap_id: str, entry: Any, provenance: str) -> int:
    """Mint hypothesis + tool_verdict nodes from ONE producer row.

    Returns the number of nodes minted. Producer shape:
    ``hypotheses`` is a list of ``{mechanism, confidence, ...}``
    dicts; ``evidence_tools`` names the tools whose OUTPUT the
    verdict carries (the confirming receipt — never the dispatched
    union).
    """
    minted = 0
    fn_ref = function_ref(entry.file, entry.function)
    fn_key = stable_key("function", fn_ref)
    fn_row = conn.execute(
        "SELECT id FROM nodes WHERE stable_key=? AND stale=0 LIMIT 1",
        (fn_key,),
    ).fetchone()

    hyp_ids: list[str] = []
    for hypothesis in entry.hypotheses or []:
        if not isinstance(hypothesis, dict):
            continue
        mechanism = str(
            hypothesis.get("mechanism")
            or hypothesis.get("text")
            or hypothesis.get("description")
            or ""
        ).strip()
        if not mechanism:
            continue
        cwe = str(hypothesis.get("cwe") or entry.cwe or "")
        key = f"{fn_ref}::{cwe}::{short_hash(mechanism, length=12)}"
        hyp_id = _upsert_node(conn, snap_id, "hypothesis", key, {
            "function": entry.function,
            "file": entry.file,
            "cwe": cwe,
            "description": mechanism,
            "confidence": str(hypothesis.get("confidence") or ""),
            "status": entry.verdict,
            "run_id": entry.run_id,
            "mac_provenance": provenance,
        })
        minted += 1
        hyp_ids.append(hyp_id)
        if fn_row:
            _upsert_edge(conn, snap_id, "AFFECTS", hyp_id, fn_row["id"])

    for tool in entry.evidence_tools or []:
        tool_name = str(tool).strip()
        if not tool_name:
            continue
        key = (f"{tool_name}::{fn_ref}::"
               f"{short_hash(f'{entry.ts}::{entry.verdict}', length=12)}")
        tv_id = _upsert_node(conn, snap_id, "tool_verdict", key, {
            "tool": tool_name,
            "verdict": entry.verdict,
            "function": entry.function,
            "file": entry.file,
            "run_id": entry.run_id,
            "mac_provenance": provenance,
        })
        minted += 1
        # Direct-id edges: the receipt and the hypotheses share the
        # row, so no lookup (and no substring join) is ever needed.
        for hyp_id in hyp_ids:
            _upsert_edge(conn, snap_id, "TESTED_BY", hyp_id, tv_id)
    return minted


#: Producer name for mechanical call-edge snapshots.
CALLGRAPH_PRODUCER = "callgraph"

# Retained callgraph snapshots per target (keep-N retention; older
# snapshots and their cascaded node/edge rows are deleted on ingest).
# Each callgraph snapshot carries the FULL mechanical edge set —
# 10^5-10^6 rows at large-target scale — so N multiplies store size
# directly (a multi-GB store after a handful of runs was the failure
# mode this bounds). The retained older generation is FORENSIC only:
# the verdict-feeding view accepts nothing but the latest generation
# for a target. Higher N keeps more of that inspection history at
# edge-set-sized cost per generation; 1 keeps no history at all. 2 =
# the current set plus exactly one superseded generation to diff
# against when a fresh ingest surprises.
CALLGRAPH_SNAPSHOT_KEEP = 2


def _gc_callgraph_snapshots(
    conn, target: str, current_snap_id: str, *, keep: int | None = None,
) -> int:
    """Delete superseded callgraph snapshots for *target* beyond the
    keep-N retention (:data:`CALLGRAPH_SNAPSHOT_KEEP`).

    Scoped to ``producer='callgraph'`` rows only: the other lanes'
    snapshots are small and their cross-run memory semantics are not
    this GC's to change. The just-written snapshot is always kept
    regardless of timestamp ties. Row deletes cascade to the
    snapshot's node/edge/artifact rows (FK ON DELETE CASCADE). Runs
    inside the ingest's write transaction. Returns the number of
    snapshots removed.
    """
    if keep is None:
        keep = CALLGRAPH_SNAPSHOT_KEEP
    rows = conn.execute(
        """
        SELECT id FROM snapshots
        WHERE producer=? AND target_path=? AND id != ?
        ORDER BY created_at DESC, id
        """,
        (CALLGRAPH_PRODUCER, target, current_snap_id),
    ).fetchall()
    victims = [row["id"] for row in rows[max(keep - 1, 0):]]
    for victim in victims:
        conn.execute("DELETE FROM snapshots WHERE id=?", (victim,))
    if victims:
        print(
            f"graph: callgraph retention removed {len(victims)} superseded "
            f"snapshot(s) (keep={keep})",
            file=sys.stderr,
        )
    return len(victims)

# executemany slice for the call-edge batch lanes. Larger slices make
# fewer executemany calls but hold a bigger transient row-tuple buffer
# (each row carries a minted token); smaller slices bound the buffer
# but pay more per-call overhead. 50k keeps the buffer in the tens of
# MB at 10^6-edge scale while the call count stays in the dozens.
_EDGE_EXECUTEMANY_CHUNK = 50_000


def ingest_call_edges(
    run_dir: Path,
    target_path: Optional[str],
    edges: Iterable[dict[str, Any]],
    *,
    checklist_hash: str = "",
    graph_path: Optional[Path] = None,
    source_verified: bool = True,
) -> Optional[dict[str, Any]]:
    """Batch-ingest mechanical call edges into the graph store.

    THE lean substrate write for the context-map call-edge routing:
    the in-JSON edge array caps out on very large targets, while the
    store's indexed edges table holds the full 10^5-10^6-edge set.
    Row shape is deliberately lean — ``CALLS`` edges carry NO per-edge
    evidence/props payload (``'{}'``), because at this scale the
    evidence blob dominates store size and the consumers only walk
    endpoint names. Writes are executemany-batched; the per-row
    ``_upsert_edge`` (per-edge hashing plus one execute each) does not
    scale to this lane.

    Trust posture: every edge row is ``provenance='mechanical'`` and
    carries a run-bound integrity token; the snapshot row's token pins
    the minted edge COUNT (deletion witness). When no usable key
    exists the rows persist unstamped — hint tier, never a verdict
    input (``verified_mechanical_call_edges`` returns no lane).

    ``source_verified=False`` forces that same unstamped degradation
    regardless of key availability: no edge or snapshot token is
    minted and the result reports ``"stamped": False``. Callers that
    relay edges from a mutable artifact MUST pass the artifact's own
    authentication result here — a demoted (unstamped/relocated/
    tampered) checklist frame whose edges were re-minted with fresh
    run-bound tokens would verify forever afterwards, laundering a
    forged edge set into the store's verdict-feeding lane (negative
    reachability treats a COMPLETE verified set as proof). The
    default ``True`` is for producers minting over edges they derived
    mechanically themselves.

    ``edges`` yields ``{"caller_file", "caller", "callee",
    "callee_file"}`` dicts (the context-map ``call_edges`` shape);
    duplicates collapse to one row. ``checklist_hash`` keys the
    snapshot identity when given; otherwise a digest of the deduped
    edge set is used, so re-ingesting identical edges supersedes the
    same snapshot in place (INSERT OR REPLACE + FK cascade).

    Returns ``{"graph_path", "snapshot", "edges", "stamped"}`` on
    success, ``None`` when nothing ingested (empty input, unresolvable
    target, or a skipped ingest — same containment contract as every
    other lane).
    """
    from . import integrity

    run_dir = Path(run_dir)
    target = _resolve_ingest_target(run_dir, target_path, CALLGRAPH_PRODUCER)
    if not target:
        return None
    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)

    # Pass 1 (outside the write txn): dedupe + digest. The deduped
    # tuple list is needed for the count the snapshot token pins, and
    # building it here keeps multi-second work off the write lock.
    seen: dict[tuple[str, str, str, str], None] = {}
    digest = hashlib.sha256()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        caller = str(edge.get("caller") or "")
        callee = str(edge.get("callee") or "")
        if not caller or not callee:
            continue
        key = (
            str(edge.get("caller_file") or ""), caller,
            str(edge.get("callee_file") or ""), callee,
        )
        if key in seen:
            continue
        seen[key] = None
        digest.update(
            "\x1f".join(key).encode("utf-8", "surrogateescape") + b"\n")
    if not seen:
        return None

    edge_count = len(seen)
    snap_id = make_snapshot_id(
        target,
        f"callgraph:{checklist_hash or digest.hexdigest()}",
        str(run_dir.resolve()),
    )

    stamper = integrity.edge_stamper(graph_path)
    created_at = utc_now_iso()
    snap_token = ""
    if source_verified:
        snap_token = integrity.snapshot_stamper(graph_path).mint(
            integrity.snapshot_payload(
                snap_id, target, checklist_hash, CALLGRAPH_PRODUCER,
                edge_count, created_at,
            )
        ) or ""

    # Node rows for the unique endpoints (name/file are what the
    # reachability consumers read back; the edge tokens cover the
    # function_ref forms, so a rewritten node row demotes its edges).
    node_ids: dict[tuple[str, str], str] = {}
    node_rows: list[tuple[str, str, str, str, str]] = []

    def _node_id(file: str, name: str) -> str:
        nid = node_ids.get((file, name))
        if nid is None:
            ref = function_ref(file, name)
            nid = stable_node_id("function", snap_id, ref)
            node_ids[(file, name)] = nid
            node_rows.append(
                (nid, stable_key("function", ref), name, file, snap_id))
        return nid

    def _edge_rows() -> Iterable[tuple[str, str, str, str, str, str]]:
        for (caller_file, caller, callee_file, callee) in seen:
            src_id = _node_id(caller_file, caller)
            dst_id = _node_id(callee_file, callee)
            token = ""
            if source_verified:
                token = stamper.mint(integrity.edge_payload(
                    snap_id,
                    caller_file, caller,
                    callee_file, callee,
                )) or ""
            yield (
                stable_edge_id("CALLS", src_id, dst_id),
                src_id, dst_id, snap_id, "mechanical", token,
            )

    try:
        with graph_write_txn(graph_path) as conn:
            # INSERT OR REPLACE + ON DELETE CASCADE: re-ingesting the
            # same snapshot id supersedes its previous node/edge rows
            # wholesale (the within-run rebuild path).
            conn.execute(
                """
                INSERT OR REPLACE INTO snapshots
                (id, target_path, target_hash, git_sha, checklist_hash,
                 created_at, producer_run, props_json, producer, integrity)
                VALUES (?, ?, '', '', ?, ?, ?, ?, ?, ?)
                """,
                (
                    snap_id, target, checklist_hash, created_at,
                    str(run_dir.resolve()),
                    json_dumps({"edge_count": edge_count}),
                    CALLGRAPH_PRODUCER, snap_token,
                ),
            )
            rows_iter = iter(_edge_rows())
            while True:
                chunk = list(islice(rows_iter, _EDGE_EXECUTEMANY_CHUNK))
                if not chunk:
                    break
                # node_rows was filled while list() above generated the
                # chunk; flush the accumulated endpoints alongside it.
                if node_rows:
                    conn.executemany(
                        """
                        INSERT OR IGNORE INTO nodes
                        (id, kind, stable_key, name, file, snapshot_id,
                         props_json)
                        VALUES (?, 'function', ?, ?, ?, ?, '{}')
                        """,
                        node_rows,
                    )
                    node_rows.clear()
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO edges
                    (id, src_id, dst_id, kind, confidence, snapshot_id,
                     evidence_json, props_json, provenance, integrity)
                    VALUES (?, ?, ?, 'CALLS', '', ?, '{}', '{}', ?, ?)
                    """,
                    chunk,
                )
            _gc_callgraph_snapshots(conn, target, snap_id)
    except INGEST_SKIP_EXCEPTIONS as exc:
        print(f"graph: callgraph ingest skipped ({exc})", file=sys.stderr)
        return None
    return {
        "graph_path": graph_path,
        "snapshot": snap_id,
        "edges": edge_count,
        "stamped": bool(source_verified and stamper.usable),
    }


# ---------------------------------------------------------------------------
# Private helpers for new producers
# ---------------------------------------------------------------------------


def _upsert_snapshot(conn, snap_id: str, target: str, run_dir: Path, *, producer: str = "understand") -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO snapshots
        (id, target_path, target_hash, git_sha, checklist_hash, created_at, producer_run, props_json, producer)
        VALUES (?, ?, '', '', '', ?, ?, '{}', ?)
        """,
        (snap_id, target, utc_now_iso(), str(run_dir.resolve()), producer),
    )


def _resolve_ingest_target(run_dir: Path, target_path: Optional[str],
                           lane: str) -> str:
    """Resolve a findings-shaped lane's target; refuse empty loudly.

    A snapshot with ``target_path=''`` is unmatchable by every
    target-scoped query (see :func:`_infer_run_target`) — better to
    skip the ingest than to mint invisible memory. Returns '' after
    printing the skip message.
    """
    target = str(target_path or _infer_run_target(run_dir))
    if not target:
        print(
            f"graph: {lane} ingest skipped (no target resolvable for "
            f"{run_dir.name})",
            file=sys.stderr,
        )
    return target


def _infer_run_target(run_dir: Path) -> str:
    """Best-effort target path for a run dir when the caller passed
    none: the run's own lifecycle metadata first, then the checklist /
    context-map. Ingesting a snapshot with target '' makes it
    unmatchable by every target-scoped query — the run's memory is
    then invisible exactly where it should answer.
    """
    from core.run.metadata import load_run_metadata

    meta = load_run_metadata(run_dir)
    if isinstance(meta, dict) and meta.get("target_path"):
        return str(meta["target_path"])
    # Meta accessor: for a sharded checklist this reads the index
    # manifest only — target resolution must not load a multi-GB
    # file inventory.
    from core.inventory import read_checklist_meta
    checklist = read_checklist_meta(run_dir)
    if checklist.get("target_path"):
        return str(checklist["target_path"])
    context_map = load_json(run_dir / "context-map.json")
    if isinstance(context_map, dict):
        # meta itself is artifact-controlled: a list-shaped meta must
        # not AttributeError out of every lane's target resolution.
        cm_meta = context_map.get("meta")
        if isinstance(cm_meta, dict) and cm_meta.get("target"):
            return str(cm_meta["target"])
    return ""


def _ingest_sarif_result(conn, snap_id: str, result: dict[str, Any]) -> None:
    rule_id = result.get("ruleId") or ""
    rule_obj = result.get("rule")
    if not rule_id and isinstance(rule_obj, dict):
        rule_id = rule_obj.get("id") or ""
    rule_id = rule_id or "?"

    locations = result.get("locations") or []
    loc = locations[0] if locations else {}
    phys = (loc.get("physicalLocation") or {}) if isinstance(loc, dict) else {}
    art = phys.get("artifactLocation") or {}
    region = phys.get("region") or {}
    file_path = art.get("uri") or ""
    line = region.get("startLine")
    message = (result.get("message") or {}).get("text") or ""

    fingerprints = result.get("partialFingerprints") or {}
    fp = (
        fingerprints.get("primaryLocationLineHash")
        or fingerprints.get("primaryLocationStartColumnFingerprint")
        or content_hash({"message": message, "rule_id": rule_id})
    )

    fn_name = _extract_function_from_sarif(result)
    key = f"{rule_id}::{file_path}::{fn_name}::{fp}"

    props = {
        "rule_id": rule_id,
        "file": file_path,
        "line": line,
        "function": fn_name,
        "message": message,
        "severity": result.get("level") or "warning",
        "fingerprint": fp,
    }
    _upsert_node(conn, snap_id, "codeql_result", key, props)

    for code_flow in result.get("codeFlows") or []:
        if not isinstance(code_flow, dict):
            continue
        for thread_flow in code_flow.get("threadFlows") or []:
            if not isinstance(thread_flow, dict):
                continue
            prev_id = None
            for tf_loc in thread_flow.get("locations") or []:
                if not isinstance(tf_loc, dict):
                    continue
                step_loc = tf_loc.get("location") or {}
                step_phys = step_loc.get("physicalLocation") or {}
                step_art = step_phys.get("artifactLocation") or {}
                step_file = step_art.get("uri") or ""
                step_fn = "?"
                for ll in (step_loc.get("logicalLocations") or []):
                    if isinstance(ll, dict) and ll.get("name"):
                        step_fn = str(ll["name"])
                        break
                step_key = stable_key("function", function_ref(step_file, step_fn))
                fn_row = conn.execute(
                    "SELECT id FROM nodes WHERE stable_key=? AND stale=0 LIMIT 1",
                    (step_key,),
                ).fetchone()
                cur_id = fn_row["id"] if fn_row else None
                if prev_id and cur_id and prev_id != cur_id:
                    _upsert_edge(conn, snap_id, "TAINTS", prev_id, cur_id)
                if cur_id:
                    prev_id = cur_id


def _extract_function_from_sarif(result: dict[str, Any]) -> str:
    for loc in result.get("locations") or []:
        if not isinstance(loc, dict):
            continue
        for ll in loc.get("logicalLocations") or []:
            if isinstance(ll, dict) and ll.get("name"):
                return str(ll["name"])
    return "?"


def _list(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _int_or_none(value: Any) -> Optional[int]:
    try:
        if value is None or isinstance(value, bool):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def ingest_annotations(
    run_dir: Path, target: str,
    *, graph_path: Optional[Path] = None,
) -> Optional[Path]:
    """Ingest annotation markdown into the graph as annotation nodes.

    Walks the ``annotations/`` subtree under *run_dir* (or the
    project output dir that contains *run_dir*). Creates one
    ``annotation`` node per annotated function, linked via
    ``ANNOTATED`` edges to existing ``function`` nodes.
    """
    run_dir = Path(run_dir)
    ann_dir = run_dir / "annotations"
    if not ann_dir.is_dir():
        parent = run_dir.parent
        if (parent / "annotations").is_dir():
            ann_dir = parent / "annotations"
        else:
            return None

    try:
        from core.annotations.storage import iter_all_annotations
    except ImportError:
        return None

    annotations = list(iter_all_annotations(ann_dir))
    if not annotations:
        return None

    if not target:
        # Same contract as the findings lanes: a target-less snapshot
        # is unmatchable by every target-scoped query.
        print(
            f"graph: annotation ingest skipped (no target for "
            f"{run_dir.name})",
            file=sys.stderr,
        )
        return None

    if graph_path is None:
        graph_path = graph_path_for_run(run_dir, target or None)
    snap_id = make_snapshot_id(
        target, _hash_json([a.function for a in annotations]),
        str(run_dir.resolve()),
    )
    try:
        with graph_write_txn(graph_path) as conn:
            _upsert_snapshot(conn, snap_id, target, run_dir, producer="annotate")
            for ann in annotations:
                key = function_ref(ann.file, ann.function)
                props: dict[str, Any] = {
                    "file": ann.file,
                    "name": ann.function,
                    "status": ann.metadata.get("status", ""),
                    "source": ann.metadata.get("source", ""),
                    "cwe": ann.metadata.get("cwe", ""),
                    "body": ann.body[:500] if ann.body else "",
                }
                ann_id = _upsert_node(conn, snap_id, "annotation", key, props)
                fn_key = stable_key("function", key)
                fn_row = conn.execute(
                    "SELECT id FROM nodes WHERE stable_key=? AND stale=0 LIMIT 1",
                    (fn_key,),
                ).fetchone()
                if fn_row:
                    _upsert_edge(
                        conn, snap_id, "ANNOTATED", fn_row["id"], ann_id,
                        evidence={"source": "annotations", "status": props["status"]},
                    )
    except INGEST_SKIP_EXCEPTIONS as exc:
        print(f"graph: annotation ingest skipped ({exc})", file=sys.stderr)
        return None
    return graph_path


def _rebuild_temp_owner_dead(name: str) -> bool:
    """Whether the pid embedded in a ``.rebuild-<pid>-…`` temp name no
    longer runs. Unparseable pids and alive/unknown owners read as NOT
    dead (leave the file alone); our own pid is fair game — a same-pid
    leftover cannot be a live concurrent rebuild.
    """
    parts = name.split("-", 2)
    if len(parts) < 3:
        return False
    try:
        pid = int(parts[1])
    except ValueError:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False  # alive under another uid
    return False  # alive


def rebuild_graph(project_dir: Path) -> Optional[Path]:
    """Rebuild the graph from the artefacts in *project_dir*.

    Walks every run directory, sorted by the start timestamp recorded
    in each run's ``.raptor-run.json`` (the metadata file the run
    lifecycle actually writes), calling the appropriate ``ingest_*``
    for each artefact type found. Returns the graph path on success.

    Durability contract:

    * **Containment** — the resolved store must live under
      *project_dir*. graph_path_for_run's active-project adoption
      used to resolve a non-project directory to the ACTIVE project's
      graph, which the old delete-first flow then destroyed and
      rebuilt from nothing.
    * **Temp store, swapped on success** — the rebuild ingests into a
      sibling temp DB and replaces the live store only at the end, so
      an interrupt (or a rebuild that yields nothing) never strands
      the project without its accumulated memory.
    * **Per-run best-effort** — one malformed run directory costs its
      own artefacts, never the runs after it in timestamp order.
    """
    from core.project.export import _QUARANTINE_DIR_NAME
    from core.run.metadata import load_run_metadata
    from .evidence import (
        _rows as evidence_rows,
        ingest_fuzz_evidence, ingest_sca_evidence, ingest_threat_model, ingest_web_evidence,
    )
    from .integration import ingest_agentic_findings

    project_dir = Path(project_dir).resolve()
    graph_path = graph_path_for_run(project_dir)
    try:
        graph_path.resolve().relative_to(project_dir)
    except ValueError:
        print(
            f"graph: rebuild refused — resolved store {graph_path} is "
            f"outside {project_dir} (not a project or run directory)",
            file=sys.stderr,
        )
        return None

    # Fresh temp store beside the live one; clear leftovers from
    # previously interrupted rebuilds (pid-suffixed, so a crashed
    # rebuild's temp would otherwise accumulate forever). Only DEAD
    # owners' temps are swept — a concurrent rebuild's live temp must
    # not be deleted out from under it — and a planted directory (or
    # any other unlink failure) is reported and skipped, never a
    # crash into /project graph rebuild.
    temp_path = graph_path.with_name(f".rebuild-{os.getpid()}-{graph_path.name}")
    for stale in graph_path.parent.glob(f".rebuild-*-{graph_path.name}*"):
        if not _rebuild_temp_owner_dead(stale.name):
            continue
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            from core.security.log_sanitisation import sanitise_for_terminal
            print(
                f"graph: rebuild could not clear stale temp "
                f"{sanitise_for_terminal(stale.name)}; skipping it",
                file=sys.stderr,
            )

    run_dirs: list[tuple[str, Path]] = []
    for child in sorted(project_dir.iterdir()):
        if not child.is_dir():
            continue
        # Retained import history is opaque evidence, never a producer run.
        if child.name in ("graph", "annotations", _QUARANTINE_DIR_NAME):
            continue
        run_meta = load_run_metadata(child)
        ts = ""
        if isinstance(run_meta, dict):
            ts = str(run_meta.get("timestamp") or "")
        run_dirs.append((ts, child))
    run_dirs.sort(key=lambda x: x[0])

    target = ""
    skipped = 0

    def replay_lane(lane, directory, run_target):
        nonlocal skipped
        try:
            lane(directory, run_target, graph_path=temp_path)
        except Exception as exc:  # noqa: BLE001 — one bad artifact never costs the rest
            skipped += 1
            from core.security.log_sanitisation import sanitise_for_terminal
            print(
                f"graph: rebuild skipped {lane.__name__} for "
                f"{sanitise_for_terminal(directory.name)} "
                f"({sanitise_for_terminal(str(exc))})",
                file=sys.stderr,
            )

    # Build the source substrate before tools try to resolve AFFECTS and
    # other references. Imported/legacy runs can lack timestamps; sorting
    # them lexically must not silently remove links from the rebuilt graph.
    # Keep snapshot order within each producer pass for historical diffs.
    from core.inventory import checklist_exists
    for _ts, d in run_dirs:
        if checklist_exists(d) or (d / "context-map.json").exists():
            replay_lane(ingest_run, d, _infer_run_target(d))

    for _ts, d in run_dirs:
        run_meta = load_run_metadata(d)
        run_target = _infer_run_target(d)
        if isinstance(run_meta, dict):
            target = target or str(run_meta.get("target_path") or "")

        lanes: list[Callable[..., Any]] = []
        command = run_meta.get("command") if isinstance(run_meta, dict) else None
        agentic_run = (command == "agentic"
                       or (d / "raptor_agentic_report.json").exists()
                       or (d / "validation" / "findings.json").exists())
        if agentic_run:
            # Match the live adapter, including SARIF-only --skip-dedup
            # runs. Scanner SARIF here is not necessarily CodeQL output.
            lanes.append(ingest_agentic_findings)
        elif (d / "findings.json").exists():
            lanes.append(ingest_scan_findings)
        if not agentic_run and (list(d.glob("*.sarif")) or list(d.glob("*.sarif.json"))):
            lanes.append(ingest_codeql_sarif)
        if (d / "review-journal.jsonl").exists():
            lanes.append(ingest_audit_hypotheses)
        if (d / "validation-outcomes.json").exists():
            lanes.append(ingest_validation_outcomes)
        if (d / "web_findings.json").exists():
            lanes.append(ingest_web_evidence)
        if (d / "fuzzing-result.json").exists() or (d / "fuzzing_report.json").exists():
            lanes.append(ingest_fuzz_evidence)
        if (d / "findings.json").exists():
            parsed = evidence_rows(load_json(d / "findings.json"))
            if command == "sca" or (parsed is not None and any(
                    isinstance(row.get("sca"), dict) for row in parsed[0])):
                # A generic scanner's [] must not manufacture an empty SCA
                # snapshot and make a no-artifacts rebuild replace old memory.
                lanes.append(ingest_sca_evidence)
        if (d / "threat-model.json").exists():
            lanes.append(ingest_threat_model)
        for lane in lanes:
            replay_lane(lane, d, run_target)

        for sca_child in ("sca", "sca_deep"):
            if (d / sca_child / "findings.json").is_file():
                replay_lane(ingest_sca_evidence, d / sca_child, run_target)

    if (project_dir / "threat-model.json").is_file():
        replay_lane(ingest_threat_model, project_dir, "")

    ann_dir = project_dir / "annotations"
    if ann_dir.is_dir():
        try:
            ingest_annotations(project_dir, target, graph_path=temp_path)
        except Exception as exc:  # noqa: BLE001 — same per-run containment
            skipped += 1
            from core.security.log_sanitisation import sanitise_for_terminal
            print(f"graph: rebuild skipped annotations "
                  f"({sanitise_for_terminal(str(exc))})", file=sys.stderr)
    if skipped:
        print(f"graph: rebuild skipped {skipped} artefact set(s)", file=sys.stderr)

    if not temp_path.exists():
        # Nothing ingested: keep whatever store already exists rather
        # than deleting memory in exchange for nothing (an operator
        # who wants an empty store has /project graph clear).
        print("graph: rebuild found no ingestable artefacts; existing "
              "store left in place", file=sys.stderr)
        return None

    # Swap: clear the live store WITH its WAL sidecars (a stale -wal
    # next to the renamed DB would replay old frames), then move the
    # temp store into place.
    if graph_path.exists() and not remove_graph_db(graph_path):
        print(
            f"graph: rebuild could not replace {graph_path.name}; "
            "previous store kept, rebuilt copy discarded",
            file=sys.stderr,
        )
        remove_graph_db(temp_path)
        return None
    for source in [temp_path, *graph_sidecar_paths(temp_path)]:
        if source.exists():
            os.replace(source, graph_path.parent / source.name.replace(
                temp_path.name, graph_path.name, 1))
    return graph_path if graph_path.exists() else None
