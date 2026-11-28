"""Read/query helpers for RAPTOR's internal understand graph."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any, BinaryIO, Optional, Sequence, cast

from .schema import (
    EDGE_PROVENANCE_MECHANICAL,
    json_loads,
    json_dumps,
    stable_key,
)
from .store import query_graph


# The confidence column is TEXT, so ``ORDER BY confidence DESC`` sorts
# lexicographically and ranks "medium" above "high". Explicit rank over
# the vocabulary the ingest writers record (confidence, or the upstream
# severity fallback, defaulting "candidate"); unknown spellings sort
# last rather than erroring. ``{col}`` is always a code constant.
_CONFIDENCE_RANK_SQL = """CASE lower({col})
                WHEN 'confirmed' THEN 7
                WHEN 'critical' THEN 6
                WHEN 'high' THEN 5
                WHEN 'error' THEN 5
                WHEN 'medium' THEN 4
                WHEN 'warning' THEN 4
                WHEN 'low' THEN 3
                WHEN 'note' THEN 3
                WHEN 'candidate' THEN 2
                ELSE 0
            END"""


def graph_summary(db_path: Path) -> dict[str, Any]:
    # Read lanes ride query_graph: corruption quarantines + degrades
    # to the lane's empty, locks retry then degrade, schema-newer
    # degrades with the file kept. Direct open_graph is for writers.
    def _do(conn):
        node_counts = {
            row["kind"]: row["count"]
            for row in conn.execute("SELECT kind, COUNT(*) AS count FROM nodes WHERE stale=0 GROUP BY kind")
        }
        edge_counts = {
            row["kind"]: row["count"]
            for row in conn.execute("SELECT kind, COUNT(*) AS count FROM edges WHERE stale=0 GROUP BY kind")
        }
        latest = conn.execute(
            "SELECT * FROM snapshots ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        return {
            "exists": True,
            "path": str(Path(db_path)),
            "latest_snapshot": dict(latest) if latest else None,
            "nodes": node_counts,
            "edges": edge_counts,
        }

    result = query_graph(db_path, _do)
    return result if result is not None else {"exists": False}


def build_context_map(db_path: Path, target_path: Optional[str] = None) -> tuple[dict[str, Any], set[str]]:
    """Rebuild a context-map-compatible dict from graph rows."""
    def _do(conn, target_path):
        snapshot = _latest_snapshot(conn, target_path, producer="understand")
        if not snapshot:
            return {}, set()
        stale_files = _stale_files_for_snapshot(conn, snapshot, target_path)
        sections = {
            "entry_points": [],
            "sources": [],
            "trust_boundaries": [],
            "boundary_details": [],
            "sinks": [],
            "sink_details": [],
            "hardcoded_secrets": [],
            "unchecked_flows": [],
        }
        rows = conn.execute(
            "SELECT * FROM nodes WHERE snapshot_id=? AND stale=0 ORDER BY kind, name, file, line_start",
            (snapshot["id"],),
        ).fetchall()
        for row in rows:
            props = json_loads(row["props_json"])
            _backfill_node_props(props, row)
            file = props.get("file") or props.get("path") or row["file"]
            if file and file in stale_files:
                continue
            section = props.get("_context_section")
            kind = row["kind"]
            if section in sections:
                sections[section].append(props)
            elif kind == "entry_point":
                sections["entry_points"].append(props)
            elif kind == "source":
                sections["sources"].append(props)
            elif kind == "trust_boundary":
                sections["trust_boundaries"].append(props)
            elif kind == "sink":
                sections["sink_details"].append(props)
            elif kind == "finding":
                sections["hardcoded_secrets"].append(props)
            elif kind == "unchecked_flow":
                sections["unchecked_flows"].append(props)
        context_map = {k: v for k, v in sections.items() if v}
        context_map["meta"] = {
            "target": snapshot["target_path"],
            "source": "understand_graph",
            "graph_db": str(Path(db_path)),
            "snapshot_id": snapshot["id"],
        }
        return context_map, stale_files

    result = query_graph(db_path, _do, target_path)
    return result if result is not None else ({}, set())


def _backfill_node_props(props: dict[str, Any], row: Any) -> None:
    """Add stable node-row fields that older ingests did not store in props."""
    row_name = row["name"] if "name" in row.keys() else None
    row_file = row["file"] if "file" in row.keys() else None
    row_line = row["line_start"] if "line_start" in row.keys() else None
    if row_name and not props.get("name"):
        props["name"] = row_name
    if row_file and not props.get("file"):
        props["file"] = row_file
    if row_line and not props.get("line"):
        props["line"] = row_line
    if row["kind"] == "entry_point":
        if row_name and not props.get("entry") and not props.get("path"):
            props["entry"] = row_name
    elif row["kind"] == "sink":
        if row_name and not props.get("operation") and not props.get("location"):
            props["operation"] = row_name


def reachable_sinks(db_path: Path, target_path: Optional[str] = None) -> list[dict[str, Any]]:
    def _do(conn, target_path):
        snapshot = _latest_snapshot(conn, target_path, producer="understand")
        if not snapshot:
            return []
        stale_files = _stale_files_for_snapshot(
            conn, snapshot, target_path or snapshot["target_path"])
        rows = conn.execute(
            """
            SELECT e.confidence, e.evidence_json,
                   s.name AS source_name, s.file AS source_file, s.line_start AS source_line, s.props_json AS source_props,
                   d.name AS sink_name, d.file AS sink_file, d.line_start AS sink_line, d.props_json AS sink_props
            FROM edges e
            JOIN nodes s ON s.id=e.src_id
            JOIN nodes d ON d.id=e.dst_id
            WHERE e.snapshot_id=? AND e.kind='REACHES' AND e.stale=0
              AND s.snapshot_id=e.snapshot_id AND d.snapshot_id=e.snapshot_id
              AND s.stale=0 AND d.stale=0
              AND s.kind IN ('entry_point', 'source') AND d.kind='sink'
            ORDER BY d.file, d.line_start
            """,
            (snapshot["id"],),
        ).fetchall()
        return [
            {
                "source": row["source_name"],
                "source_file": row["source_file"],
                "source_line": row["source_line"],
                "sink": row["sink_name"],
                "sink_file": row["sink_file"],
                "sink_line": row["sink_line"],
                "confidence": row["confidence"],
                "evidence": json_loads(row["evidence_json"]),
            }
            for row in rows
            if row["source_file"] not in stale_files
            and row["sink_file"] not in stale_files
        ]

    result = query_graph(db_path, _do, target_path)
    return result if result is not None else []


def attack_paths(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    source: Optional[str] = None,
    sink: Optional[str] = None,
    unchecked_only: bool = False,
    by_cwe: Optional[str] = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Return source-to-sink paths reconstructed from graph memory.

    This is intentionally context-map-shaped rather than raw SQL-shaped: callers
    get entry, optional trust-boundary hops, sink, confidence, and evidence in a
    form that can be handed to /validate, /threat-model, or operator output.
    """
    context_map, stale = build_context_map(db_path, target_path)
    paths = _paths_from_context(
        context_map, stale, source=source, sink=sink,
        unchecked_only=unchecked_only, by_cwe=by_cwe,
    )
    return paths[:max(1, int(limit or 50))]


def _paths_from_context(
    context_map: dict[str, Any],
    stale: set[str],
    *,
    source: Optional[str] = None,
    sink: Optional[str] = None,
    unchecked_only: bool = False,
    by_cwe: Optional[str] = None,
) -> list[dict[str, Any]]:
    if not context_map:
        return []

    # MERGED, never or-chained: the or-idiom ignored sources entirely
    # whenever entry_points was non-empty, silently dropping any flow
    # keyed to a source id (same for sinks vs sink_details).
    entries = _index_by_id(
        list(context_map.get("entry_points") or [])
        + list(context_map.get("sources") or []))
    sinks = _index_by_id(
        list(context_map.get("sinks") or [])
        + list(context_map.get("sink_details") or []))
    boundaries = [b for b in context_map.get("boundary_details") or [] if isinstance(b, dict)]
    flows = [f for f in context_map.get("unchecked_flows") or [] if isinstance(f, dict)]

    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for flow in flows:
        for ep_id in _ids(flow.get("entry_point")):
            for sink_id in _ids(flow.get("sink")):
                by_pair.setdefault((ep_id, sink_id), []).append(flow)

    out: list[dict[str, Any]] = []
    for sink_id, sink_entry in sinks.items():
        reaches = _ids(sink_entry.get("reaches_from"))
        if not reaches:
            reaches = [ep_id for ep_id, sid in by_pair if sid == sink_id]
        for ep_id in reaches:
            entry = entries.get(ep_id)
            if not entry:
                continue
            matching_flows = by_pair.get((ep_id, sink_id), [])
            if unchecked_only and not matching_flows:
                continue
            path_boundaries = [
                b for b in boundaries
                if ep_id in _ids(b.get("covers"))
            ]
            item = _path_item(
                context_map,
                ep_id,
                entry,
                sink_id,
                sink_entry,
                path_boundaries,
                matching_flows,
                stale,
            )
            if source and not _matches_path_filter(item["entry"], source):
                continue
            if sink and not _matches_path_filter(item["sink"], sink):
                continue
            if by_cwe and not _path_has_cwe(item, by_cwe):
                continue
            out.append(item)

    out.sort(key=lambda p: (
        0 if p.get("unchecked") else 1,
        -int(p.get("risk_score") or 0),
        str(p.get("entry", {}).get("id") or ""),
        str(p.get("sink", {}).get("id") or ""),
    ))
    return out


def graph_diff(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    base_snapshot: Optional[str] = None,
    head_snapshot: Optional[str] = None,
) -> dict[str, Any]:
    """Compare two graph snapshots and return attack-surface drift."""
    if not Path(db_path).exists():
        return {"exists": False, "reason": "graph not found"}

    def _do(conn):
        base, head = _select_diff_snapshots(
            conn,
            target_path,
            base_snapshot=base_snapshot,
            head_snapshot=head_snapshot,
        )
        if not base or not head:
            return {"exists": True, "is_diffable": False, "reason": "need at least two snapshots"}
        base_nodes = _snapshot_node_index(conn, base["id"])
        head_nodes = _snapshot_node_index(conn, head["id"])
        base_edges = _snapshot_reachability_index(conn, base["id"])
        head_edges = _snapshot_reachability_index(conn, head["id"])

        interesting = ("entry_point", "source", "trust_boundary", "sink", "unchecked_flow")
        node_diff: dict[str, Any] = {}
        for kind in interesting:
            old = {k: v for k, v in base_nodes.items() if v.get("kind") == kind}
            new = {k: v for k, v in head_nodes.items() if v.get("kind") == kind}
            node_diff[kind] = {
                "added": [_public_node(new[k]) for k in sorted(set(new) - set(old))],
                "removed": [_public_node(old[k]) for k in sorted(set(old) - set(new))],
            }

        added_reachability = [
            head_edges[k] for k in sorted(set(head_edges) - set(base_edges))
        ]
        removed_reachability = [
            base_edges[k] for k in sorted(set(base_edges) - set(head_edges))
        ]
        return {
            "exists": True,
            "is_diffable": True,
            "base_snapshot": _snapshot_public(base),
            "head_snapshot": _snapshot_public(head),
            "nodes": node_diff,
            "reachability": {
                "added": added_reachability,
                "removed": removed_reachability,
            },
            "new_risks": [
                edge for edge in added_reachability
                # Case-folded: upstream producers spell "Confirmed".
                if edge.get("unchecked")
                or str(edge.get("confidence") or "").lower() in {"high", "confirmed"}
            ],
            "is_drifted": any(
                node_diff[k]["added"] or node_diff[k]["removed"]
                for k in node_diff
            ) or bool(added_reachability or removed_reachability),
        }

    result = query_graph(db_path, _do)
    return result if result is not None else {
        "exists": False, "reason": "graph unavailable",
    }


def threat_model_graph_context(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    limit: int = 8,
) -> str:
    """Return a compact graph-risk block for threat-model/agent prompts."""
    paths = attack_paths(
        db_path,
        target_path,
        unchecked_only=True,
        limit=limit,
    )
    if not paths:
        return ""
    lines = ["Graph-backed risks from /understand memory:"]
    for path in paths:
        entry = _node_label(path.get("entry") or {})
        sink = _node_label(path.get("sink") or {})
        missing = path.get("missing_boundary") or "unchecked flow"
        confidence = path.get("confidence") or "candidate"
        lines.append(f"- {entry} -> {sink}: {missing} ({confidence})")
    return "\n".join(lines)


def prompt_context_for_location(db_path: Path, file_path: str, line: int | None = None, *,
                                limit: int = 6, target_path: str | None = None) -> str:
    """Return current graph context for an exact source location.

    Older callers may omit the target only for a single-target graph.
    Ambiguous project history and basename-only matches are not evidence
    about the requested source file.
    """
    if not file_path:
        return ""

    def _do(conn):
        from core.paths import to_repo_relative

        target = target_path
        if not target:
            targets = conn.execute(
                "SELECT DISTINCT target_path FROM snapshots "
                "WHERE producer='understand' LIMIT 2"
            ).fetchall()
            if len(targets) != 1 or not targets[0]["target_path"]:
                return []
            target = targets[0]["target_path"]
        snapshot = _latest_snapshot(conn, target, producer="understand")
        if not snapshot:
            return []
        file_name = to_repo_relative(str(file_path), target)
        if file_name is None or file_name in _stale_files_for_snapshot(
                conn, snapshot, target, only_file=file_name):
            return []
        return conn.execute(
            """
            SELECT kind, name, file, line_start, props_json
            FROM nodes
            WHERE snapshot_id=? AND stale=0 AND file=?
              AND kind IN ('entry_point', 'trust_boundary', 'sink', 'unchecked_flow', 'finding')
            ORDER BY kind, ABS(COALESCE(line_start, 0) - ?)
            LIMIT ?
            """,
            (snapshot["id"], file_name, int(line or 0), max(0, min(limit, 100))),
        ).fetchall()

    rows = query_graph(db_path, _do)
    if not rows:
        return ""
    lines = ["Graph memory from prior /understand runs:"]
    for row in rows:
        props = json_loads(row["props_json"])
        label = props.get("id") or row["name"] or props.get("type") or row["kind"]
        location = row["file"] or props.get("file") or ""
        if row["line_start"]:
            location = f"{location}:{row['line_start']}"
        lines.append(f"- {row['kind']}: {label} @ {location}")
    return "\n".join(lines)


# ── Consumer query functions (Phase B/C expansion) ──────────────────────


def hypothesis_seeds(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Rank functions near flows, excluding stale source and endpoints."""
    def _do(conn, target, lim):
        # understand-shaped nodes only: a newer scan/validate snapshot
        # of the same target would blank the result otherwise.
        snapshot = _latest_snapshot(conn, target, producer="understand")
        if not snapshot:
            return []
        stale = _stale_files_for_snapshot(
            conn, snapshot, target or snapshot["target_path"])
        stale_json = json_dumps(sorted(stale))
        rows = conn.execute(
            """
            SELECT n.file, n.name, n.line_start,
                   COUNT(DISTINCT e.id) AS flow_count,
                   GROUP_CONCAT(sk.name, char(31)) AS nearby_sinks
            FROM nodes n
            JOIN nodes ep ON ep.name = n.name AND ep.file = n.file
                         AND ep.kind = 'entry_point'
                         AND ep.snapshot_id = n.snapshot_id
            JOIN edges e ON (e.src_id = ep.id OR e.dst_id = ep.id)
                         AND e.kind = 'REACHES' AND e.stale = 0
                         AND e.snapshot_id = n.snapshot_id
            LEFT JOIN nodes sk ON sk.id = e.dst_id AND sk.kind = 'sink'
            WHERE n.kind = 'function' AND n.stale = 0
              AND n.snapshot_id = ?
              AND ep.stale = 0
              AND n.file NOT IN (SELECT value FROM json_each(?))
              AND (sk.id IS NULL OR (
                  sk.stale = 0 AND sk.snapshot_id = n.snapshot_id
                  AND sk.file NOT IN (SELECT value FROM json_each(?))))
            GROUP BY n.id
            HAVING flow_count > 0
            ORDER BY flow_count DESC
            LIMIT ?
            """,
            (snapshot["id"], stale_json, stale_json, lim),
        ).fetchall()
        return [
            {
                "file": row["file"],
                "function": row["name"],
                "line": row["line_start"],
                "flow_count": row["flow_count"],
                # Unit-separator join (sink names carry commas);
                # order-preserving dedupe replaces the SQL DISTINCT.
                "nearby_sinks": list(dict.fromkeys(
                    s for s in (row["nearby_sinks"] or "").split("\x1f") if s
                )),
            }
            for row in rows
        ]

    result = query_graph(db_path, _do, target_path, limit)
    return result if result is not None else []


def alternative_paths(
    db_path: Path,
    sink_node_id: str,
    blocked_entry_id: str,
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Find alternative entry points reaching the same sink."""
    def _do(conn, sink_id, blocked_id, lim):
        rows = conn.execute(
            f"""
            SELECT src.id, src.name AS entry_name, src.file AS entry_file,
                   src.line_start, e.confidence, src.props_json
            FROM edges e
            JOIN nodes src ON src.id = e.src_id
            WHERE e.kind = 'REACHES' AND e.stale = 0
              AND e.dst_id = ?
              AND e.src_id != ?
              AND src.kind IN ('entry_point', 'source')
            ORDER BY {_CONFIDENCE_RANK_SQL.format(col="e.confidence")} DESC
            LIMIT ?
            """,
            (sink_id, blocked_id, lim),
        ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["entry_name"],
                "file": row["entry_file"],
                "line": row["line_start"],
                "confidence": row["confidence"],
                "props": json_loads(row["props_json"]),
            }
            for row in rows
        ]

    result = query_graph(db_path, _do, sink_node_id, blocked_entry_id, limit)
    return result if result is not None else []


def sca_reachability(
    db_path: Path,
    dep_name: str,
    target_path: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Check if a dependency is reachable from an entry point."""
    return sca_reachability_batch(db_path, [dep_name], target_path).get(dep_name, [])


def sca_reachability_batch(
    db_path: Path,
    dep_names: Sequence[str],
    target_path: Optional[str] = None,
) -> dict[str, list[dict[str, Any]]]:
    """Read dependency paths with one snapshot/freshness check per SCA run."""
    names = sorted(set(dep_names))
    if not names:
        return {}

    def _do(conn, target):
        snapshot = _latest_snapshot(conn, target, producer="understand")
        if not snapshot:
            return []
        stale = _stale_files_for_snapshot(conn, snapshot, target)
        placeholders = ",".join("?" for _ in names)
        rows = conn.execute(
            f"""
            SELECT DISTINCT ep.name AS entry_point, ep.file AS entry_file,
                   dep.name AS dep_name, f.file AS import_file
            FROM nodes dep
            JOIN edges imp ON imp.dst_id = dep.id AND imp.kind = 'IMPORTS'
            JOIN nodes f ON f.id = imp.src_id AND f.kind = 'file'
            JOIN nodes point ON point.file = f.file
                         AND point.snapshot_id = f.snapshot_id
                         AND point.stale = 0
            JOIN edges r ON (r.src_id = point.id OR r.dst_id = point.id)
                         AND r.kind = 'REACHES' AND r.stale = 0
            JOIN nodes ep ON ep.id = r.src_id AND ep.kind = 'entry_point'
            WHERE dep.kind = 'dependency' AND dep.name IN ({placeholders})
              AND dep.stale = 0 AND dep.snapshot_id = ?
              AND imp.snapshot_id = dep.snapshot_id AND imp.stale = 0
              AND f.snapshot_id = dep.snapshot_id AND f.stale = 0
              AND ep.snapshot_id = dep.snapshot_id AND ep.stale = 0
              AND r.snapshot_id = dep.snapshot_id
            """,  # noqa: S608 — only placeholder tokens are interpolated
            (*names, snapshot["id"]),
        ).fetchall()
        return [
            {
                "entry_point": row["entry_point"],
                "entry_file": row["entry_file"],
                "dependency": row["dep_name"],
            }
            for row in rows
            if row["entry_file"] not in stale and row["import_file"] not in stale
        ]

    result = query_graph(db_path, _do, target_path) or []
    grouped: dict[str, list[dict[str, Any]]] = {}
    for path in result:
        grouped.setdefault(path["dependency"], []).append(path)
    return grouped


def _binary_suppressed_pairs(conn) -> set[tuple[str, str]]:
    """(file, name) pairs of functions the binary oracle proved absent.

    Reads the ``SUPPRESSED_BY`` edges written by
    :func:`propagate_binary_verdicts`. Only suppression-grade rows are
    honored (the writer's caller pre-gates on full-DWARF evidence from
    every contributing binary and the writer stamps the outcome node);
    an unstamped row — e.g. from an older graph whose propagation was
    not tier-gated — fails open and the function stays reported.
    Matching is exact on the checklist's (file, name) spelling: a
    cross-producer spelling mismatch also fails open.
    """
    rows = conn.execute(
        """
        SELECT fn.file AS file, fn.name AS name
        FROM edges e
        JOIN nodes fn ON fn.id = e.src_id AND fn.stale = 0
        JOIN nodes vo ON vo.id = e.dst_id AND vo.kind = 'verified_outcome'
                     AND vo.stale = 0
                     AND json_extract(vo.props_json, '$.verdict') = 'absent'
                     AND json_extract(vo.props_json, '$.suppression_grade') = 1
        WHERE e.kind = 'SUPPRESSED_BY' AND e.stale = 0
        """
    ).fetchall()
    return {(str(r["file"]), str(r["name"]))
            for r in rows if r["file"] and r["name"]}


def _drop_binary_suppressed_paths(
    db_path: Path,
    paths: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Drop paths whose ENTRY function the binary oracle proved absent.

    A compiler-removed entry point cannot be reached at runtime, so
    reporting its paths as unvalidated residual steers review budget
    at dead code. Only the entry side is matched — sinks are call-site
    labels (often libc names) that never carry oracle verdicts.
    """
    suppressed = query_graph(db_path, _binary_suppressed_pairs) or set()
    if not suppressed:
        return paths

    def _entry_suppressed(path: dict[str, Any]) -> bool:
        entry = path.get("entry") or {}
        raw_value = entry.get("raw")
        raw = raw_value if isinstance(raw_value, dict) else {}
        file = str(raw.get("file") or entry.get("file") or "")
        name = str(raw.get("name") or entry.get("name")
                   or entry.get("label") or "")
        return (file, name) in suppressed

    return [p for p in paths if not _entry_suppressed(p)]


def coverage_residual(
    db_path: Path,
    target_path: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Return attack paths that have NOT been validated."""
    # The path builder already constructs the full ordered projection.
    # Apply the existing output cap after filtering validation, otherwise
    # validated top-ranked paths hide unresolved paths beyond the cap.
    context_map, stale = build_context_map(db_path, target_path)
    paths = _paths_from_context(context_map, stale)
    # Binary-oracle dead-code honor: entries the oracle proved absent
    # (suppression-grade SUPPRESSED_BY edges) are not residual work.
    paths = _drop_binary_suppressed_paths(db_path, paths)
    if not paths:
        return []
    # Bind validation to the snapshot which actually produced these paths,
    # not a separately selected latest snapshot or a reused display sink id.
    snapshot_id = paths[0].get("evidence", {}).get("snapshot_id")
    if not snapshot_id:
        return paths[:50]

    def _do(conn):
        # Exact graph join, never substring-in-key: a VALIDATES edge
        # whose dst is an unchecked_flow identifies its entry/sink pair
        # via HAS_SOURCE and HAS_SINK. (A short sink id or label like
        # "system" substring-matching an unrelated
        # scan_finding://... key used to falsely drop never-validated
        # paths from the residual this function exists to report.
        # VALIDATES edges pointing at scan_finding/codeql_result
        # nodes identify no sink and never suppress a path.)
        # Match context-map IDs, never shared callee labels. A validated
        # flow from one entry does not validate another entry's path to
        # the same sink. Historical validation of the same display id
        # does not establish validation of the selected understand snapshot.
        # Provenance-gated: only outcome nodes the ingest graded
        # 'verified' (run-bound MAC on the outcomes row) suppress.
        # The ingest already withholds VALIDATES edges from unverified
        # rows; this filter is the query-side belt for graphs built by
        # older ingests or merged from elsewhere — their ungraded
        # nodes (no provenance key) fail the extract and the path
        # stays reported, the safe direction.
        # Status-gated too: only a TERMINAL validated verdict retires
        # a path. A verified row with a non-terminal status
        # (inconclusive, a *_unverified quarantine tier) attests
        # examination, not resolution — old ingests minted VALIDATES
        # edges status-blind, so the edge alone is not the authority.
        from core.witness.provenance import TERMINAL_VALIDATED_STATUSES
        terminal = sorted(TERMINAL_VALIDATED_STATUSES)
        snapshot = _snapshot_by_id(conn, snapshot_id)
        if snapshot is None or not snapshot["target_path"]:
            return set()
        target = str(snapshot["target_path"])
        rows = conn.execute(
            f"""
            SELECT DISTINCT ep.props_json AS entry_props, sk.props_json AS sink_props
            FROM edges v
            JOIN nodes vo ON vo.id = v.src_id AND vo.kind = 'verified_outcome'
                         AND vo.stale = 0 AND vo.snapshot_id = v.snapshot_id
                         AND json_extract(vo.props_json, '$.provenance')
                             = 'verified'
                         AND json_extract(vo.props_json, '$.status')
                             IN ({",".join("?" for _ in terminal)})
            JOIN snapshots vs ON vs.id = vo.snapshot_id
                         AND (vs.target_path = ? OR vs.target_path = ?)
            JOIN nodes fl ON fl.id = v.dst_id AND fl.kind = 'unchecked_flow'
                         AND fl.stale = 0 AND fl.snapshot_id = ?
            JOIN edges he ON he.src_id = fl.id AND he.kind = 'HAS_SOURCE'
                         AND he.stale = 0 AND he.snapshot_id = fl.snapshot_id
            JOIN nodes ep ON ep.id = he.dst_id AND ep.kind IN ('entry_point', 'source')
                         AND ep.stale = 0 AND ep.snapshot_id = fl.snapshot_id
            JOIN edges hs ON hs.src_id = fl.id AND hs.kind = 'HAS_SINK'
                         AND hs.stale = 0 AND hs.snapshot_id = fl.snapshot_id
            JOIN nodes sk ON sk.id = hs.dst_id AND sk.kind = 'sink'
                         AND sk.stale = 0 AND sk.snapshot_id = fl.snapshot_id
            WHERE v.kind = 'VALIDATES' AND v.stale = 0
            """,
            (*terminal, target, str(Path(target).resolve()), snapshot_id),
        ).fetchall()
        validated: set[tuple[str, str]] = set()
        for row in rows:
            entry_id = json_loads(row["entry_props"]).get("id")
            sink_id = json_loads(row["sink_props"]).get("id")
            if entry_id and sink_id:
                validated.add((str(entry_id), str(sink_id)))
        return validated

    validated_pairs = query_graph(db_path, _do)
    if not validated_pairs:
        return paths[:50]

    def _path_validated(path: dict[str, Any]) -> bool:
        return (
            str(path.get("entry", {}).get("id") or ""),
            str(path.get("sink", {}).get("id") or ""),
        ) in validated_pairs

    return [p for p in paths if not _path_validated(p)][:50]


def scan_dedup_chains(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    run_dir: Optional[Path] = None,
    scan_snapshot: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Group scan findings that share the same entry-to-sink path.

    Chains whose entry function also appears on a CodeQL-proved taint
    flow (a ``TAINTS`` edge from the SARIF codeFlows ingest, matched by
    the function's stable key so cross-snapshot writes still join) are
    flagged ``taint_corroborated`` and ordered first — mechanically
    proved flows outrank the LLM-authored ``REACHES`` heuristic.
    """
    if target_path is None:
        # The CLI's unscoped view aggregates targets, but every constituent
        # query still selects that target's own current /understand revision.
        targets = query_graph(db_path, lambda conn: [
            r[0] for r in conn.execute(
                "SELECT DISTINCT target_path FROM snapshots WHERE producer='understand' AND target_path!=''")
        ]) or []
        return [chain for target in targets
                for chain in scan_dedup_chains(
                    db_path, target, run_dir=run_dir, scan_snapshot=scan_snapshot)]
    def _do(conn, target):
        snapshot = _latest_snapshot(conn, target, producer="understand")
        if not snapshot:
            return []
        stale = _stale_files_for_snapshot(conn, snapshot, target)
        # Scoped to the queried target's snapshots when a target is
        # given — this SQL used to carry no snapshot/target predicate
        # at all, so a target-scoped call returned every target's
        # chains into prompt seeding (envelope-wrapped but factually
        # wrong memory).
        target_join = ""
        params: list[str] = []
        if target:
            target_join = (
                "JOIN snapshots ssf ON ssf.id = sf.snapshot_id "
                "AND (ssf.target_path=? OR ssf.target_path=?) "
            )
            params = [str(target), str(Path(target).resolve())]
        run_filter = ""
        if run_dir is not None:
            run_filter = "AND sf.snapshot_id IN (SELECT id FROM snapshots WHERE producer_run=?) "
        params.append(snapshot["id"])
        if run_dir is not None:
            params.append(str(Path(run_dir).resolve()))
        if scan_snapshot is not None:
            run_filter += "AND sf.snapshot_id=? "
            params.append(scan_snapshot)
        rows = conn.execute(
            f"""
            SELECT e.src_id, e.dst_id,
                   GROUP_CONCAT(sf.name, char(31)) AS finding_names,
                   GROUP_CONCAT(sf.id, char(31)) AS finding_ids,
                   json_group_array(COALESCE(json_extract(sf.props_json, '$.id'),
                                            json_extract(sf.props_json, '$.finding_id'))) AS finding_refs,
                   fn.file AS file,
                   sink.file AS sink_file,
                   COUNT(*) AS chain_size,
                   MAX(json_extract(sf.props_json, '$.severity')) AS max_severity,
                   MAX(EXISTS(
                       SELECT 1 FROM edges t
                       JOIN nodes tsrc ON tsrc.id = t.src_id
                       WHERE t.kind = 'TAINTS' AND t.stale = 0
                         AND tsrc.stable_key = fn.stable_key
                   )) AS taint_corroborated
            FROM nodes sf
            {target_join}
            JOIN edges a ON a.src_id = sf.id AND a.kind = 'AFFECTS'
            JOIN nodes fn ON fn.id = a.dst_id AND fn.kind = 'function'
            JOIN nodes ep ON ep.name = fn.name AND ep.file = fn.file
                         AND ep.kind = 'entry_point'
                         AND ep.snapshot_id = fn.snapshot_id
            JOIN edges e ON e.src_id = ep.id AND e.kind = 'REACHES'
                         AND e.stale = 0 AND e.snapshot_id = ep.snapshot_id
            JOIN nodes sink ON sink.id=e.dst_id AND sink.stale=0
                         AND sink.snapshot_id=ep.snapshot_id
            WHERE sf.kind = 'scan_finding' AND sf.stale = 0
              AND ep.snapshot_id = ? AND fn.stale = 0 AND ep.stale = 0
              AND a.stale = 0
              {run_filter}
            GROUP BY e.src_id, e.dst_id
            HAVING chain_size > 1
            ORDER BY taint_corroborated DESC, chain_size DESC
            """,  # noqa: S608 — join fragment is a literal, values bound
            params,
        ).fetchall()
        return [
            {
                "entry_id": row["src_id"],
                "sink_id": row["dst_id"],
                "finding_ids": [fid for fid in (row["finding_ids"] or "").split("\x1f") if fid],
                "finding_names": [fn for fn in (row["finding_names"] or "").split("\x1f") if fn],
                "finding_refs": [str(ref) for ref in json_loads(row["finding_refs"]) if ref is not None],
                "chain_size": row["chain_size"],
                "max_severity": row["max_severity"],
                "taint_corroborated": bool(row["taint_corroborated"]),
            }
            for row in rows
            if row["file"] not in stale and row["sink_file"] not in stale
        ]

    result = query_graph(db_path, _do, target_path)
    return result if result is not None else []


def fuzz_targets(
    db_path: Path,
    target_path: Optional[str] = None,
    *,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Rank functions by proximity to dangerous sinks via unchecked flows."""
    if limit < 1:
        return []
    _DANGEROUS = (
        "system", "exec", "execve", "popen", "memcpy", "strcpy",
        "sprintf", "printf", "gets", "scanf", "eval", "command",
    )

    def _do(conn, target, lim):
        # understand-shaped nodes only: a newer scan/validate snapshot
        # of the same target would blank the result otherwise.
        snapshot = _latest_snapshot(conn, target, producer="understand")
        if not snapshot:
            return []
        stale = _stale_files_for_snapshot(conn, snapshot, target)
        # Binary-oracle dead-code honor: never plan fuzzing at a
        # function the compiler/linker removed from the shipped binary.
        suppressed = _binary_suppressed_pairs(conn)
        stale_json = json_dumps(sorted(stale))
        like_clauses = " OR ".join(["s.name LIKE ?"] * len(_DANGEROUS))
        params: list[Any] = [snapshot["id"], stale_json, stale_json]
        params.extend(f"%{sink}%" for sink in _DANGEROUS)
        params.append(lim)
        rows = conn.execute(
            f"""
            SELECT DISTINCT fn.name, fn.file, fn.line_start,
                   s.name AS sink_name, s.file AS sink_file, r.confidence
            FROM nodes fn
            JOIN edges r ON r.src_id = fn.id AND r.kind = 'REACHES' AND r.stale = 0
            JOIN nodes s ON s.id = r.dst_id AND s.kind = 'sink' AND s.stale=0
                        AND s.snapshot_id=fn.snapshot_id
            WHERE fn.kind = 'entry_point' AND fn.stale = 0
              AND fn.snapshot_id = ?
              AND r.snapshot_id = fn.snapshot_id
              AND fn.file NOT IN (SELECT value FROM json_each(?))
              AND s.file NOT IN (SELECT value FROM json_each(?))
              AND ({like_clauses})
            ORDER BY {_CONFIDENCE_RANK_SQL.format(col="r.confidence")} DESC,
                     fn.file, fn.name, s.name
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [
            {
                "function": row["name"],
                "file": row["file"],
                "line": row["line_start"],
                "dangerous_sink": row["sink_name"],
                "confidence": row["confidence"],
            }
            for row in rows
            if row["file"] not in stale and row["sink_file"] not in stale
            and (row["file"], row["name"]) not in suppressed
        ]

    result = query_graph(db_path, _do, target_path, limit)
    return result if result is not None else []


def verified_mechanical_call_edges(
    db_path: Path,
    snapshot_id: str,
    target_path: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Verdict-feeding view of one callgraph snapshot's call edges.

    THE suppression-capable read of the store's call-edge substrate:
    only ``provenance='mechanical'`` rows whose run-bound integrity
    token verifies (:mod:`core.understand_graph.integrity`) are
    returned — llm/imported-tier and unverifiable rows are hint tier
    and never appear in this view. Returns::

        {"edges": [{"caller", "caller_file", "callee", "callee_file"},
                   ...],
         "complete": bool,      # verified rows == the snapshot's
                                # MAC-pinned minted count
         "total": int,          # the pinned count
         "unverified": int}     # mechanical rows whose token failed

    or ``None`` when there is NO verified lane at all: store absent,
    snapshot missing, snapshot not a callgraph snapshot, snapshot for
    another target (when *target_path* is given), snapshot not the
    LATEST callgraph generation for its target (a superseded-but-
    retained generation is forensic, never verdict-grade — a consumer
    steered at it via an artifact-writable marker must fall to the
    floor, and the acceptance order cannot be gamed by rewriting
    timestamps: ``created_at`` is covered by the snapshot token, so a
    forged-newer sibling only DROPS the lane), or the snapshot's own
    token unverifiable. ``None`` is the caller's
    store-absent → inconclusive floor — the store's absence asserts
    nothing. ``complete=False`` means rows were deleted or tampered
    (or minted under a key this install no longer holds): the edge
    set is the same epistemic state as a truncated walk, so negative
    conclusions must degrade to inconclusive, never to
    false-unreachable.

    Cost note: verification re-derives one HMAC per row; at the
    10^5-10^6-row scale this lane exists for, call it once per run
    stage and reuse the returned list.
    """
    from . import integrity

    if not snapshot_id:
        return None
    if not Path(db_path).exists():
        # query_graph degrades the same way below, but the stampers
        # lazily create the MAC key file — a pure read of an absent
        # store must have no side effects.
        return None

    snap_stamper = integrity.snapshot_stamper(db_path)
    stamper = integrity.edge_stamper(db_path)

    def _do(conn):
        snap = conn.execute(
            "SELECT * FROM snapshots WHERE id=?", (snapshot_id,),
        ).fetchone()
        if snap is None:
            return None
        keys = snap.keys()
        if "producer" not in keys or "integrity" not in keys:
            return None
        if snap["producer"] != "callgraph":
            return None
        if target_path:
            wanted = {str(target_path)}
            try:
                wanted.add(str(Path(target_path).resolve()))
            except OSError:
                pass
            if snap["target_path"] not in wanted:
                return None
        props = json_loads(snap["props_json"])
        edge_count = props.get("edge_count") if isinstance(props, dict) else None
        if not isinstance(edge_count, int) or isinstance(edge_count, bool) or edge_count < 0:
            return None
        snap_ok = snap_stamper.verify(
            integrity.snapshot_payload(
                snap["id"], snap["target_path"], snap["checklist_hash"],
                snap["producer"], edge_count, snap["created_at"],
            ),
            snap["integrity"],
        )
        if not snap_ok:
            return None
        # Latest-generation acceptance: only the newest callgraph
        # snapshot for this snapshot's target is verdict-grade (same
        # ordering the retention GC uses). A forged sibling row can
        # displace the genuine latest, but that only drops the lane —
        # the floor, never a verdict.
        latest = conn.execute(
            """
            SELECT id FROM snapshots
            WHERE producer='callgraph' AND target_path=?
            ORDER BY created_at DESC, id LIMIT 1
            """,
            (snap["target_path"],),
        ).fetchone()
        if latest is None or latest["id"] != snapshot_id:
            return None

        # Distinct-payload accounting: an edge token verifies for any
        # byte-identical payload, so a duplicated verified row must
        # never stand in for a deleted one — completeness compares the
        # DISTINCT verified edge set against the pinned count (the
        # ingest dedupes, so minted count == distinct count, and a
        # verified payload is necessarily one of the minted set: same
        # key, domain, binding, snapshot — cardinality equality is set
        # equality).
        seen: set[tuple[str, str, str, str]] = set()
        edges: list[dict[str, Any]] = []
        unverified = 0
        rows = conn.execute(
            """
            SELECT e.integrity,
                   s.name AS caller, s.file AS caller_file,
                   d.name AS callee, d.file AS callee_file
            FROM edges e
            JOIN nodes s ON s.id = e.src_id
            JOIN nodes d ON d.id = e.dst_id
            WHERE e.snapshot_id=? AND e.kind='CALLS' AND e.stale=0
              AND e.provenance=?
            """,
            (snapshot_id, EDGE_PROVENANCE_MECHANICAL),
        )
        for row in rows:
            payload = integrity.edge_payload(
                snapshot_id,
                row["caller_file"], row["caller"],
                row["callee_file"], row["callee"],
            )
            if stamper.verify(payload, row["integrity"]):
                key = (
                    row["caller_file"], row["caller"],
                    row["callee_file"], row["callee"],
                )
                if key in seen:
                    continue
                seen.add(key)
                edges.append({
                    "caller": row["caller"],
                    "caller_file": row["caller_file"],
                    "callee": row["callee"],
                    "callee_file": row["callee_file"],
                })
            else:
                unverified += 1
        return {
            "edges": edges,
            # A distinct-verified surplus (> pinned count) is as
            # suspect as a shortfall — equality, not >=.
            "complete": len(edges) == edge_count,
            "total": edge_count,
            "unverified": unverified,
        }

    return query_graph(db_path, _do)


def propagate_binary_verdicts(
    db_path: Path,
    verdicts: dict[str, str],
    *,
    binary_path: str = "",
) -> int:
    """Propagate binary oracle absent verdicts into the graph.

    Contract: the caller pre-gates ``absent`` verdicts through
    :func:`core.analysis.binary_oracle.absent_earns_suppression`
    (full-DWARF evidence from every contributing binary), so every
    outcome node written here is stamped ``suppression_grade`` and is
    honored by the dead-code filters in :func:`coverage_residual` and
    :func:`fuzz_targets` (via ``_binary_suppressed_pairs``).
    """
    if not verdicts or not Path(db_path).exists():
        return 0

    from .schema import (
        short_hash,
        snapshot_id as make_snap_id,
        stable_key as sk,
        utc_now_iso,
    )
    from .store import open_graph

    absent = {fn: v for fn, v in verdicts.items() if v == "absent"}
    if not absent:
        return 0

    # Content-hash the verdict-set identity: a len()-based key made
    # same-size sets for one binary collide (INSERT OR IGNORE then
    # kept the stale snapshot metadata).
    snap_id = make_snap_id(
        "binary_oracle", short_hash(sorted(absent)), binary_path)
    count = 0
    conn = open_graph(db_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(snapshots)").fetchall()}
        if "producer" in cols:
            conn.execute(
                """
                INSERT OR IGNORE INTO snapshots
                (id, target_path, target_hash, git_sha, checklist_hash,
                 created_at, producer_run, props_json, producer)
                VALUES (?, '', '', '', '', ?, ?, '{}', 'binary_oracle')
                """,
                (snap_id, utc_now_iso(), binary_path),
            )
        else:
            conn.execute(
                """
                INSERT OR IGNORE INTO snapshots
                (id, target_path, target_hash, git_sha, checklist_hash,
                 created_at, producer_run, props_json)
                VALUES (?, '', '', '', '', ?, ?, '{}')
                """,
                (snap_id, utc_now_iso(), binary_path),
            )
        from .ingest import _upsert_edge, _upsert_node
        for fn_key in absent:
            node_key = sk("function", fn_key)
            row = conn.execute(
                "SELECT id FROM nodes WHERE stable_key=? AND stale=0 LIMIT 1",
                (node_key,),
            ).fetchone()
            if not row:
                continue
            vo_id = _upsert_node(
                conn, snap_id, "verified_outcome",
                f"absent::{fn_key}",
                {"verdict": "absent", "binary": binary_path,
                 "suppression_grade": True},
            )
            _upsert_edge(conn, snap_id, "SUPPRESSED_BY", row["id"], vo_id)
            count += 1
        conn.execute("COMMIT")
    except (sqlite3.Error, KeyError, TypeError, ValueError):
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        return 0
    finally:
        conn.close()
    return count


def dashboard_summary(db_path: Path) -> dict[str, Any]:
    """Aggregate metrics across all snapshots for project dashboards."""
    _empty: dict[str, Any] = {
        "snapshots": [],
        "totals": {},
        "validation_coverage": 0.0,
        "snapshot_count": 0,
    }

    def _do(conn):
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(snapshots)").fetchall()}
        has_producer = "producer" in cols
        producer_col = "s.producer," if has_producer else ""
        rows = conn.execute(
            f"""
            SELECT s.created_at, {producer_col}
                   SUM(CASE WHEN n.kind='entry_point' THEN 1 ELSE 0 END) AS entries,
                   SUM(CASE WHEN n.kind='sink' THEN 1 ELSE 0 END) AS sinks,
                   SUM(CASE WHEN n.kind='unchecked_flow' THEN 1 ELSE 0 END) AS unchecked,
                   SUM(CASE WHEN n.kind='verified_outcome'
                             AND COALESCE(json_extract(n.props_json,
                                                       '$.verdict'), '')
                                 != 'absent'
                        THEN 1 ELSE 0 END) AS validated,
                   SUM(CASE WHEN n.kind='scan_finding' THEN 1 ELSE 0 END) AS scan_findings,
                   SUM(CASE WHEN n.kind='codeql_result' THEN 1 ELSE 0 END) AS codeql_results,
                   SUM(CASE WHEN n.kind='hypothesis' THEN 1 ELSE 0 END) AS hypotheses
            FROM nodes n
            JOIN snapshots s ON s.id = n.snapshot_id
            WHERE n.stale = 0
            GROUP BY s.id
            ORDER BY s.created_at
            """
        ).fetchall()
        snapshots = []
        for row in rows:
            entry = {
                "created_at": row["created_at"],
                "entries": row["entries"],
                "sinks": row["sinks"],
                "unchecked": row["unchecked"],
                "validated": row["validated"],
                "scan_findings": row["scan_findings"],
                "codeql_results": row["codeql_results"],
                "hypotheses": row["hypotheses"],
            }
            if has_producer:
                entry["producer"] = row["producer"]
            else:
                entry["producer"] = "unknown"
            snapshots.append(entry)

        totals = {}
        for key in ("entries", "sinks", "unchecked", "validated", "scan_findings", "codeql_results", "hypotheses"):
            totals[key] = sum(s[key] for s in snapshots)

        # validation_coverage = validated findings / known findings.
        # VALIDATES edges only ever point at finding-shaped nodes
        # (scan_finding / codeql_result / unchecked_flow), so both
        # sides of the ratio count the same population — dividing the
        # validated-findings count by the SINK count produced a
        # incoherent metric that could exceed 1.
        # Identity grain on BOTH sides: node ids are snapshot-scoped,
        # so a finding re-ingested across snapshots counted N times in
        # the denominator while its VALIDATES edge pointed at one row.
        total_findings = conn.execute(
            """
            SELECT COUNT(DISTINCT stable_key) AS c FROM nodes
            WHERE kind IN ('scan_finding', 'codeql_result', 'unchecked_flow')
              AND stale=0
            """
        ).fetchone()["c"]
        validated_findings = conn.execute(
            """
            SELECT COUNT(DISTINCT d.stable_key) AS c
            FROM edges e
            JOIN nodes n ON n.id = e.src_id AND n.kind = 'verified_outcome'
            JOIN nodes d ON d.id = e.dst_id
                        AND d.kind IN ('scan_finding', 'codeql_result',
                                       'unchecked_flow')
                        AND d.stale = 0
            WHERE e.kind = 'VALIDATES' AND e.stale = 0
            """
        ).fetchone()["c"]
        return {
            "snapshots": snapshots,
            "totals": totals,
            "validation_coverage": (
                validated_findings / total_findings if total_findings else 0.0
            ),
            "snapshot_count": len(snapshots),
        }

    result = query_graph(db_path, _do)
    return result if result is not None else _empty


def _ids(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)] if value != "" else []


def _index_by_id(items: Sequence[Any]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id") or item.get("entry") or item.get("name") or f"item-{i + 1}")
        indexed[item_id] = item
    return indexed


def _node_label(item: dict[str, Any]) -> str:
    return str(
        item.get("name")
        or item.get("entry")
        or item.get("path")
        or item.get("operation")
        or item.get("location")
        or item.get("type")
        or item.get("id")
        or "?"
    )


def _node_location(item: dict[str, Any]) -> str:
    file = item.get("file") or item.get("path") or ""
    line = item.get("line") or item.get("line_start") or ""
    return f"{file}:{line}" if file and line else str(file or "")


# Bound on the ``graph-path-<ep>-<sink>`` compound id minted below.
# Mirrors ``packages/diagram/sanitize.ID_MAX_LEN`` (=128) — core must
# not import from packages, so the value is mirrored, not imported;
# keep the two equal. The same mirror lives in
# ``core/orchestration/understand_bridge.py`` for the flow-trace stem
# fallback. Churn-prone limit — rationale in both directions:
#
# * Not smaller: the compound legally embeds TWO LLM-authored graph
#   node ids (ingest neutralises their charset, never their length);
#   128 keeps every observed honest compound byte-identical through
#   the clamp.
# * Not larger: the minted id persists byte-exact into
#   attack-paths.json and lands in unquoted Mermaid node positions,
#   where the diagram sanitizer truncates at ITS 128 — a wider mint
#   bound would let two distinct long compounds silently collapse
#   into one rendered node there.
_ELEMENT_ID_MAX_LEN = 128

# len("-" + sha256[:8]) — the suffix _clamp_element_id appends.
_CLAMP_SUFFIX_LEN = 9


def _clamp_element_id(raw: str) -> str:
    """Bound a minted compound id to ``_ELEMENT_ID_MAX_LEN``.

    Ids at or under the bound pass through byte-identical — the clamp
    is behavior-invisible for the observed honest vocabulary. Over the
    bound, the id is truncated and suffixed with ``-<sha256[:8]>`` of
    the FULL raw id, so distinct long compounds stay distinct, the
    mapping is deterministic, and re-clamping is the identity
    (a clamped id is under the bound). Length-bounding only — no
    charset rewriting and no refusal: no row is ever dropped or
    renamed away from its short honest form. Same helper as
    ``core/orchestration/understand_bridge.py`` — keep in step.
    """
    if len(raw) <= _ELEMENT_ID_MAX_LEN:
        return raw
    digest = hashlib.sha256(
        raw.encode("utf-8", "backslashreplace")).hexdigest()[:8]
    return raw[:_ELEMENT_ID_MAX_LEN - _CLAMP_SUFFIX_LEN] + "-" + digest


def _path_item(
    context_map: dict[str, Any],
    ep_id: str,
    entry: dict[str, Any],
    sink_id: str,
    sink: dict[str, Any],
    boundaries: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    stale_files: set[str],
) -> dict[str, Any]:
    primary_flow = flows[0] if flows else {}
    confidence = str(
        primary_flow.get("confidence")
        or sink.get("confidence")
        or entry.get("confidence")
        or ("candidate" if flows else "inferred")
    )
    unchecked = bool(flows)
    missing = str(
        primary_flow.get("missing_boundary")
        or primary_flow.get("notes")
        or ("no mapped trust boundary" if not boundaries else "")
    )
    evidence = {
        "oracle": "understand_graph",
        "confirmed": bool(primary_flow.get("confirmed") or sink.get("confirmed")),
        "reproducible": False,
        "source": context_map.get("meta", {}).get("source", "understand_graph"),
        "graph_db": context_map.get("meta", {}).get("graph_db"),
        "snapshot_id": context_map.get("meta", {}).get("snapshot_id"),
        "flow": primary_flow,
        "stale_files_excluded": sorted(stale_files),
    }
    steps: list[dict[str, Any]] = [{
        "step": 1,
        "type": "entry",
        "id": ep_id,
        "action": _node_label(entry),
        "result": _node_location(entry),
    }]
    for idx, boundary in enumerate(boundaries, start=2):
        steps.append({
            "step": idx,
            "type": "trust_boundary",
            "id": boundary.get("id"),
            "action": _node_label(boundary),
            "result": _node_location(boundary),
        })
    steps.append({
        "step": len(steps) + 1,
        "type": "sink",
        "id": sink_id,
        "action": _node_label(sink),
        "result": _node_location(sink),
    })
    return {
        # Compound of two LLM-authored node ids with unbounded length
        # — clamp the COMPOSED id; the components stay verbatim in the
        # entry/sink sub-objects below for joins and display.
        "id": _clamp_element_id(f"graph-path-{ep_id}-{sink_id}"),
        "entry": {"id": ep_id, "label": _node_label(entry), "location": _node_location(entry), "raw": entry},
        "sink": {"id": sink_id, "label": _node_label(sink), "location": _node_location(sink), "raw": sink},
        "trust_boundaries": [
            {"id": b.get("id"), "label": _node_label(b), "location": _node_location(b), "raw": b}
            for b in boundaries
        ],
        "steps": steps,
        "unchecked": unchecked,
        "missing_boundary": missing,
        "confidence": confidence,
        "cwe": _collect_cwes(entry, sink, primary_flow),
        "evidence": evidence,
        "risk_score": _risk_score(unchecked, confidence, sink, primary_flow),
    }


def _matches_path_filter(item: dict[str, Any], needle: str) -> bool:
    text = " ".join(str(v) for v in (
        item.get("id"),
        item.get("label"),
        item.get("location"),
    ) if v).lower()
    return str(needle).lower() in text


def _collect_cwes(*items: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in ("cwe", "cwe_id", "cwes"):
            value = item.get(key)
            if isinstance(value, list):
                cwes.extend(str(v) for v in value if v)
            elif value:
                cwes.append(str(value))
    return sorted(set(cwes))


def _path_has_cwe(path: dict[str, Any], cwe: str) -> bool:
    wanted = str(cwe).lower()
    return any(wanted in str(item).lower() for item in path.get("cwe") or [])


def _risk_score(unchecked: bool, confidence: str, sink: dict[str, Any], flow: dict[str, Any]) -> int:
    score = 60 if unchecked else 35
    conf = str(confidence or "").lower()
    if conf in {"confirmed", "high"}:
        score += 20
    elif conf == "medium":
        score += 10
    severity = str(flow.get("severity") or sink.get("severity") or "").lower()
    if severity in {"critical", "high"}:
        score += 15
    return min(score, 100)


def _select_diff_snapshots(conn, target_path: Optional[str], *, base_snapshot: Optional[str], head_snapshot: Optional[str]):
    if base_snapshot:
        base = _snapshot_by_id(conn, base_snapshot)
    else:
        base = None
    if head_snapshot:
        head = _snapshot_by_id(conn, head_snapshot)
    else:
        head = None
    if base and head:
        # Both endpoints explicit: the operator asked for exactly this
        # pair, cross-producer or not.
        return base, head
    # Defaulted endpoints are PRODUCER-scoped. Snapshots are
    # per-producer projections of the target (an understand snapshot
    # carries entry-point/sink/flow nodes; a scan/codeql/validate/
    # audit snapshot carries none of them), so a cross-producer
    # default pair reads as the entire attack surface appearing or
    # vanishing — every standalone /scan and /codeql auto-ingest made
    # that the default outcome. With one explicit endpoint the other
    # defaults within ITS producer; with none, the diff compares
    # understand snapshots (the attack-surface projection this diff
    # reports on).
    explicit = base or head
    producer = "understand"
    if explicit is not None and "producer" in explicit.keys():
        producer = explicit["producer"] or "understand"
    if not target_path and explicit is not None:
        target_path = explicit["target_path"]
        if not target_path:
            # Unknown target identity cannot anchor an automatic comparison.
            return base, head
    clauses = ["producer=?"]
    params: list[str] = [producer]
    if target_path:
        clauses.append("(target_path=? OR target_path=?)")
        params += [str(target_path), str(Path(target_path).resolve())]
    rows = conn.execute(
        f"SELECT * FROM snapshots WHERE {' AND '.join(clauses)} "
        "ORDER BY created_at DESC LIMIT 2",  # noqa: S608 — clauses are literals, values bound
        tuple(params),
    ).fetchall()
    if not head and rows:
        head = rows[0]
    if not base and head is not None:
        if not target_path:
            # With neither endpoint explicit, the newest head chooses the
            # target; the default base must not come from another project.
            target_path = head["target_path"]
            if not target_path:
                return base, head
            clauses.append("(target_path=? OR target_path=?)")
            params += [str(target_path), str(Path(target_path).resolve())]
        # The defaulted base is the newest snapshot NOT NEWER than the
        # head (and never the head itself): defaulting to the global
        # newest against an explicitly older head produced a
        # time-reversed drift verdict — genuinely NEW surface reported
        # as removed.
        base = conn.execute(
            f"SELECT * FROM snapshots WHERE {' AND '.join(clauses)} "
            "AND created_at <= ? AND id != ? "
            "ORDER BY created_at DESC LIMIT 1",  # noqa: S608 — clauses are literals, values bound
            (*params, head["created_at"], head["id"]),
        ).fetchone()
    return base, head


def _snapshot_by_id(conn, snapshot: str):
    return conn.execute(
        "SELECT * FROM snapshots WHERE id=?",
        (snapshot,),
    ).fetchone()


def _snapshot_node_index(conn, snapshot_id: str) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM nodes WHERE snapshot_id=? AND stale=0",
        (snapshot_id,),
    ).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        props = json_loads(row["props_json"])
        _backfill_node_props(props, row)
        key = row["stable_key"]
        out[key] = {
            "id": row["id"],
            "kind": row["kind"],
            "stable_key": key,
            "name": row["name"],
            "file": row["file"],
            "line": row["line_start"],
            "props": props,
        }
    return out


def _snapshot_reachability_index(conn, snapshot_id: str) -> dict[str, dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT e.*, s.stable_key AS src_key, s.name AS src_name, s.file AS src_file,
               s.kind AS src_kind, d.stable_key AS dst_key, d.name AS dst_name,
               d.file AS dst_file, d.kind AS dst_kind
        FROM edges e
        JOIN nodes s ON s.id=e.src_id
        JOIN nodes d ON d.id=e.dst_id
        WHERE e.snapshot_id=? AND e.kind='REACHES' AND e.stale=0
          AND s.kind IN ('entry_point', 'source') AND d.kind='sink'
        """,
        (snapshot_id,),
    ).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        evidence = json_loads(row["evidence_json"])
        key = f"{row['src_key']}->{row['dst_key']}"
        out[key] = {
            "source": row["src_name"],
            "source_file": row["src_file"],
            "sink": row["dst_name"],
            "sink_file": row["dst_file"],
            "confidence": row["confidence"],
            # The producer nests the flow under evidence["flow"] — the
            # top-level read alone rendered every edge unchecked=False.
            "unchecked": bool(
                isinstance(evidence, dict)
                and (evidence.get("missing_boundary")
                     or (evidence.get("flow") or {}).get("missing_boundary"))
            ),
            "evidence": evidence,
        }
    return out


def _public_node(node: dict[str, Any]) -> dict[str, Any]:
    props = node.get("props") or {}
    return {
        "id": props.get("id") or node.get("id"),
        "kind": node.get("kind"),
        "name": props.get("name") or node.get("name"),
        "file": props.get("file") or node.get("file"),
        "line": props.get("line") or node.get("line"),
        "confidence": props.get("confidence") or props.get("graph_evidence", {}).get("confidence"),
        "evidence": props.get("graph_evidence"),
    }


def _snapshot_public(snapshot) -> dict[str, Any]:
    return {
        "id": snapshot["id"],
        "target_path": snapshot["target_path"],
        "created_at": snapshot["created_at"],
        "producer_run": snapshot["producer_run"],
        "git_sha": snapshot["git_sha"],
    }


def _latest_snapshot(conn, target_path: Optional[str],
                     producer: Optional[str] = None):
    """Newest snapshot; target-scoped when a target is given.

    A given-but-unmatched target returns None — NEVER another
    target's snapshot. The old any-target fallback made target-scoped
    queries answer for whatever codebase was ingested most recently
    while claiming target scope, and that text reaches prompts.
    Callers already no-op on a missing snapshot.

    ``producer`` scopes to one snapshot producer. Context-map-shaped
    consumers pass "understand": a newer scan/validate snapshot of
    the SAME target carries no entry-point/sink nodes and would blank
    the reconstructed map.
    """
    clauses: list[str] = []
    params: list[str] = []
    if target_path:
        clauses.append("(target_path=? OR target_path=?)")
        params += [str(target_path), str(Path(target_path).resolve())]
    if producer:
        clauses.append("producer=?")
        params.append(producer)
    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    return conn.execute(
        f"SELECT * FROM snapshots {where}ORDER BY created_at DESC LIMIT 1",  # noqa: S608 — clauses are literals, values bound
        tuple(params),
    ).fetchone()


def _stale_files_for_snapshot(conn, snapshot, target_path: Optional[str], *,
                              only_file: str | None = None) -> set[str]:
    if not target_path:
        target_path = snapshot["target_path"]
    if not target_path:
        return set()
    try:
        from core.hash import sha256_fileobj
        from core.paths import confine
        from core.source import open_regular_beneath
    except Exception:
        return set()
    stale: set[str] = set()
    target = Path(target_path).resolve()
    if only_file is None:
        rows = conn.execute(
            "SELECT file, props_json FROM nodes WHERE snapshot_id=? AND kind='file'",
            (snapshot["id"],),
        ).fetchall()
    else:
        # The producer keys file nodes by checklist path. Reuse the
        # stable-key index rather than decode every file's properties.
        rows = conn.execute(
            "SELECT file, props_json FROM nodes WHERE snapshot_id=? "
            "AND kind='file' AND stable_key=?",
            (snapshot["id"], stable_key("file", only_file)),
        ).fetchall()
    for row in rows:
        props = json_loads(row["props_json"])
        rel = props.get("path") or row["file"]
        # Point lookups must not rehash the entire source tree for every
        # finding. Whole-snapshot consumers retain the full scan.
        if only_file is not None and rel != only_file:
            continue
        expected = props.get("sha256")
        if not rel or not expected:
            continue
        full = confine(target, rel)
        if full is None:
            stale.add(rel)
            continue
        try:
            source = open_regular_beneath(target, full.relative_to(target), "rb")
            if source is None:
                stale.add(rel)
                continue
            with source:
                if sha256_fileobj(cast(BinaryIO, source)) != expected:
                    stale.add(rel)
        except (OSError, ValueError):
            stale.add(rel)
    return stale
