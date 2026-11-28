"""The schema kind vocabulary is consumed at write time, and CodeQL
TAINTS edges corroborate dedup chains.

Regression: ``NODE_KINDS``/``EDGE_KINDS`` were defined but imported
nowhere — a producer could write any kind string and nothing noticed;
three edge kinds had no writer at all; and TAINTS edges (the only
mechanically proved flow edges) were written by the SARIF ingest but
read by no query.
"""

from pathlib import Path

from core.json import save_json
from core.understand_graph import (
    ingest_codeql_sarif,
    ingest_run,
    ingest_scan_findings,
    scan_dedup_chains,
)
from core.understand_graph.schema import EDGE_KINDS, NODE_KINDS
from core.understand_graph.store import graph_write_txn


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _write_understand_run(run_dir: Path, target: Path) -> Path:
    """Two entry points, two sinks, one shared helper function."""
    src = target / "server.c"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(
        "void handle_request(char *input) { parse_header(input); }\n"
        "void admin_task(char *arg) { strcpy(local, arg); }\n"
        "void parse_header(char *buf) { system(buf); }\n",
        encoding="utf-8",
    )
    import hashlib
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    run_dir.mkdir(parents=True, exist_ok=True)
    save_json(run_dir / "checklist.json", {
        "target_path": str(target),
        "total_files": 1,
        "total_items": 3,
        "files": [{
            "path": "server.c",
            "language": "c",
            "sha256": sha,
            "items": [
                {"kind": "function", "name": "handle_request", "line_start": 1, "line_end": 1},
                {"kind": "function", "name": "admin_task", "line_start": 2, "line_end": 2},
                {"kind": "function", "name": "parse_header", "line_start": 3, "line_end": 3},
            ],
        }],
    })
    save_json(run_dir / "context-map.json", {
        "meta": {"target": str(target)},
        "entry_points": [
            {"id": "EP-1", "name": "handle_request", "file": "server.c", "line": 1, "type": "exported"},
            {"id": "EP-2", "name": "admin_task", "file": "server.c", "line": 2, "type": "exported"},
        ],
        "sink_details": [
            {"id": "SINK-1", "name": "system", "file": "server.c", "line": 3, "type": "command_injection"},
            {"id": "SINK-2", "name": "strcpy", "file": "server.c", "line": 2, "type": "buffer_overflow"},
        ],
        "unchecked_flows": [
            {"id": "FLOW-1", "entry_point": "EP-1", "sink": "SINK-1", "confidence": "high"},
            {"id": "FLOW-2", "entry_point": "EP-2", "sink": "SINK-2", "confidence": "high"},
        ],
    })
    graph_path = ingest_run(run_dir, str(target))
    assert graph_path is not None
    return graph_path


def _write_taint_sarif(run_dir: Path) -> None:
    """One result whose codeFlow walks handle_request -> parse_header,
    minting a TAINTS edge out of the EP-1 entry function."""
    run_dir.mkdir(parents=True, exist_ok=True)

    def _step(name: str, line: int) -> dict:
        return {"location": {
            "physicalLocation": {
                "artifactLocation": {"uri": "server.c"},
                "region": {"startLine": line},
            },
            "logicalLocations": [{"name": name}],
        }}

    save_json(run_dir / "results.sarif.json", {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL"}},
            "results": [{
                "ruleId": "cpp/command-line-injection",
                "level": "error",
                "message": {"text": "taint reaches system()"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "server.c"},
                        "region": {"startLine": 3},
                    },
                    "logicalLocations": [{"name": "parse_header"}],
                }],
                "codeFlows": [{"threadFlows": [{"locations": [
                    _step("handle_request", 1),
                    _step("parse_header", 3),
                ]}]}],
            }],
        }],
    })


# ---------------------------------------------------------------------------
# Vocabulary — dead kinds deleted, writes validated
# ---------------------------------------------------------------------------

def test_dead_edge_kinds_are_gone():
    assert not {"CROSSES_BOUNDARY", "BLOCKED_BY", "IMPORTS_DEP"} & EDGE_KINDS


def test_every_vocabulary_kind_is_valid_at_write_time():
    from core.understand_graph.ingest import _UNKNOWN_KINDS_WARNED, _validate_kind
    _UNKNOWN_KINDS_WARNED.clear()
    for kind in sorted(NODE_KINDS):
        _validate_kind(kind, NODE_KINDS, "node")
    for kind in sorted(EDGE_KINDS):
        _validate_kind(kind, EDGE_KINDS, "edge")
    assert _UNKNOWN_KINDS_WARNED == set()


def test_unknown_node_kind_warns_once_but_still_writes(tmp_path, capsys):
    from core.understand_graph.ingest import (
        _UNKNOWN_KINDS_WARNED, _upsert_node, _upsert_snapshot,
    )
    _UNKNOWN_KINDS_WARNED.clear()
    graph_path = tmp_path / "graph.db"
    with graph_write_txn(graph_path) as conn:
        _upsert_snapshot(conn, "snap-1", str(tmp_path), tmp_path, producer="understand")
        _upsert_node(conn, "snap-1", "made_up_kind", "k1", {"name": "n1"})
        _upsert_node(conn, "snap-1", "made_up_kind", "k2", {"name": "n2"})
        _upsert_node(conn, "snap-1", "function", "server.c::f", {"name": "f"})
        rows = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE kind='made_up_kind'").fetchone()[0]
    assert rows == 2  # degraded loudly, never dropped
    err = capsys.readouterr().err
    assert err.count("made_up_kind") == 1  # warn once per process
    assert "function" not in err


def test_unknown_edge_kind_warns_but_still_writes(tmp_path, capsys):
    from core.understand_graph.ingest import (
        _UNKNOWN_KINDS_WARNED, _upsert_edge, _upsert_node, _upsert_snapshot,
    )
    _UNKNOWN_KINDS_WARNED.clear()
    graph_path = tmp_path / "graph.db"
    with graph_write_txn(graph_path) as conn:
        _upsert_snapshot(conn, "snap-1", str(tmp_path), tmp_path, producer="understand")
        a = _upsert_node(conn, "snap-1", "function", "server.c::a", {"name": "a"})
        b = _upsert_node(conn, "snap-1", "function", "server.c::b", {"name": "b"})
        _upsert_edge(conn, "snap-1", "MADE_UP_EDGE", a, b)
        rows = conn.execute(
            "SELECT COUNT(*) FROM edges WHERE kind='MADE_UP_EDGE'").fetchone()[0]
    assert rows == 1
    assert "MADE_UP_EDGE" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# TAINTS consumption — dedup chains prefer CodeQL-proved flows
# ---------------------------------------------------------------------------

def _seed_two_chains(tmp_path: Path) -> tuple[Path, Path, Path]:
    target = tmp_path / "target"
    run_dir = tmp_path / "understand-run"
    graph_path = _write_understand_run(run_dir, target)
    # Equal-size chains on both entries: ordering must come from the
    # taint flag, not chain_size.
    save_json(run_dir / "findings.json", [
        {"id": "S1", "rule_id": "r1", "file": "server.c",
         "function": "handle_request", "severity": "high", "message": "A"},
        {"id": "S2", "rule_id": "r2", "file": "server.c",
         "function": "handle_request", "severity": "high", "message": "B"},
        {"id": "S3", "rule_id": "r3", "file": "server.c",
         "function": "admin_task", "severity": "high", "message": "C"},
        {"id": "S4", "rule_id": "r4", "file": "server.c",
         "function": "admin_task", "severity": "high", "message": "D"},
    ])
    ingest_scan_findings(run_dir, str(target))
    return graph_path, run_dir, target


def test_chains_without_codeql_flows_are_not_corroborated(tmp_path):
    graph_path, _run_dir, target = _seed_two_chains(tmp_path)
    chains = scan_dedup_chains(graph_path, str(target))
    assert len(chains) == 2
    assert all(c["taint_corroborated"] is False for c in chains)


def test_taint_corroborated_chain_is_flagged_and_ordered_first(tmp_path):
    graph_path, run_dir, target = _seed_two_chains(tmp_path)
    codeql_dir = tmp_path / "codeql-run"
    _write_taint_sarif(codeql_dir)
    save_json(codeql_dir / "checklist.json", {"target_path": str(target)})
    assert ingest_codeql_sarif(codeql_dir, str(target), graph_path=graph_path)

    chains = scan_dedup_chains(graph_path, str(target))
    assert len(chains) == 2
    by_flag = {c["taint_corroborated"]: c for c in chains}
    assert set(by_flag) == {True, False}
    # EP-1 (handle_request) is on the CodeQL-proved flow; EP-2 is not.
    assert sorted(by_flag[True]["finding_ids"]) != sorted(by_flag[False]["finding_ids"])
    assert chains[0]["taint_corroborated"] is True


def test_agentic_groups_carry_the_corroboration_flag(monkeypatch, tmp_path):
    """The group consumer relays the flag it is handed — hermetic unit
    over the propagation seam, not a second ingest round-trip."""
    import core.understand_graph.integration as integration

    monkeypatch.setattr(
        integration, "ingest_agentic_findings",
        lambda run_dir, target_path, findings=None: tmp_path / "graph.db")
    monkeypatch.setattr(
        integration, "_scan_snapshot_id",
        lambda run_dir, target, findings: "snap-1")
    monkeypatch.setattr(
        integration, "scan_dedup_chains",
        lambda *a, **k: [
            {"entry_id": "e1", "sink_id": "s1",
             "finding_refs": ["F-1", "F-2"], "taint_corroborated": True},
            {"entry_id": "e2", "sink_id": "s2",
             "finding_refs": ["F-3", "F-4"], "taint_corroborated": False},
        ])

    findings = [{"finding_id": f"F-{i}"} for i in range(1, 5)]
    groups = integration.agentic_graph_groups(tmp_path, str(tmp_path), findings)
    assert [g["taint_corroborated"] for g in groups] == [True, False]
    assert groups[0]["finding_ids"] == ["F-1", "F-2"]
