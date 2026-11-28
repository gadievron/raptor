import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from core.json import save_json
from core.orchestration.understand_bridge import load_understand_graph_context
from core.understand_graph import (
    attack_paths,
    build_context_map,
    graph_diff,
    graph_path_for_run,
    graph_summary,
    ingest_run,
    prompt_context_for_location,
    reachable_sinks,
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_fixture_run(run_dir: Path, target: Path) -> None:
    src = target / "app.py"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text("def handle():\n    return request.args['q']\n", encoding="utf-8")
    run_dir.mkdir(parents=True, exist_ok=True)
    save_json(run_dir / "checklist.json", {
        "target_path": str(target),
        "total_files": 1,
        "total_items": 1,
        "files": [{
            "path": "app.py",
            "language": "python",
            "sha256": _sha(src),
            "items": [{
                "kind": "function",
                "name": "handle",
                "line_start": 1,
                "line_end": 2,
            }],
        }],
    })
    save_json(run_dir / "context-map.json", {
        "meta": {"target": str(target), "app_type": "web_app"},
        "sources": [{"type": "http_route", "entry": "GET /search @ app.py:1"}],
        "sinks": [{"type": "template", "location": "app.py:2"}],
        "trust_boundaries": [{"boundary": "HTTP request", "check": "none"}],
        "entry_points": [{
            "id": "EP-001",
            "type": "http_route",
            "name": "GET /search",
            "file": "app.py",
            "line": 1,
        }],
        "sink_details": [{
            "id": "SINK-001",
            "type": "template",
            "name": "render",
            "file": "app.py",
            "line": 2,
        }],
        "unchecked_flows": [{
            "entry_point": "EP-001",
            "sink": "SINK-001",
            "missing_boundary": "No output encoding before template sink",
            "confidence": "high",
        }],
    })


def test_ingest_summary_and_context_map(tmp_path):
    target = tmp_path / "target"
    run_dir = tmp_path / "understand-run"
    _write_fixture_run(run_dir, target)

    graph_path = ingest_run(run_dir, str(target))
    assert graph_path is not None
    assert graph_path.exists()

    summary = graph_summary(graph_path)
    assert summary["exists"] is True
    assert summary["nodes"]["entry_point"] == 1
    assert summary["nodes"]["sink"] >= 1
    assert summary["edges"]["REACHES"] == 1

    context_map, stale = build_context_map(graph_path, str(target))
    assert stale == set()
    assert context_map["entry_points"][0]["id"] == "EP-001"
    assert context_map["unchecked_flows"][0]["sink"] == "SINK-001"
    assert reachable_sinks(graph_path, str(target))[0]["sink"] == "render"
    paths = attack_paths(graph_path, str(target), unchecked_only=True)
    assert paths[0]["entry"]["id"] == "EP-001"
    assert paths[0]["sink"]["id"] == "SINK-001"
    assert paths[0]["unchecked"] is True
    assert paths[0]["risk_score"] >= 60
    assert paths[0]["evidence"]["oracle"] == "understand_graph"
    assert context_map["entry_points"][0]["graph_evidence"]["oracle"] == "understand"


def test_context_map_backfills_name_from_graph_row(tmp_path):
    target = tmp_path / "target"
    run_dir = tmp_path / "understand-run"
    _write_fixture_run(run_dir, target)

    graph_path = ingest_run(run_dir, str(target))
    with closing(sqlite3.connect(graph_path)) as conn, conn:
        row = conn.execute(
            "SELECT id, props_json FROM nodes WHERE kind='entry_point' LIMIT 1"
        ).fetchone()
        props = json.loads(row[1])
        props.pop("name", None)
        props.pop("entry", None)
        props.pop("path", None)
        conn.execute(
            "UPDATE nodes SET props_json=? WHERE id=?",
            (json.dumps(props, sort_keys=True), row[0]),
        )

    context_map, stale = build_context_map(graph_path, str(target))
    assert stale == set()
    assert context_map["entry_points"][0]["name"] == "GET /search"
    assert context_map["entry_points"][0]["entry"] == "GET /search"


def test_prompt_context_for_location(tmp_path):
    target = tmp_path / "target"
    run_dir = tmp_path / "understand-run"
    _write_fixture_run(run_dir, target)
    graph_path = ingest_run(run_dir, str(target))

    block = prompt_context_for_location(graph_path, "app.py", 2)
    assert "Graph memory from prior /understand runs" in block
    assert "sink" in block


def test_validation_bridge_can_load_project_graph(tmp_path, monkeypatch):
    target = tmp_path / "target"
    project_dir = tmp_path / "project"
    understand_dir = project_dir / "understand-1"
    validate_dir = project_dir / "validate-1"
    _write_fixture_run(understand_dir, target)
    validate_dir.mkdir(parents=True)
    save_json(validate_dir / "checklist.json", json.loads((understand_dir / "checklist.json").read_text()))

    class _Project:
        output_dir = str(project_dir)

    monkeypatch.setattr(
        "core.project.project.ProjectManager.find_project_for_target",
        lambda self, target_arg, content_id=None: _Project(),
    )

    ingest_run(understand_dir, str(target))
    bridge = load_understand_graph_context(validate_dir, str(target))

    assert bridge["graph_loaded"] is True
    assert bridge["context_map_loaded"] is True
    assert (validate_dir / "attack-surface.json").exists()
    assert (validate_dir / "context-map.graph.json").exists()
    surface = json.loads((validate_dir / "attack-surface.json").read_text())
    # The provenance stamp names the artifact actually imported — the
    # graph-rebuilt context map written beside the surface — not a
    # phantom path nested under the sqlite file.
    assert surface["_imported_from"] == str(validate_dir / "context-map.graph.json")
    assert Path(surface["_imported_from"]).exists()
    assert (validate_dir / "graph-priority-paths.json").exists()
    paths = json.loads((validate_dir / "attack-paths.json").read_text())
    assert any(p["source"] == "understand:graph" for p in paths)


def test_graph_diff_reports_new_reachability_between_snapshots(tmp_path, monkeypatch):
    target = tmp_path / "target"
    project_dir = tmp_path / "project"
    first = project_dir / "understand-1"
    second = project_dir / "understand-2"
    _write_fixture_run(first, target)
    _write_fixture_run(second, target)

    target_str = str(target)

    class _Project:
        output_dir = str(project_dir)
        target = target_str

    monkeypatch.setattr(
        "core.project.project.ProjectManager.find_project_for_target",
        lambda self, target_arg, content_id=None: _Project(),
    )

    second_map = json.loads((second / "context-map.json").read_text())
    second_map["sink_details"].append({
        "id": "SINK-002",
        "type": "filesystem",
        "name": "open",
        "file": "app.py",
        "line": 2,
        "reaches_from": ["EP-001"],
    })
    second_map["unchecked_flows"].append({
        "entry_point": "EP-001",
        "sink": "SINK-002",
        "missing_boundary": "No path canonicalisation",
        "confidence": "high",
        "cwe": "CWE-22",
    })
    save_json(second / "context-map.json", second_map)

    graph_path = ingest_run(first, str(target))
    ingest_run(second, str(target))

    diff = graph_diff(graph_path, str(target))
    assert diff["is_diffable"] is True
    assert diff["is_drifted"] is True
    assert diff["nodes"]["sink"]["added"]
    assert diff["reachability"]["added"]
    assert diff["new_risks"]


def test_graph_path_prefers_project_containing_run_dir(tmp_path, monkeypatch):
    target = tmp_path / "target"
    project_a = tmp_path / "projects" / "a"
    project_b = tmp_path / "projects" / "b"
    run_dir = project_b / "understand-1"
    run_dir.mkdir(parents=True)

    class _Project:
        def __init__(self, name, output_dir):
            self.name = name
            self.output_dir = str(output_dir)
            self.target = str(target)

    monkeypatch.setattr(
        "core.project.project.ProjectManager.list_projects",
        lambda self: [_Project("a", project_a), _Project("b", project_b)],
    )
    monkeypatch.setattr(
        "core.project.project.ProjectManager.get_active",
        lambda self: "a",
    )
    monkeypatch.setattr(
        "core.project.project.ProjectManager.load",
        lambda self, name: _Project(name, project_a),
    )

    assert graph_path_for_run(run_dir, str(target)) == project_b / "graph" / "raptor.graph.sqlite"


def test_graph_path_resolution_failure_is_loud(tmp_path, monkeypatch, caplog):
    """A project-resolution ERROR still degrades to the run-local DB,
    but loudly: warning log + durable marker in the run output. The
    silent fork fragmented cross-run graph memory invisibly."""
    import logging

    from core.understand_graph.store import PROJECT_RESOLUTION_FAILED_MARKER

    run_dir = tmp_path / "run"
    run_dir.mkdir()

    def _boom(self):
        raise RuntimeError("registry unreadable")

    monkeypatch.setattr(
        "core.project.project.ProjectManager.list_projects", _boom)

    with caplog.at_level(logging.WARNING, logger="core.understand_graph.store"):
        resolved = graph_path_for_run(run_dir, str(tmp_path / "target"))

    # Degrade direction unchanged: the ingest still lands run-local.
    assert resolved == run_dir / "graph" / "raptor.graph.sqlite"
    warnings = [
        r.getMessage() for r in caplog.records
        if r.levelno >= logging.WARNING
    ]
    assert any("project resolution failed" in m for m in warnings)
    marker = run_dir / "graph" / PROJECT_RESOLUTION_FAILED_MARKER
    assert marker.exists()
    body = marker.read_text()
    assert "project resolution failed" in body
    assert "registry unreadable" in body


def test_graph_path_healthy_resolution_writes_no_marker(tmp_path, monkeypatch):
    """The marker is a failure signal only — a healthy standalone-run
    resolution must not drop it."""
    from core.understand_graph.store import PROJECT_RESOLUTION_FAILED_MARKER

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    monkeypatch.setattr(
        "core.project.project.ProjectManager.list_projects",
        lambda self: [],
    )
    monkeypatch.setattr(
        "core.project.project.ProjectManager.get_active",
        lambda self: None,
    )
    assert graph_path_for_run(run_dir) == (
        run_dir / "graph" / "raptor.graph.sqlite")
    assert not (run_dir / "graph" / PROJECT_RESOLUTION_FAILED_MARKER).exists()


def test_concurrent_writers_wal_mode(tmp_path):
    """Two threads writing nodes and edges concurrently must not lose data."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from core.understand_graph.ingest import _upsert_edge, _upsert_node
    from core.understand_graph.schema import stable_node_id
    from core.understand_graph.store import open_graph

    db_path = tmp_path / "graph" / "raptor.graph.sqlite"
    db_path.parent.mkdir(parents=True)

    with closing(open_graph(db_path)) as conn_setup:
        conn_setup.execute(
            "INSERT INTO snapshots (id, target_path) VALUES (?, ?)",
            ("snap-concurrent", "/fake/target"),
        )
        conn_setup.commit()

    nodes_per_writer = 50

    def writer(writer_id: int) -> list[str]:
        conn = open_graph(db_path)
        written = []
        try:
            for i in range(nodes_per_writer):
                key = f"w{writer_id}_func_{i}"
                node_id = _upsert_node(
                    conn,
                    "snap-concurrent",
                    "function",
                    key,
                    {"name": key, "file": f"w{writer_id}.py", "line": i + 1},
                )
                written.append(node_id)
                if i > 0:
                    prev_key = f"w{writer_id}_func_{i - 1}"
                    prev_id = stable_node_id("function", "snap-concurrent", prev_key)
                    _upsert_edge(
                        conn,
                        "snap-concurrent",
                        "CONTAINS",
                        prev_id,
                        node_id,
                        confidence="high",
                    )
            conn.commit()
        finally:
            conn.close()
        return written

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(writer, wid) for wid in range(2)]
        all_written = []
        for f in as_completed(futures):
            all_written.extend(f.result())

    assert len(all_written) == nodes_per_writer * 2

    with closing(open_graph(db_path)) as conn:
        node_count = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE snapshot_id = ?",
            ("snap-concurrent",),
        ).fetchone()[0]
        edge_count = conn.execute(
            "SELECT COUNT(*) FROM edges WHERE snapshot_id = ?",
            ("snap-concurrent",),
        ).fetchone()[0]
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]

    assert node_count == nodes_per_writer * 2
    assert edge_count == (nodes_per_writer - 1) * 2
    assert integrity == "ok"
