"""The audit backend's resolved taint flows reach cross-run consumers.

Resolved flows used to die with the process: ``merge_joern_flows``
enriched the in-memory evidence index and nothing persisted the set,
so the sibling importer (``import_sibling_joern_flows``) had no
producer and the project graph never saw a Joern-confirmed flow.
These tests prove both consumption paths read what the persist writes.
"""

from __future__ import annotations

import json
from concurrent.futures import Future
from pathlib import Path

import pytest

from core.audit.joern_backend import (
    drain_joern_future,
    import_sibling_joern_flows,
    merge_joern_flows,
    _persist_joern_flows,
)


def _flows() -> dict[str, list]:
    return {
        "src/server.c:handle_request": [
            {
                "source_method": "handle_request",
                "source_param": "buf",
                "sink_call": "system",
                "sink_arg_idx": 0,
                "steps": [
                    {"file": "src/server.c", "function": "handle_request",
                     "line": 3, "code": "read(fd, buf, n)",
                     "variable": "buf"},
                    {"file": "src/server.c", "function": "run_cmd",
                     "line": 9, "code": "system(cmd)", "variable": "cmd"},
                ],
            },
        ],
    }


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    (root / "src").mkdir(parents=True)
    (root / "src" / "server.c").write_text(
        "void handle_request(int fd) {\n"
        "    char buf[64];\n"
        "    read(fd, buf, 64);\n"
        "    run_cmd(buf);\n"
        "}\n"
        "\n"
        "void run_cmd(const char *cmd) {\n"
        "    /* sink */\n"
        "    system(cmd);\n"
        "}\n",
        encoding="utf-8",
    )
    return root


def _mk_run(project: Path, name: str, content_hash: str) -> Path:
    run = project / name
    run.mkdir(parents=True)
    (run / ".raptor-run.json").write_text(
        json.dumps({"status": "completed", "content_hash": content_hash}),
        encoding="utf-8",
    )
    return run


class TestSiblingRoundTrip:
    def test_persisted_flows_import_into_a_sibling_run(
        self, tmp_path: Path, target: Path,
    ) -> None:
        project = tmp_path / "proj"
        earlier = _mk_run(project, "audit-run", "hash1234")
        later = _mk_run(project, "agentic-run", "hash1234")

        _persist_joern_flows(earlier, target, _flows())

        imported = import_sibling_joern_flows(later)
        assert imported is not None
        key = "src/server.c:handle_request"
        assert key in imported
        assert imported[key][0]["sink_call"] == "system"

    def test_taintflow_objects_serialise(
        self, tmp_path: Path, target: Path,
    ) -> None:
        from packages.joern.models import TaintFlow

        project = tmp_path / "proj"
        earlier = _mk_run(project, "audit-run", "hash1234")
        later = _mk_run(project, "agentic-run", "hash1234")
        flows = {
            k: [TaintFlow.from_dict(d) for d in v]
            for k, v in _flows().items()
        }

        _persist_joern_flows(earlier, target, flows)

        imported = import_sibling_joern_flows(later)
        assert imported is not None
        steps = imported["src/server.c:handle_request"][0]["steps"]
        assert steps[-1]["function"] == "run_cmd"

    def test_empty_and_malformed_sets_write_nothing(
        self, tmp_path: Path, target: Path,
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()
        _persist_joern_flows(run, target, {})
        _persist_joern_flows(run, target, {"k": "not-a-list"})
        assert not (run / "joern-flows.json").exists()
        assert not (run / "joern.sarif").exists()


class TestSarifEmission:
    def test_sarif_lands_at_run_root_with_function_steps(
        self, tmp_path: Path, target: Path,
    ) -> None:
        run = tmp_path / "run"
        run.mkdir()

        _persist_joern_flows(run, target, _flows())

        sarif = json.loads((run / "joern.sarif").read_text(encoding="utf-8"))
        results = sarif["runs"][0]["results"]
        assert results, "flow did not convert to a SARIF result"
        locations = (results[0]["codeFlows"][0]["threadFlows"][0]
                     ["locations"])
        names = [
            ll["name"]
            for loc in locations
            for ll in loc["location"].get("logicalLocations", [])
        ]
        # The understand-graph SARIF ingest links thread-flow steps to
        # function nodes by logicalLocations name — without these the
        # emitted codeFlow cannot corroborate anything.
        assert names == ["handle_request", "run_cmd"]

    def test_graph_replay_lane_ingests_the_persisted_sarif(
        self, tmp_path: Path, target: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """End-to-end consumption: the non-agentic *.sarif replay lane
        (ingest_codeql_sarif) turns the persisted flow into TAINTS
        edges between the understand snapshot's function nodes."""
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "home" / "share"))
        from core.understand_graph import ingest_codeql_sarif
        from core.understand_graph.ingest import (
            _upsert_node,
            _upsert_snapshot,
        )
        from core.understand_graph.schema import function_ref
        from core.understand_graph.store import graph_write_txn

        run = tmp_path / "run"
        run.mkdir()
        _persist_joern_flows(run, target, _flows())

        graph_path = tmp_path / "graph.db"
        with graph_write_txn(graph_path) as conn:
            _upsert_snapshot(conn, "snap-u", str(target), run,
                             producer="understand")
            for name, line in (("handle_request", 1), ("run_cmd", 7)):
                _upsert_node(
                    conn, "snap-u", "function",
                    function_ref("src/server.c", name),
                    {"name": name, "file": "src/server.c",
                     "line_start": line, "line_end": line + 4},
                )

        assert ingest_codeql_sarif(
            run, str(target), graph_path=graph_path,
        ) is not None

        import sqlite3
        conn = sqlite3.connect(graph_path)
        conn.row_factory = sqlite3.Row
        try:
            taints = conn.execute(
                "SELECT s.name AS src, d.name AS dst FROM edges e "
                "JOIN nodes s ON s.id = e.src_id "
                "JOIN nodes d ON d.id = e.dst_id "
                "WHERE e.kind = 'TAINTS'",
            ).fetchall()
        finally:
            conn.close()
        assert [(r["src"], r["dst"]) for r in taints] == [
            ("handle_request", "run_cmd"),
        ]


class TestMergeAndDrainPersist:
    def _patch_merge_internals(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import core.evidence

        monkeypatch.setattr(
            core.evidence, "build_evidence_index",
            lambda **_kw: {},
        )

    def test_merge_with_persist_dir_writes_the_artifacts(
        self, tmp_path: Path, target: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._patch_merge_internals(monkeypatch)
        run = tmp_path / "run"
        run.mkdir()

        merge_joern_flows(
            _flows(), {}, {}, None,
            persist_dir=run, target_path=target,
        )

        assert (run / "joern-flows.json").exists()
        assert (run / "joern.sarif").exists()

    def test_merge_without_persist_dir_writes_nothing(
        self, tmp_path: Path, target: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._patch_merge_internals(monkeypatch)
        run = tmp_path / "run"
        run.mkdir()

        merge_joern_flows(_flows(), {}, {}, None)

        assert not (run / "joern-flows.json").exists()

    def test_drain_passes_persist_through(
        self, tmp_path: Path, target: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._patch_merge_internals(monkeypatch)
        run = tmp_path / "run"
        run.mkdir()
        future: Future = Future()
        future.set_result(_flows())

        drain_joern_future(
            future, {}, {}, None,
            persist_dir=run, target_path=target,
        )

        assert (run / "joern-flows.json").exists()
