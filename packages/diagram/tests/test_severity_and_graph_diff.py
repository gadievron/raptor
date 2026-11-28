"""Findings severity tiers render, and the graph diff has a producer.

The findings summary used to read only ``vuln_type``/verdict while
producers also emit severity tiers, and ``graph-diff.json`` was parsed
by the renderer with no pipeline writer (operators had to hand-pipe
``raptor-graph-query --diff`` output into the run directory).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from packages.diagram import cli
from packages.diagram.findings_summary import generate_severity_pie
from packages.diagram.renderer import render_directory


class TestSeverityPie:
    def test_tiers_counted_with_assessment_preferred(self) -> None:
        findings = [
            {"severity_assessment": "critical", "severity": "warning"},
            {"severity_assessment": "high"},
            {"severity": "error"},       # scanner fallback → High
            {"severity": "warning"},     # → Medium
            {"severity_assessment": "low"},
            {},                          # → Unspecified
        ]
        pie = generate_severity_pie(findings)
        assert 'pie title Severity Tiers' in pie
        assert '"Critical" : 1' in pie
        assert '"High" : 2' in pie
        assert '"Medium" : 1' in pie
        assert '"Low" : 1' in pie
        assert '"Unspecified" : 1' in pie

    def test_empty_findings_degrade(self) -> None:
        assert '"No findings" : 1' in generate_severity_pie([])

    def test_renderer_includes_the_severity_pie(self, tmp_path: Path) -> None:
        (tmp_path / "findings.json").write_text(json.dumps({
            "findings": [
                {"vuln_type": "sql_injection", "severity_assessment": "high",
                 "is_true_positive": True},
                {"vuln_type": "xss", "severity": "warning",
                 "is_true_positive": False},
            ],
        }), encoding="utf-8")
        content = render_directory(tmp_path, target="demo")
        assert "## Findings Summary" in content
        assert "pie title Severity Tiers" in content
        assert '"High" : 1' in content
        assert '"Medium" : 1' in content


def _seed_snapshots(graph_path: Path, target: Path, run: Path,
                    count: int) -> None:
    from core.understand_graph.ingest import _upsert_node, _upsert_snapshot
    from core.understand_graph.schema import function_ref
    from core.understand_graph.store import graph_write_txn

    graph_path.parent.mkdir(parents=True, exist_ok=True)
    with graph_write_txn(graph_path) as conn:
        for i in range(count):
            snap = f"snap-{i}"
            _upsert_snapshot(conn, snap, str(target), run,
                             producer="understand")
            _upsert_node(
                conn, snap, "entry_point",
                function_ref("src/a.c", f"entry_{i}"),
                {"name": f"entry_{i}", "file": "src/a.c"},
            )


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Pin HOME/XDG so ProjectManager never resolves this host's real
    # projects into graph_path_for_run.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "home" / "share"))
    return tmp_path


class TestGraphDiffMaterialisation:
    def _run_dir(self, tmp_path: Path) -> tuple[Path, Path]:
        out_dir = tmp_path / "run"
        out_dir.mkdir()
        target = tmp_path / "target"
        target.mkdir()
        return out_dir, target

    def test_two_snapshots_write_the_diff_and_it_renders(
        self, isolated_home: Path,
    ) -> None:
        out_dir, target = self._run_dir(isolated_home)
        _seed_snapshots(
            out_dir / "graph" / "raptor.graph.sqlite", target, out_dir, 2,
        )

        assert cli.main([str(out_dir), "--no-report"]) == 0

        diff_path = out_dir / "graph-diff.json"
        assert diff_path.exists()
        payload = json.loads(diff_path.read_text(encoding="utf-8"))
        assert payload.get("is_diffable") is True
        # The consumer lane picks the materialised file up in the same
        # invocation.
        rendered = (out_dir / "diagrams.md").read_text(encoding="utf-8")
        assert "Graph Snapshot Diff" in rendered
        assert "_Source: `graph-diff.json`_" in rendered

    def test_single_snapshot_writes_nothing(
        self, isolated_home: Path,
    ) -> None:
        out_dir, target = self._run_dir(isolated_home)
        _seed_snapshots(
            out_dir / "graph" / "raptor.graph.sqlite", target, out_dir, 1,
        )

        assert cli.main([str(out_dir), "--no-report"]) == 0

        assert not (out_dir / "graph-diff.json").exists()

    def test_existing_operator_diff_is_never_overwritten(
        self, isolated_home: Path,
    ) -> None:
        out_dir, target = self._run_dir(isolated_home)
        _seed_snapshots(
            out_dir / "graph" / "raptor.graph.sqlite", target, out_dir, 2,
        )
        operator_payload = {"is_diffable": False,
                            "reason": "operator-pinned pair"}
        (out_dir / "graph-diff.json").write_text(
            json.dumps(operator_payload), encoding="utf-8",
        )

        assert cli.main([str(out_dir), "--no-report"]) == 0

        assert json.loads(
            (out_dir / "graph-diff.json").read_text(encoding="utf-8"),
        ) == operator_payload

    def test_stdout_mode_stays_read_only(self, isolated_home: Path) -> None:
        out_dir, target = self._run_dir(isolated_home)
        _seed_snapshots(
            out_dir / "graph" / "raptor.graph.sqlite", target, out_dir, 2,
        )

        assert cli.main([str(out_dir), "--stdout", "--no-report"]) == 0

        assert not (out_dir / "graph-diff.json").exists()
        assert not (out_dir / "diagrams.md").exists()

    def test_no_graph_writes_nothing(self, isolated_home: Path) -> None:
        out_dir, _target = self._run_dir(isolated_home)

        assert cli.main([str(out_dir), "--no-report"]) == 0

        assert not (out_dir / "graph-diff.json").exists()
