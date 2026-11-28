"""Graph consumers honor binary-oracle SUPPRESSED_BY dead-code edges.

The inventory builder propagates suppression-grade ``absent`` verdicts
into the graph store as SUPPRESSED_BY edges. These tests pin the
consumer side: ``fuzz_targets`` and ``coverage_residual`` drop
compiler-removed functions, ``dashboard_summary`` does not count the
synthetic outcome nodes as validations, and non-suppression-grade rows
fail open.
"""

import pytest

from core.testing.state_isolation import pin_user_state_dirs
from core.understand_graph import (
    coverage_residual,
    dashboard_summary,
    fuzz_targets,
    propagate_binary_verdicts,
)
from core.understand_graph.tests.test_validates_join import _write_two_flow_run


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path):
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, tmp_path / "user")
        patch.setenv("HOME", str(tmp_path / "home"))
        patch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
        patch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
        patch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
        yield


def _suppress_entry(graph_path) -> int:
    return propagate_binary_verdicts(
        graph_path, {"server.c::handle_request": "absent"},
        binary_path="/tmp/bin/app",
    )


def test_fuzz_targets_drop_oracle_absent_functions(tmp_path):
    target, run = tmp_path / "target", tmp_path / "run"
    graph = _write_two_flow_run(run, target)
    before = fuzz_targets(graph, str(target))
    assert {t["function"] for t in before} == {"handle_request"}

    assert _suppress_entry(graph) == 1
    after = fuzz_targets(graph, str(target))
    assert after == []


def test_coverage_residual_drops_oracle_absent_entries(tmp_path):
    target, run = tmp_path / "target", tmp_path / "run"
    graph = _write_two_flow_run(run, target)
    before = coverage_residual(graph, str(target))
    assert {p["sink"]["id"] for p in before} == {"SINK-1", "SINK-2"}

    assert _suppress_entry(graph) == 1
    assert coverage_residual(graph, str(target)) == []


def test_dashboard_summary_does_not_count_absent_markers_as_validated(tmp_path):
    target, run = tmp_path / "target", tmp_path / "run"
    graph = _write_two_flow_run(run, target)
    assert _suppress_entry(graph) == 1
    summary = dashboard_summary(graph)
    assert summary["totals"]["validated"] == 0


def test_unstamped_absent_rows_fail_open(tmp_path):
    """Rows without the suppression_grade stamp never suppress.

    Simulates a graph written by an older, tier-blind propagation by
    stripping the stamp the current writer adds.
    """
    import sqlite3
    from contextlib import closing

    target, run = tmp_path / "target", tmp_path / "run"
    graph = _write_two_flow_run(run, target)
    assert _suppress_entry(graph) == 1
    with closing(sqlite3.connect(graph)) as conn, conn:
        conn.execute(
            "UPDATE nodes SET props_json = json_remove("
            "props_json, '$.suppression_grade') "
            "WHERE kind = 'verified_outcome'"
        )
    assert {t["function"] for t in fuzz_targets(graph, str(target))} == {
        "handle_request"
    }
    assert {p["sink"]["id"] for p in coverage_residual(graph, str(target))} == {
        "SINK-1", "SINK-2",
    }
