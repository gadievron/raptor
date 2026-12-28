"""CodeQL's many threads must not use up the CPU budget before the time limit."""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

from core.sandbox import preexec

SOURCES = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("standing", "wall", "cpus", "expected"), [
    (3600, 2400, 12, {"cpu_seconds": 2400 * 12 + 300}),
    (3600, 60, 2, {"cpu_seconds": 3600}),               # Never below the standing budget.
    (0, 2400, 12, {}),                                  # Switched off by the operator.
    (3600, 10**9, 1, {"cpu_seconds": 86400 + 300}),     # A broken timeout stays bounded.
])
def test_budget_follows_the_time_limit(monkeypatch, standing, wall, cpus, expected):
    monkeypatch.setattr(preexec, "standing_cpu_seconds", lambda: standing)
    monkeypatch.setattr(os, "sched_getaffinity", lambda _pid: set(range(cpus)), raising=False)
    assert preexec.cpu_limits_for_wall_time(wall) == expected


@pytest.mark.parametrize(("name", "timeout", "count"), [
    ("query_runner.py", "RaptorConfig.CODEQL_ANALYZE_TIMEOUT", 4),
    ("database_manager.py", "RaptorConfig.CODEQL_TIMEOUT", 1),
])
def test_every_long_codeql_run_gets_that_budget(name, timeout, count):
    tree = ast.parse((SOURCES / name).read_text())
    runs = [{k.arg: ast.unparse(k.value) for k in node.keywords}
            for node in ast.walk(tree) if isinstance(node, ast.Call)
            and ast.unparse(node.func) == "sandbox_run"]
    long_runs = [run for run in runs if run.get("timeout") == timeout]
    assert len(long_runs) == count
    assert all(f"cpu_limits_for_wall_time({timeout})" in run["limits"] for run in long_runs)


def test_a_switched_off_time_limit_keeps_the_standing_budget():
    """``--phase-timeout 0`` sets CODEQL_TIMEOUT to None, which has no budget."""
    tree = ast.parse((SOURCES / "database_manager.py").read_text())
    limits = next(k.value for node in ast.walk(tree) if isinstance(node, ast.Call)
                  for k in node.keywords
                  if k.arg == "limits" and "CODEQL_TIMEOUT" in ast.unparse(k.value))
    config = type("Config", (), {"CODEQL_TIMEOUT": None})
    code = compile(ast.Expression(limits), "limits", "eval")
    assert eval(code, {"RaptorConfig": config,
                       "cpu_limits_for_wall_time": preexec.cpu_limits_for_wall_time}) is None
