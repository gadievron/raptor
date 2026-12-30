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


def _limits(tree, call):
    """The text of the ``limits`` of *call*, with that of a variable it names."""
    text = next((ast.unparse(k.value) for k in call.keywords if k.arg == "limits"), "")
    names = {node.id for node in ast.walk(ast.parse(text or "None")) if isinstance(node, ast.Name)}
    return " ".join([text, *(ast.unparse(node.value) for node in ast.walk(tree)
                             if isinstance(node, ast.Assign)
                             and any(isinstance(t, ast.Name) and t.id in names
                                     for t in node.targets))])


@pytest.mark.parametrize(("name", "timeout", "count"), [
    ("query_runner.py", "RaptorConfig.CODEQL_ANALYZE_TIMEOUT", 3),
    ("database_manager.py", "RaptorConfig.CODEQL_TIMEOUT", 1),
])
def test_every_long_codeql_run_gets_that_budget(name, timeout, count):
    tree = ast.parse((SOURCES / name).read_text())
    runs = [{k.arg: ast.unparse(k.value) for k in node.keywords} | {"limits": _limits(tree, node)}
            for node in ast.walk(tree) if isinstance(node, ast.Call)
            and ast.unparse(node.func) == "sandbox_run"]
    long_runs = [run for run in runs if run.get("timeout") == timeout]
    assert len(long_runs) == count
    assert all(f"cpu_limits_for_wall_time({timeout})" in run["limits"] for run in long_runs)
