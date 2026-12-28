"""Long campaigns and JVM tools get the CPU time their time limit allows."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import core.sandbox
from core.sandbox.preexec import cpu_limits_for_wall_time

ROOT = Path(__file__).resolve().parents[3]

# Per file: how many launches use this time limit, and whether they get the
# budget. A bare target, a replay or a build keeps the standing limit.
LAUNCHES = [
    ("packages/fuzzing/libfuzzer_runner.py", "wall_time", 1, True),
    ("packages/fuzzing/afl_runner.py", "self.timeout_s", 1, True),
    ("packages/fuzzing/afl_runner.py", "300", 1, False),
    ("packages/fuzzing/cargofuzz_runner.py", "self.build_timeout", 1, False),
    ("packages/fuzzing/jazzer_runner.py", "self.build_timeout", 1, False),
    ("packages/ghidra/headless.py", "timeout", 3, True),
    ("packages/ghidra/server.py", "self.lifetime_s + _SHUTDOWN_GRACE_S", 1, True),
]


@pytest.mark.parametrize(("name", "timeout", "count", "budget"), LAUNCHES)
def test_launch_budget(name, timeout, count, budget):
    launches = [
        {k.arg: ast.unparse(k.value) for k in node.keywords}
        for node in ast.walk(ast.parse((ROOT / name).read_text()))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func).split(".")[-1] == "_sandbox_run"]
    found = [launch.get("limits") for launch in launches
             if launch.get("timeout") == timeout]
    assert found == [f"cpu_limits_for_wall_time({timeout})" if budget else None] * count
    # A launch with a new time limit must be added to the table.
    assert {launch["timeout"] for launch in launches} == {
        row[1] for row in LAUNCHES if row[0] == name}


@pytest.fixture
def codeql_launch(monkeypatch, tmp_path):
    from packages.hypothesis_validation.adapters import base

    seen = {}
    monkeypatch.setattr(core.sandbox, "run", lambda _cmd, **kw: seen.update(kw))

    def launch(follows, **options):
        seen.clear()
        base.make_sandbox_runner(
            target=tmp_path, cpu_time_follows_timeout=follows)(["codeql"], **options)
        return seen.get("limits")
    return launch


def test_adapter_budget_keeps_the_limits_of_the_call(codeql_launch):
    budget = cpu_limits_for_wall_time(9000)
    assert budget["cpu_seconds"] >= 9000
    assert codeql_launch(True, timeout=9000) == budget
    assert codeql_launch(True, timeout=9000, limits={"nproc": 7}) == {**budget, "nproc": 7}
    assert codeql_launch(True, timeout=9000, limits={"cpu_seconds": 5}) == {"cpu_seconds": 5}
    assert codeql_launch(True) is None              # No time limit: nothing to derive from.
    assert codeql_launch(False, timeout=9000) is None  # Semgrep and Coccinelle: unchanged.


def test_every_codeql_adapter_launch_asks_for_the_budget():
    source = ROOT / "packages/hypothesis_validation/adapters/codeql.py"
    makers = [{k.arg: ast.unparse(k.value) for k in node.keywords}
              for node in ast.walk(ast.parse(source.read_text()))
              if isinstance(node, ast.Call)
              and ast.unparse(node.func) == "make_sandbox_runner"]
    assert [m.get("cpu_time_follows_timeout") for m in makers] == ["True"] * 3
