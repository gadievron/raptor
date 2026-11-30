"""Exec-timeout budget guard for witness-execution tests.

``compile_and_execute`` runs a child with a caller-chosen ``timeout``.
In the default CI tier every test also runs under the tier wall guard
(``RAPTOR_MAX_TEST_SECONDS=10``, flag-not-kill — see the root
conftest). A witness test that configures an exec timeout close to or
above that wall turns any legitimately-hung child into a WALL-GUARD
failure instead of the honest in-test timeout verdict: the child is
reaped and classified correctly, but the test is then flagged for
taking longer than the tier budget. That is exactly how a bounded,
correctly-handled 15s exec timeout once presented as a red default
tier. This module pins the invariant structurally, at collection cost
only (pure ``ast`` scan, no execution).

Escape hatch: a test that deliberately needs a longer exec window must
carry ``@pytest.mark.wall_budget(seconds)`` — the same raise-only
widening the wall guard itself honors — so the exec timeout and the
test's wall budget move together and the guard stays consistent with
what the tier actually enforces.
"""

from __future__ import annotations

import ast
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent

# Ceiling for a literal ``timeout=`` on compile_and_execute in a
# default-tier witness test. The default tier wall budget is 10s and a
# witness test spends ~2-3s in sandboxed compile + sandbox setup before
# the child even runs, plus teardown; 5s leaves that overhead real
# headroom under the wall even when the child burns the whole budget.
# Lower would start flaking genuinely slow-but-correct children
# (sanitizer startup alone can take over a second on loaded runners);
# higher re-opens the gap where an honest exec timeout breaches the
# tier wall and reports as a slow-test failure.
_MAX_EXEC_TIMEOUT_S = 5


def _has_wall_budget_waiver(decorators: list[ast.expr]) -> bool:
    for dec in decorators:
        node: ast.expr = dec
        if isinstance(node, ast.Call):
            node = node.func
        if isinstance(node, ast.Attribute) and node.attr == "wall_budget":
            return True
    return False


def _scan_module(source: str, filename: str) -> tuple[int, list[str]]:
    """Return (compile_and_execute call count, violation messages)."""
    tree = ast.parse(source, filename=filename)
    calls = 0
    violations: list[str] = []

    def visit(node: ast.AST, waived: bool) -> None:
        nonlocal calls
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            waived = waived or _has_wall_budget_waiver(node.decorator_list)
        if isinstance(node, ast.Call):
            func = node.func
            name = (func.id if isinstance(func, ast.Name)
                    else func.attr if isinstance(func, ast.Attribute)
                    else None)
            if name == "compile_and_execute":
                calls += 1
                for kw in node.keywords:
                    if kw.arg != "timeout" or waived:
                        continue
                    value = kw.value
                    if not (isinstance(value, ast.Constant)
                            and type(value.value) is int):
                        violations.append(
                            f"{filename}:{node.lineno}: timeout must be a "
                            "literal int so this guard can audit it "
                            "(or mark the test with "
                            "@pytest.mark.wall_budget)"
                        )
                    elif value.value > _MAX_EXEC_TIMEOUT_S:
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            f"timeout={value.value} exceeds the "
                            f"{_MAX_EXEC_TIMEOUT_S}s default-tier exec "
                            "ceiling (add @pytest.mark.wall_budget if "
                            "the longer window is deliberate)"
                        )
        for child in ast.iter_child_nodes(node):
            visit(child, waived)

    visit(tree, False)
    return calls, violations


def test_witness_exec_timeouts_fit_default_tier_wall() -> None:
    total_calls = 0
    violations: list[str] = []
    for path in sorted(_TESTS_DIR.glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue  # this module's fixtures are synthetic strings
        calls, found = _scan_module(path.read_text(), path.name)
        total_calls += calls
        violations.extend(found)
    assert violations == [], "\n".join(violations)
    # Vacuity guard: if the witness tests move or the call is renamed,
    # this test must fail loudly instead of silently guarding nothing.
    assert total_calls > 0, (
        "no compile_and_execute calls found under "
        f"{_TESTS_DIR} — guard target moved?"
    )


def test_guard_flags_oversized_literal() -> None:
    src = (
        "def test_x():\n"
        "    compile_and_execute('c', target_file_path='f',"
        " artifact_id='a', timeout=15)\n"
    )
    calls, violations = _scan_module(src, "synthetic.py")
    assert calls == 1
    assert len(violations) == 1
    assert "timeout=15" in violations[0]


def test_guard_flags_unauditable_timeout() -> None:
    src = (
        "def test_x(t):\n"
        "    compile_and_execute('c', timeout=t)\n"
    )
    _, violations = _scan_module(src, "synthetic.py")
    assert len(violations) == 1
    assert "literal int" in violations[0]


def test_guard_honors_wall_budget_waiver() -> None:
    src = (
        "import pytest\n"
        "@pytest.mark.wall_budget(30)\n"
        "def test_x():\n"
        "    compile_and_execute('c', timeout=20)\n"
        "@pytest.mark.wall_budget(30)\n"
        "class TestY:\n"
        "    def test_y(self):\n"
        "        compile_and_execute('c', timeout=20)\n"
    )
    calls, violations = _scan_module(src, "synthetic.py")
    assert calls == 2
    assert violations == []


def test_guard_accepts_ceiling_and_default() -> None:
    src = (
        "def test_x():\n"
        f"    compile_and_execute('c', timeout={_MAX_EXEC_TIMEOUT_S})\n"
        "def test_y():\n"
        "    compile_and_execute('c')\n"  # omitted → callee default
    )
    calls, violations = _scan_module(src, "synthetic.py")
    assert calls == 2
    assert violations == []
