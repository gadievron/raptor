"""Stored unencoded conditions control result and report completeness.

These are data-construction/report-expression checks, not SMT queries.
"""

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.smt_solver.path_feasibility import PathSMTResult


class HiddenConditions(list[str]):
    def __bool__(self) -> bool:
        return False

    def __len__(self) -> int:
        return 0

    def __iter__(self) -> Iterator[str]:
        return iter(())


class InventedConditions(list[str]):
    def __bool__(self) -> bool:
        return True

    def __len__(self) -> int:
        return 1

    def __iter__(self) -> Iterator[str]:
        return iter(("invented",))


@pytest.mark.parametrize("unknown,stored", [
    (HiddenConditions(["unencoded"]), ["unencoded"]),
    (InventedConditions(), []),
    (["unencoded"], ["unencoded"]),
    ([], []),
])
def test_result_completeness_uses_stored_conditions(
    unknown: list[str], stored: list[str],
) -> None:
    result = PathSMTResult(True, [], [], unknown, {}, True, "data fixture",
                           wp_complete=True)
    assert result.wp_complete is (not stored)


@pytest.mark.parametrize("module,function,binding", [
    ("smt_verbs.py", "_result_to_dict", "result"),
    ("smt_path.py", "validate_path", "smt_result"),
])
@pytest.mark.parametrize("unknown,stored", [
    (HiddenConditions(["unencoded"]), ["unencoded"]),
    (InventedConditions(), []),
    (["unencoded"], ["unencoded"]),
    ([], []),
])
def test_original_report_keeps_conditions_and_completeness_consistent(
    module: str, function: str, binding: str,
    unknown: list[str], stored: list[str],
) -> None:
    result = PathSMTResult(True, [], [], [], {}, True, "data fixture", wp_complete=True)
    result.unknown = unknown
    path = Path(__file__).resolve().parents[3] / "packages" / "exploit_feasibility" / module
    tree = ast.parse(path.read_text())
    target = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == function)
    report = next(node.value for node in target.body
                  if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict))
    pairs = [(key, value) for key, value in zip(report.keys, report.values)
             if isinstance(key, ast.Constant) and key.value in {"unknown", "wp_complete"}]
    expression = ast.Dict(keys=[key for key, _ in pairs], values=[value for _, value in pairs])
    output = eval(compile(ast.fix_missing_locations(ast.Expression(expression)), str(path), "eval"), {binding: result})
    assert output == {"unknown": stored, "wp_complete": not stored}
    assert output["unknown"] is not unknown
