"""Report lists retain stored members without calling override hooks.

Only reporting expressions run, against a data-only result record.
"""

import ast
from collections.abc import Iterator
import json
from pathlib import Path
from typing import TypeVar

import pytest

from core.smt_solver.path_feasibility import PathSMTResult
from core.smt_solver.rejection import Rejection, RejectionKind


T = TypeVar("T")


class HiddenRows(list[T]):
    def __iter__(self) -> Iterator[T]:
        return iter(())


class RaisingRows(list[T]):
    def __iter__(self) -> Iterator[T]:
        raise RuntimeError("report must not call an overriding iterator")


@pytest.mark.parametrize("module,function,binding", [
    ("smt_verbs.py", "_result_to_dict", "result"),
    ("smt_path.py", "validate_path", "smt_result"),
])
@pytest.mark.parametrize("field", [
    "satisfied", "unsatisfied", "summary_axioms", "wp_conjuncts", "unknown_reasons",
])
@pytest.mark.parametrize("rows_type", [HiddenRows, RaisingRows, list])
def test_original_report_expression_snapshots_stored_rows(
    module: str, function: str, binding: str, field: str, rows_type: type[list[object]],
) -> None:
    record = Rejection("input", json.loads(json.dumps(RejectionKind.LEX_EMPTY)),
                       "detail", "hint")
    rows = rows_type([record] if field == "unknown_reasons" else ["stored"])
    result = PathSMTResult(None, [], [], [], {}, False, "data fixture")
    setattr(result, field, rows)
    path = Path(__file__).resolve().parents[3] / "packages" / "exploit_feasibility" / module
    tree = ast.parse(path.read_text())
    target = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == function)
    report = next(node.value for node in target.body
                  if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict))
    expression = next(value for key, value in zip(report.keys, report.values)
                      if isinstance(key, ast.Constant) and key.value == field)
    output = eval(compile(ast.Expression(expression), str(path), "eval"), {binding: result})
    if field == "unknown_reasons":
        assert output == [{"text": "input", "kind": "lex_empty",
                           "detail": "detail", "hint": "hint"}]
    else:
        assert output == ["stored"]
    assert type(output) is list
    assert output is not rows
    rows.clear()
    assert len(output) == 1
