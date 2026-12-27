"""Report expressions accept the rejection category's JSON string form.

Only the original reporting expression is evaluated; no path query is run.
"""

import ast
import json
from pathlib import Path
import warnings

import pytest

from core.smt_solver.path_feasibility import PathSMTResult
from core.smt_solver.rejection import Rejection, RejectionKind


@pytest.mark.parametrize("module,function,binding", [
    ("smt_verbs.py", "_result_to_dict", "result"),
    ("smt_path.py", "validate_path", "smt_result"),
])
@pytest.mark.parametrize("kind", [
    RejectionKind.LEX_EMPTY,
    RejectionKind.PARENS_NOT_SUPPORTED,
    RejectionKind.MIXED_PRECEDENCE,
])
@pytest.mark.parametrize("json_roundtrip", [False, True])
def test_original_report_expression_preserves_stored_kind(
    module: str, function: str, binding: str,
    kind: RejectionKind, json_roundtrip: bool,
) -> None:
    stored_kind = json.loads(json.dumps(kind)) if json_roundtrip else kind
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always", DeprecationWarning)
        rejection = Rejection("input", stored_kind, "detail", "hint")
    result = PathSMTResult(None, [], [], ["input"], {}, False, "not queried",
                           unknown_reasons=[rejection])
    root = Path(__file__).resolve().parents[3]
    path = root / "packages" / "exploit_feasibility" / module
    tree = ast.parse(path.read_text())
    target = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == function)
    report = next(node.value for node in target.body
                  if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict))
    expression = next(value for key, value in zip(report.keys, report.values)
                      if isinstance(key, ast.Constant) and key.value == "unknown_reasons")
    output = eval(compile(ast.Expression(expression), str(path), "eval"), {binding: result})
    assert output == [{"text": "input", "kind": kind.value,
                       "detail": "detail", "hint": "hint"}]
    assert type(output[0]["kind"]) is str
    assert rejection.kind is stored_kind
    assert json.loads(json.dumps(output))[0]["kind"] == kind.value
