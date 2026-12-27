"""Feasibility formatting reads stored result metadata without a query."""

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import TypeVar

import pytest

from core.audit import path_feasibility as audit
from core.audit.sweep import SweepResult


T = TypeVar("T")


class HiddenRows(list[T]):
    def __bool__(self) -> bool:
        return False

    def __iter__(self) -> Iterator[T]:
        return iter(())


class RaisingRows(list[T]):
    def __iter__(self) -> Iterator[T]:
        raise RuntimeError("result iteration override called")


class HiddenDetails(dict[str, object]):
    def __bool__(self) -> bool:
        return False


class RedirectedDetails(dict[str, object]):
    def get(self, key: str, default: object = None) -> object:
        return default


class UnmatchedScope(str):
    def __eq__(self, other: object) -> bool:
        return False


class ReversedOutcome(str):
    def __eq__(self, other: object) -> bool:
        return other == "refuted"


class HiddenOutput(str):
    def __bool__(self) -> bool:
        return False


@pytest.mark.parametrize("mode", [
    "hidden-errors", "raising-errors", "hidden-details", "redirected-details",
    "hidden-unknown", "hidden-reasons", "redirected-scope", "redirected-outcome",
    "hidden-output", "plain-confirmed", "plain-refuted", "plain-partial",
])
def test_original_response_formatter_reads_stored_result(mode: str) -> None:
    record = SweepResult("smt", "record", "condition", "confirmed", raw_output="stored output")
    expected: bool | None = True
    expected_error = ""
    expected_reason = "stored output"
    partial_reason = "encoded predicate subset is satisfiable; complete conjunction unavailable"
    if mode in {"hidden-errors", "raising-errors"}:
        record.errors = HiddenRows(["owned error"]) if mode == "hidden-errors" else RaisingRows(["owned error"])
        expected = None
        expected_error = "owned error"
    elif mode == "hidden-details":
        record.details = HiddenDetails({"smt_available": False})
        expected = None
        expected_reason = "SMT solver unavailable"
    elif mode in {"redirected-details", "hidden-unknown", "hidden-reasons", "plain-partial"}:
        details: dict[str, object] = {"oracle_scope": "supplied-predicates", "feasible": True}
        if mode == "redirected-details":
            record.details = RedirectedDetails({**details, "unknown": ["unencoded"]})
        elif mode == "hidden-reasons":
            record.details = {**details, "unknown_reasons": HiddenRows([{"kind": "unrecognized_form"}])}
        else:
            record.details = {**details, "unknown": HiddenRows(["unencoded"]) if mode == "hidden-unknown" else ["unencoded"]}
        expected = None
        expected_reason = partial_reason
    elif mode == "redirected-scope":
        record.outcome = "refuted"
        record.details = {"oracle_scope": UnmatchedScope("supplied-predicates"), "feasible": True}
    elif mode == "redirected-outcome":
        record.outcome = ReversedOutcome("confirmed")
    elif mode == "hidden-output":
        record.raw_output = HiddenOutput("stored output")
    elif mode == "plain-refuted":
        record.outcome = "refuted"
        expected = False
    condition = audit.PathCondition("Value > 0")
    snapshot = [condition]
    path = Path(audit.__file__)
    tree = ast.parse(path.read_text())
    helper = next((node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and node.name == "_feasibility_from_sweep"), None)
    if helper is not None:
        body = helper.body
    else:
        target = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == "check_path_feasibility")
        guarded = next(node for node in target.body if isinstance(node, ast.Try))
        start = next(index for index, node in enumerate(guarded.body)
                     if isinstance(node, ast.Assign)
                     and any(isinstance(name, ast.Name) and name.id == "details" for name in node.targets))
        body = guarded.body[start:]
    wrapper = ast.FunctionDef(
        name="render_record", args=ast.arguments(posonlyargs=[],
            args=[ast.arg(arg="result"), ast.arg(arg="condition_snapshot")],
            kwonlyargs=[], kw_defaults=[], defaults=[]), body=body, decorator_list=[],
    )
    namespace = dict(vars(audit))
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    result = namespace["render_record"](record, snapshot)
    assert result.feasible is expected
    assert result.error == expected_error
    assert result.reasoning == expected_reason
    assert result.conditions is snapshot
    assert result.conditions[0] is condition
