"""Numeric metadata errors reach the CLI's existing argument-error formatter.

Only real normalization and the original exception handlers run, never main
or the feasibility checker.
"""

import ast
import copy
import io
import json
from pathlib import Path
import sys

import pytest

from packages.exploit_feasibility.smt_path import _normalise_conditions


@pytest.mark.parametrize("index_json", ["1e999", "-1e999", "NaN", '"not-index"', "[]", "{}"])
def test_invalid_index_uses_original_cli_argument_error_handler(
    index_json: str, capsys: pytest.CaptureFixture[str],
) -> None:
    payload = json.loads('[{"text":"Count > 0","step_index":' + index_json + '}]')
    with pytest.raises((OverflowError, ValueError, TypeError)) as caught:
        _normalise_conditions(payload)
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    guarded = next(n for n in main.body if isinstance(n, ast.Try)
                   and any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                           and c.func.id == "validate_path" for c in ast.walk(n)))
    error = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    wrapper = ast.FunctionDef(name="render_argument_error", args=ast.arguments(
        posonlyargs=[], args=[ast.arg(arg="failure")], kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=[ast.Try(body=[ast.Raise(exc=ast.Name(id="failure", ctx=ast.Load()))],
                      handlers=copy.deepcopy(guarded.handlers), orelse=[], finalbody=[])],
        decorator_list=[])
    namespace: dict[str, object] = {"sys": sys}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[error, wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    render = namespace["render_argument_error"]
    assert callable(render)
    assert render(caught.value) == 2
    assert capsys.readouterr().err.startswith("raptor-smt-validate-path: ")


@pytest.mark.parametrize("index_json,expected", [("0", 0), ("7", 7), ('"7"', 7)])
def test_valid_index_conversion_is_unchanged(index_json: str, expected: int) -> None:
    payload = json.loads('[{"text":"Count > 0","step_index":' + index_json + '}]')
    result = _normalise_conditions(payload)
    assert len(result) == 1
    assert result[0].step_index == expected
    assert result[0].text == "Count > 0"


@pytest.mark.parametrize("kind", ["large-positive", "large-negative", "ordinary"])
def test_json_integer_limit_uses_original_stdin_error_handler(
    kind: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    limit = sys.get_int_max_str_digits()
    if kind != "ordinary" and limit == 0:
        pytest.skip("interpreter integer-string digit limit is disabled")
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    modes = next(n for n in main.body if isinstance(n, ast.If)
                 and isinstance(n.test, ast.Attribute) and n.test.attr == "from_trace")
    stdin = modes.orelse[0]
    assert isinstance(stdin, ast.If)
    assert isinstance(stdin.test, ast.Attribute) and stdin.test.attr == "stdin"
    ceiling = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(name, ast.Name) and name.id == "_MAX_STDIN_BYTES"
                           for name in n.targets))
    byte_limit = eval(compile(ast.Expression(ceiling), str(path), "eval"))
    assert isinstance(byte_limit, int)
    if kind != "ordinary" and limit + 100 >= byte_limit:
        pytest.skip("integer-string digit limit exceeds the original stdin byte budget")
    digits = b"7" if kind == "ordinary" else b"1" * (limit + 1)
    if kind == "large-negative":
        digits = b"-" + digits
    raw = b'[{"text":"Count > 0","step_index":' + digits + b'}]'
    wrapper = ast.FunctionDef(name="read_input", args=ast.arguments(posonlyargs=[], args=[],
        kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=stdin.body + [ast.Return(value=ast.Name(id="conditions", ctx=ast.Load()))],
        decorator_list=[])
    error = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    namespace: dict[str, object] = {"sys": sys, "json": json, "_MAX_STDIN_BYTES": byte_limit}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[error, wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    read_input = namespace["read_input"]
    assert callable(read_input)
    buffer = io.BytesIO(raw)
    with io.TextIOWrapper(buffer, encoding="utf-8", errors="strict") as stream:
        monkeypatch.setattr(sys, "stdin", stream)
        result = read_input()
        assert not stream.closed and not buffer.closed
    if kind == "ordinary":
        assert result == [{"text": "Count > 0", "step_index": 7}]
        assert capsys.readouterr().err == ""
    else:
        assert result == 2
        assert "invalid JSON on stdin" in capsys.readouterr().err
