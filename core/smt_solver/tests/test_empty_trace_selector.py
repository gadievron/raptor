"""An explicit empty trace selector cannot silently choose another input.

Only the original argument-validation prefix runs, before loading or queries.
"""

import argparse
import ast
from pathlib import Path
import sys

import pytest


@pytest.mark.parametrize("trace", [None, "", "trace-1"])
@pytest.mark.parametrize("source", ["none", "stdin", "positional"])
def test_empty_trace_selector_is_not_an_absent_option(
    trace: str | None, source: str, capsys: pytest.CaptureFixture[str],
) -> None:
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    start = next(index for index, n in enumerate(main.body)
                 if isinstance(n, ast.Assign)
                 and any(isinstance(name, ast.Name) and name.id == "args" for name in n.targets)) + 1
    end = next(index for index, n in enumerate(main.body)
               if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)
               and n.target.id == "trace_profile")
    body = main.body[start:end] + [ast.Return(value=ast.Constant(value="mode admitted"))]
    wrapper = ast.FunctionDef(name="validate_modes", args=ast.arguments(posonlyargs=[],
        args=[ast.arg(arg="args"), ast.arg(arg="p")],
        kwonlyargs=[], kw_defaults=[], defaults=[]), body=body, decorator_list=[])
    error = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    namespace: dict[str, object] = {"sys": sys}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[error, wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    arguments = argparse.Namespace(from_trace=trace, stdin=source == "stdin",
                                   conditions=["Value > 0"] if source == "positional" else [])
    validate_modes = namespace["validate_modes"]
    assert callable(validate_modes)
    result = validate_modes(arguments, argparse.ArgumentParser(prog="validate-path"))
    message = capsys.readouterr().err
    if trace == "":
        assert result == 2
        assert "--from-trace requires a non-empty ID" in message
    elif trace is not None and source != "none":
        assert result == 2
        assert "mutually exclusive" in message
    elif trace is None and source == "none":
        assert result == 2
        assert "at least one condition required" in message
    else:
        assert result == "mode admitted"
        assert message == ""
