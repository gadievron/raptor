"""Explicit trace-file options cannot silently become workdir fallback.

Only the original path-selection prefix runs; no path is opened or queried.
"""

import argparse
import ast
from pathlib import Path
import sys

import pytest


@pytest.mark.parametrize("explicit", [None, "", "chosen.json"])
@pytest.mark.parametrize("workdir", [None, "workspace"])
def test_empty_trace_file_option_is_not_an_absent_path(
    explicit: str | None, workdir: str | None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    resolve = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                   and n.name == "_resolve_from_trace")
    end = next(index for index, n in enumerate(resolve.body) if isinstance(n, ast.If)
               and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                       and call.func.attr == "is_file" for call in ast.walk(n.test)))
    body = resolve.body[:end] + [ast.Return(value=ast.Name(id="ap_path", ctx=ast.Load()))]
    wrapper = ast.FunctionDef(name="select_path", args=ast.arguments(posonlyargs=[],
        args=[ast.arg(arg="args")], kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=body, decorator_list=[])
    error = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    namespace: dict[str, object] = {"sys": sys, "Path": Path}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[error, wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    select_path = namespace["select_path"]
    assert callable(select_path)
    result = select_path(argparse.Namespace(attack_paths=explicit, workdir=workdir))
    message = capsys.readouterr().err
    if explicit == "":
        assert result == 2
        assert "--attack-paths requires a non-empty path" in message
    elif explicit is not None:
        assert result == Path(explicit)
        assert message == ""
    elif workdir is not None:
        assert result == Path(workdir) / "attack-paths.json"
        assert message == ""
    else:
        assert result == 2
        assert "requires --workdir or --attack-paths" in message
