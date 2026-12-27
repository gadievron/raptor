"""The original stdin branch reports read failures before any validation."""

import ast
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import IO

import pytest


def _stdin_branch():
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    branch = next(n for n in ast.walk(main) if isinstance(n, ast.If)
                  and isinstance(n.test, ast.Attribute) and n.test.attr == "stdin")
    err = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    cap = next(n for n in tree.body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "_MAX_STDIN_BYTES" for t in n.targets))
    function = ast.FunctionDef(name="read_input", args=ast.arguments(
        posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=[*branch.body, ast.Return(ast.Name(id="conditions", ctx=ast.Load()))],
        decorator_list=[])
    module = ast.fix_missing_locations(ast.Module(body=[cap, err, function], type_ignores=[]))
    scope = {"sys": sys, "json": json}
    exec(compile(module, str(path), "exec"), scope)
    return scope["read_input"]


def _bind_stdin(monkeypatch: pytest.MonkeyPatch, stream: IO[bytes]) -> None:
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(
        buffer=stream, encoding="utf-8", errors="strict"))


def test_closed_stream_is_a_cli_input_error(monkeypatch, capsys) -> None:
    stream = io.BytesIO(b"[]")
    stream.close()
    _bind_stdin(monkeypatch, stream)
    assert _stdin_branch()() == 2
    assert "failed to read stdin:" in capsys.readouterr().err


def test_failed_file_descriptor_is_a_cli_input_error(monkeypatch, capsys, tmp_path) -> None:
    path = tmp_path / "input.json"
    path.write_bytes(b"[]")
    fd = os.open(path, os.O_RDONLY)
    stream = io.FileIO(fd, "rb", closefd=False)
    os.close(fd)
    try:
        _bind_stdin(monkeypatch, stream)
        assert _stdin_branch()() == 2
        assert "failed to read stdin:" in capsys.readouterr().err
    finally:
        stream.close()


@pytest.mark.parametrize("raw,expected", [(b"[]", []), (b'["plain text"]', ["plain text"])])
def test_readable_stream_keeps_original_json_input(monkeypatch, raw, expected) -> None:
    with io.BytesIO(raw) as stream:
        _bind_stdin(monkeypatch, stream)
        assert _stdin_branch()() == expected


def test_json_shape_error_retains_original_message(monkeypatch, capsys) -> None:
    with io.BytesIO(b"{}") as stream:
        _bind_stdin(monkeypatch, stream)
        assert _stdin_branch()() == 2
    assert "--stdin payload must be a JSON array" in capsys.readouterr().err
