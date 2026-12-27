"""The isolated stdin data branch reads bytes without closing its input.

No CLI main, trust-marker code, provider or solver is executed.
The production byte ceiling is read unchanged from the original source.
"""

import ast
import io
import json
from pathlib import Path
import sys
from typing import SupportsIndex

import pytest


class BinaryOnlyText(io.TextIOWrapper):
    def read(self, size: SupportsIndex | None = -1) -> str:
        raise AssertionError("text read cannot enforce a byte budget")


@pytest.mark.parametrize("stream_mode", ["binary-only", "ordinary"])
@pytest.mark.parametrize("case", [
    "empty", "ascii", "unicode", "supplementary", "bad-json", "non-array", "bad-utf8",
])
def test_original_stdin_branch_reads_borrowed_binary_input(
    stream_mode: str, case: str, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    payloads = {
        "empty": b"[]", "ascii": b'["Value > 0"]',
        "unicode": json.dumps(["é"], ensure_ascii=False).encode("utf-8"),
        "supplementary": json.dumps(["𐐷"], ensure_ascii=False).encode("utf-8"),
        "bad-json": b"[", "non-array": b"{}", "bad-utf8": b"\xff",
    }
    raw = payloads[case]
    path = Path(__file__).resolve().parents[3] / "libexec" / "raptor-smt-validate-path"
    tree = ast.parse(path.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    modes = next(n for n in main.body if isinstance(n, ast.If)
                 and isinstance(n.test, ast.Attribute) and n.test.attr == "from_trace")
    stdin = modes.orelse[0]
    assert isinstance(stdin, ast.If)
    assert isinstance(stdin.test, ast.Attribute) and stdin.test.attr == "stdin"
    body = stdin.body + [ast.Return(value=ast.Name(id="conditions", ctx=ast.Load()))]
    wrapper = ast.FunctionDef(name="read_input", args=ast.arguments(posonlyargs=[], args=[],
        kwonlyargs=[], kw_defaults=[], defaults=[]), body=body, decorator_list=[])
    error = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_err")
    ceiling = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(name, ast.Name) and name.id == "_MAX_STDIN_BYTES" for name in n.targets))
    limit = eval(compile(ast.Expression(ceiling), str(path), "eval"))
    assert limit == 64 * 1024 * 1024
    namespace = {"sys": sys, "json": json, "_MAX_STDIN_BYTES": limit}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[error, wrapper], type_ignores=[])),
                 str(path), "exec"), namespace)
    stream_type = BinaryOnlyText if stream_mode == "binary-only" else io.TextIOWrapper
    buffer = io.BytesIO(raw)
    with stream_type(buffer, encoding="utf-8", errors="strict") as stream:
        monkeypatch.setattr(sys, "stdin", stream)
        result = namespace["read_input"]()
        assert not stream.closed
        assert not buffer.closed
        if case in {"bad-json", "bad-utf8", "non-array"}:
            assert result == 2
            message = capsys.readouterr().err
            assert ("must be a JSON array" if case == "non-array" else "invalid JSON") in message
        else:
            assert result == json.loads(raw.decode("utf-8"))
            assert capsys.readouterr().err == ""
