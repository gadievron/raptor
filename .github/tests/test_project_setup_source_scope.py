"""Setup ownership projections pin their executed methods, not unrelated tests."""

import ast
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "core/testing/tests/_project_case_setup_ownership.py"
SOURCE = ROOT / "core/project/tests/test_project.py"


def run_projection(tmp_path, source, mode):
    root = tmp_path / "source"
    target = root / "core/project/tests/test_project.py"
    target.parent.mkdir(parents=True)
    target.write_text(source)
    output = tmp_path / "result.json"
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(HELPER), str(root), mode, str(output)],
        capture_output=True, timeout=5, cwd=tmp_path,
    )
    return result, output


@pytest.mark.parametrize("mode", ["error", "healthy"])
@pytest.mark.parametrize("unrelated_addition", [False, True])
def test_original_methods_still_run_after_unrelated_source_changes(tmp_path, mode, unrelated_addition):
    source = SOURCE.read_text()
    if unrelated_addition:
        # This body must never run: the helper extracts only setup/teardown.
        source += '\n\ndef unrelated_test_addition():\n    raise RuntimeError("must not execute")\n'
    result, output = run_projection(tmp_path, source, mode)
    assert result.returncode == 0, result.stderr.decode()
    assert result.stdout == result.stderr == b""
    record = json.loads(output.read_text())
    assert record["mode"] == mode
    assert record["directory_present_before_rescue"] is False
    assert record["primary_identity"] is (True if mode == "error" else None)
    assert record["forbidden_attempts"] == []


@pytest.mark.parametrize("method", ["setUp", "tearDown"])
def test_changed_executed_method_is_refused_before_execution(tmp_path, method):
    source = SOURCE.read_text()
    owner = next(node for node in ast.parse(source).body
                 if isinstance(node, ast.ClassDef) and node.name == "TestProject")
    target = next(node for node in owner.body
                  if isinstance(node, ast.FunctionDef) and node.name == method)
    lines = source.splitlines(keepends=True)
    lines.insert(target.lineno, '        raise RuntimeError("must not execute")\n')
    source = "".join(lines)
    result, output = run_projection(tmp_path, source, "healthy")
    assert result.returncode != 0
    assert b"AssertionError" in result.stderr
    assert b"RuntimeError: must not execute" not in result.stderr
    assert not output.exists()
