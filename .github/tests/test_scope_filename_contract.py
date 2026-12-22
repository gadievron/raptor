"""Do not silently change selected filenames in whitespace-list CI outputs."""

from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
    import test_scope as scope

assert Path(scope.__file__).resolve() == SCRIPTS / 'test_scope.py'











_RESERVED_FILENAMES = [
    'core/tests/test_owned[case].py',
    'core/tests/[owned]/test_case.py',
    'core/tests/test_base.py::test_other.py',
    'core/tests/dir::case/test_other.py',
]





































@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
@pytest.mark.parametrize("failure_kind", ["none", "ordinary", "protected"])
def test_scoper_import_restores_callers_path(tmp_path, script, failure_kind):
    import builtins
    import importlib.util

    borrowed = [str(tmp_path / "owned-first"), *sys.path]
    contents = list(borrowed)
    spec = importlib.util.spec_from_file_location("owned_" + script + "_path", SCRIPTS / (script + ".py"))
    module = importlib.util.module_from_spec(spec)
    original_import = builtins.__import__
    failure = (ImportError("owned helper import refusal") if failure_kind == "ordinary"
               else KeyboardInterrupt("owned helper import stop") if failure_kind == "protected" else None)
    seen = []

    def importing(name, *args, **kwargs):
        if name == "codeql_scope":
            seen.append(sys.path[0])
            if failure is not None:
                raise failure
        return original_import(name, *args, **kwargs)

    with patch.object(sys, "path", borrowed), patch.object(builtins, "__import__", importing):
        if failure is None:
            spec.loader.exec_module(module)
            assert Path(module.build_graph.__code__.co_filename).resolve() == SCRIPTS / "codeql_scope.py"
        else:
            with pytest.raises(type(failure)) as caught:
                spec.loader.exec_module(module)
            assert caught.value is failure
        assert seen == [str(SCRIPTS)]
        assert sys.path is borrowed
        assert sys.path == contents


@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
def test_scoper_cli_help_keeps_cold_start_imports_working(tmp_path, script):
    result = subprocess.run([sys.executable, "-B", str(SCRIPTS / (script + ".py")), "--help"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "usage:" in result.stdout.lower()
