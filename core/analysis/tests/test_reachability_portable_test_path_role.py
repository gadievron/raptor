"""Portable inventory test-path role using original Python source producers."""
import json

import pytest

from core.analysis.reachability import Verdict, function_called
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor

SOURCE = "def run(value):\n    return value\n\ndef caller(value):\n    return run(value)\n"


def _inventory(path):
    functions = [item.to_dict() for item in PythonExtractor().extract(path, SOURCE)]
    graph = extract_call_graph_python(SOURCE).to_dict()
    assert {item["name"] for item in functions if item["kind"] == "function"} == {"run", "caller"}
    assert any(call["chain"] == ["run"] and call["line"] == 5 for call in graph["calls"])
    record = {"path": path, "language": "python", "functions": functions, "call_graph": graph}
    # The consumer accepts a serialized inventory, rather than host Path objects.
    return json.loads(json.dumps({"files": [record]}))


def test_windows_test_directory_is_not_production_evidence():
    path = r"tests\client.py"
    inventory = _inventory(path)
    all_files = function_called(inventory, "tests.client.run", exclude_test_files=False)
    default = function_called(inventory, "tests.client.run")
    assert all_files.verdict is Verdict.CALLED
    assert all_files.evidence == ((path, 5),)
    assert default.verdict is Verdict.NOT_CALLED
    assert default.evidence == ()


@pytest.mark.parametrize("path,module", [
    (r"test\client.py", "test.client"),
    (r"pkg\tests\client.py", "pkg.tests.client"),
    (r"pkg/tests\client.py", "pkg.tests.client"),
    (r"test_client.py", "test_client"),
    (r"pkg\test_client.py", "pkg.test_client"),
    (r"pkg\client_test.py", "pkg.client_test"),
], ids=["test-dir", "nested", "mixed", "prefix-root", "prefix-nested", "suffix-nested"])
def test_portable_test_paths_keep_explicit_all_files_opt_in(path, module):
    inventory = _inventory(path)
    default = function_called(inventory, module + ".run")
    explicit = function_called(inventory, module + ".run", exclude_test_files=False)
    assert explicit.verdict is Verdict.CALLED
    assert explicit.evidence == ((path, 5),)
    assert default.verdict is Verdict.NOT_CALLED
    assert default.evidence == ()


@pytest.mark.parametrize("path,module", [
    ("tests/client.py", "tests.client"),
    ("pkg/tests/client.py", "pkg.tests.client"),
    ("pkg/test_client.py", "pkg.test_client"),
    ("pkg/client_test.py", "pkg.client_test"),
], ids=["root", "nested", "prefix", "suffix"])
def test_posix_test_exclusion_is_preserved(path, module):
    inventory = _inventory(path)
    assert function_called(inventory, module + ".run").verdict is Verdict.NOT_CALLED
    assert function_called(inventory, module + ".run", exclude_test_files=False).verdict is Verdict.CALLED


@pytest.mark.parametrize("path,module", [
    (r"src\client.py", "src.client"),
    (r"contest\client.py", "contest.client"),
    (r"latest\client.py", "latest.client"),
    (r"pkg\tests_helper.py", "pkg.tests_helper"),
    ("src/client.py", "src.client"),
], ids=["windows-source", "contest", "latest", "test-prefix-lookalike", "posix-source"])
def test_production_source_paths_remain_called(path, module):
    inventory = _inventory(path)
    result = function_called(inventory, module + ".run")
    assert result.verdict is Verdict.CALLED
    assert result.evidence == ((path, 5),)
