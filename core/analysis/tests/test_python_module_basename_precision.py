"""Python ordinary init/index modules retain source-bound self-call identity."""
import pytest
from core.inventory.call_graph import extract_call_graph_python
from core.analysis.reachability import Verdict, function_called, _path_derived_module
from core.testing.reachability_state import isolated_reachability_caches

SOURCE = "class Worker:\n    def run(self):\n        self.finish()\n    def finish(self):\n        pass\n"

@pytest.mark.parametrize("basename", ["index", "init", "worker", "__init__"])
@pytest.mark.parametrize("prefix", ["pkg", "src/pkg"])
def test_python_self_call_uses_actual_module(basename, prefix):
    path = f"{prefix}/{basename}.py"
    module = prefix.replace("/", ".")
    if basename != "__init__":
        module += f".{basename}"
    graph = extract_call_graph_python(SOURCE).to_dict()
    call = next(c for c in graph["calls"] if c["chain"] == ["self", "finish"])
    assert call["receiver_class"] == "Worker"
    assert call["line"] == 3
    inv = {"files": [{"path": path, "language": "python", "call_graph": graph}]}
    with isolated_reachability_caches():
        result = function_called(inv, f"{module}.Worker.finish")
        assert result.verdict == Verdict.CALLED
        assert result.evidence == ((path, 3),)
        if basename in ("index", "init", "worker"):
            wrong = function_called(inv, f"{prefix.replace('/', '.')}.Worker.finish")
            assert wrong.verdict != Verdict.CALLED
            assert wrong.evidence == ()

@pytest.mark.parametrize("path,expected", [
    ("pkg/index.js", "pkg.Worker.finish"),
    ("pkg/init.rb", "pkg.Worker.finish"),
    ("pkg/init.lua", "pkg.Worker.finish"),
    ("pkg/__init__.py", "pkg.Worker.finish"),
    ("pkg/index.pyi", "pkg.index.Worker.finish"),
    ("pkg/init.pyi", "pkg.init.Worker.finish"),
])
def test_entry_point_neighbor_mapping_is_preserved(path, expected):
    assert _path_derived_module(path, "Worker", "finish") == [expected]
