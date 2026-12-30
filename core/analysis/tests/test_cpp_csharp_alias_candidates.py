"""Explicit qualified aliases reach physical caller candidates only."""
import pytest
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, _get_or_build_index, _namespace_environment, _namespace_call_targets
from core.testing.reachability_state import isolated_reachability_caches

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.parametrize(("language", "suffix", "source", "target"), [
    ("cpp", ".cpp", "namespace Real {void leaf(){}} namespace Short = Real; void caller(){Short::leaf();}", "Real.leaf"),
    ("csharp", ".cs", "using Short = Real.Tool; namespace Real {class Tool {public static void Leaf(){}}} class User {void Caller(){Short.Leaf();}}", "Real.Tool.Leaf"),
])
def test_aliases_reach_actual_caller_candidates(tmp_path, language, suffix, source, target):
    pytest.importorskip("tree_sitter_cpp" if language == "cpp" else "tree_sitter_c_sharp")
    root = tmp_path / "source"
    root.mkdir()
    (root / ("owned" + suffix)).write_text(source)
    with isolated_reachability_caches():
        inv = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
        record, = inv["files"]
        item, = [item for item in record["items"] if item.get("qualified_name") == target]
        fn = InternalFunction(record["path"], item["name"], item["line_start"], definition_id=item["definition_id"])
        env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
        call, = record["call_graph"]["calls"]
        assert _namespace_call_targets(record, call, env) == ([fn], False)
        result = callers_of(inv, fn)
        assert result.all_callers and result.definitive == ()


def test_missing_cpp_alias_member_cannot_become_definite_external(tmp_path):
    pytest.importorskip("tree_sitter_cpp")
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.cpp").write_text("namespace Real {} namespace Short=Real; void caller(){Short::missing();}")
    with isolated_reachability_caches():
        inv = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
        record, = inv["files"]
        env = _namespace_environment(inv, _get_or_build_index(inv, exclude_test_files=True))
        call, = record["call_graph"]["calls"]
        assert _namespace_call_targets(record, call, env) == ([], False)
