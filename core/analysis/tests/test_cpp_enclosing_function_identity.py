"""original-API namespace body identity controls, no compiler execution.

The native parser must be independently admitted before running these tests.
Missing grammar is a failure, never an importorskip qualification.
"""
import pytest

from core.analysis.cfg_builder_cpp import build_cpp_intraproc_cfg
from core.analysis.finding_resolver import (
    ResolvedFinding,
    ResolutionFailure,
    resolve_finding,
)


LEFT = """namespace Left {
int relay(int left) {
    int chosen = left;
    emit(chosen);
    return chosen;
}
}
"""
RIGHT = """namespace Right {
int relay(int right) {
    int other = right;
    emit(other);
    return other;
}
}
"""


def _source(reverse=False):
    return "void emit(int);\n" + (RIGHT + LEFT if reverse else LEFT + RIGHT)


def _line(source, text):
    return source.splitlines().index(text) + 1


def _resolve(tmp_path, source, source_line, sink_line):
    target = tmp_path / "public.cpp"
    target.write_text(source)
    return resolve_finding(
        {"cwe":"CWE-20", "file_path":str(target), "language":"cpp",
         "source_line":source_line, "sink_line":sink_line},
        target_root=tmp_path,
    )


@pytest.mark.parametrize("reverse", [False, True], ids=["left-first", "right-first"])
@pytest.mark.parametrize("side,param,assigned", [
    ("Left", "left", "chosen"), ("Right", "right", "other"),
])
def test_public_resolver_keeps_selected_namespace_body(tmp_path, reverse, side, param, assigned):
    source = _source(reverse)
    source_line = _line(source, f"    int {assigned} = {param};")
    sink_line = _line(source, f"    emit({assigned});")
    result = _resolve(tmp_path, source, source_line, sink_line)
    assert isinstance(result, ResolvedFinding), result
    assert result.enclosing_function == "relay"
    assert result.cfg.params == (param,)
    assert result.source_symbols == frozenset({assigned})
    assert result.sink_arg == assigned
    assert result.source_node.lineno == source_line
    assert result.sink_node.lineno == sink_line
    assert result.source_node in tuple(result.cfg.nodes())
    assert result.sink_node in tuple(result.cfg.nodes())


def test_public_single_function_body_neighbor(tmp_path):
    source = "void emit(int);\nint relay(int value) {\n    int chosen = value;\n    emit(chosen);\n    return chosen;\n}\n"
    result = _resolve(tmp_path, source, 3, 4)
    assert isinstance(result, ResolvedFinding), result
    assert result.cfg.params == ("value",)
    assert result.source_symbols == frozenset({"chosen"})
    assert result.sink_arg == "chosen"


def test_source_and_sink_in_different_functions_remain_unknown(tmp_path):
    source = _source()
    result = _resolve(tmp_path, source, _line(source, "    int chosen = left;"), _line(source, "    emit(other);"))
    assert isinstance(result, ResolutionFailure)


def test_legacy_name_only_builder_dfs_is_unchanged():
    cfg = build_cpp_intraproc_cfg(_source(), "relay", language="cpp")
    assert cfg is not None, "Required independently admitted C++ grammar missing"
    assert cfg.params == ("right",)


@pytest.mark.parametrize("reverse", [False, True])
def test_explicit_definition_start_selects_correct_same_name_body(reverse):
    source = _source(reverse)
    for param in ("left", "right"):
        start = _line(source, f"int relay(int {param}) {{")
        cfg = build_cpp_intraproc_cfg(source, "relay", language="cpp", at_line=start)
        assert cfg is not None, "Required independently admitted C++ grammar missing"
        assert cfg.params == (param,)


def test_same_namespace_overload_selected_by_start_line(tmp_path):
    source = """void emit(int);
namespace Named {
int relay(int first) {
    int chosen = first;
    emit(chosen);
    return chosen;
}
long relay(long second) {
    int other = 1;
    emit(other);
    return second;
}
}
"""
    result = _resolve(tmp_path, source, 4, 5)
    assert isinstance(result, ResolvedFinding), result
    assert result.cfg.params == ("first",)
    assert result.source_symbols == frozenset({"chosen"})
    assert result.sink_arg == "chosen"


def test_same_line_duplicate_definition_hint_refuses():
    source = "namespace Left { int relay(int left) { return left; } } namespace Right { int relay(int right) { return right; } }\n"
    legacy = build_cpp_intraproc_cfg(source, "relay", language="cpp")
    assert legacy is not None, "Required independently admitted C++ grammar missing"
    assert build_cpp_intraproc_cfg(source, "relay", language="cpp", at_line=1) is None


@pytest.mark.parametrize("at_line", [0, -1, True, 3.0, "3", 999])
def test_invalid_or_missing_start_never_falls_back(at_line):
    assert build_cpp_intraproc_cfg(_source(), "relay", language="cpp", at_line=at_line) is None


def test_body_line_is_not_a_definition_start_hint():
    source = _source()
    assert build_cpp_intraproc_cfg(source, "relay", language="cpp", at_line=_line(source, "    int chosen = left;")) is None


def test_exact_line_never_overrides_function_name():
    source = _source()
    assert build_cpp_intraproc_cfg(source, "missing", language="cpp", at_line=_line(source, "int relay(int left) {")) is None


def test_fully_qualified_request_does_not_invent_namespace_binding():
    source = _source()
    assert build_cpp_intraproc_cfg(source, "Left::relay", language="cpp", at_line=_line(source, "int relay(int left) {")) is None


def test_c_single_function_optional_selector_neighbor():
    source = "int relay(int value) {\n    int chosen = value;\n    return chosen;\n}\n"
    legacy = build_cpp_intraproc_cfg(source, "relay", language="c")
    selected = build_cpp_intraproc_cfg(source, "relay", language="c", at_line=1)
    assert legacy is not None, "Required independently admitted C grammar missing"
    assert selected is not None
    assert legacy.params == selected.params == ("value",)
    assert {node.lineno for node in legacy.nodes()} == {node.lineno for node in selected.nodes()}
