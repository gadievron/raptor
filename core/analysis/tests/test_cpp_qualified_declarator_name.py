"""original-API declared-name controls; no C++ instantiation/execution.

This records a syntactic member specialization body, not the value/type
of its qualifier or the behavior of an instantiated C++ program.
"""
import pytest

from core.analysis.cfg_builder_cpp import build_cpp_intraproc_cfg
from core.analysis.finding_resolver import ResolvedFinding, resolve_finding


QUALIFIED = """void emit(int);
namespace Named {
constexpr int scope_tag = 3;
template<int N>
struct Box {
    int relay(int value);
};
template<>
int Box<scope_tag + 1>::relay(int value) {
    int chosen = value;
    emit(chosen);
    return chosen;
}
}
"""


def _cfg(source, name="relay"):
    cfg = build_cpp_intraproc_cfg(source, name, language="cpp")
    assert cfg is not None, "Required independently admitted CPP parser or syntactic definition unavailable"
    return cfg


def _resolve(tmp_path, source, source_line, sink_line):
    target = tmp_path / "public.cpp"
    target.write_text(source)
    return resolve_finding(
        {"cwe":"CWE-20", "file_path":str(target), "language":"cpp",
         "source_line":source_line, "sink_line":sink_line},
        target_root=tmp_path,
    )


def test_original_builder_uses_terminal_declared_name():
    cfg = _cfg(QUALIFIED)
    assert cfg.function_name == "relay"
    assert cfg.params == ("value",)
    assert any(node.lineno == 10 and "chosen" in node.defs for node in cfg.nodes())
    assert any(node.lineno == 11 and node.call_sites for node in cfg.nodes())


def test_public_resolver_reports_declared_name_not_qualifier_value(tmp_path):
    result = _resolve(tmp_path, QUALIFIED, 10, 11)
    assert isinstance(result, ResolvedFinding), result
    assert result.enclosing_function == "relay"
    assert result.cfg.function_name == "relay"
    assert result.cfg.params == ("value",)
    assert result.source_symbols == frozenset({"chosen"})
    assert result.sink_arg == "chosen"
    assert result.source_node.lineno == 10
    assert result.sink_node.lineno == 11


def test_qualifier_value_name_cannot_select_a_function_definition():
    assert build_cpp_intraproc_cfg(QUALIFIED, "scope_tag", language="cpp") is None


def test_plain_qualified_namespace_definition_neighbor(tmp_path):
    source = """void emit(int);
namespace Named { int relay(int value); }
int Named::relay(int value) {
    int chosen = value;
    emit(chosen);
    return chosen;
}
"""
    cfg = _cfg(source)
    assert cfg.params == ("value",)
    result = _resolve(tmp_path, source, 4, 5)
    assert isinstance(result, ResolvedFinding), result
    assert result.enclosing_function == result.cfg.function_name == "relay"
    assert result.source_symbols == frozenset({"chosen"})


def test_prototype_is_not_used_as_definition_body(tmp_path):
    source = """void emit(int);
int relay(int earlier);
int relay(int value) {
    int chosen = value;
    emit(chosen);
    return chosen;
}
"""
    cfg = _cfg(source)
    assert cfg.params == ("value",)
    result = _resolve(tmp_path, source, 4, 5)
    assert isinstance(result, ResolvedFinding), result
    assert result.cfg.params == ("value",)
    assert result.source_node.lineno == 4
    assert result.sink_node.lineno == 5


@pytest.mark.parametrize("param,source_line,sink_line", [("first", 5, 6), ("second", 10, 11)])
def test_qualified_overloads_keep_prior_exact_definition_selector(tmp_path, param, source_line, sink_line):
    source = """void emit(int);
namespace Named { int relay(int first); long relay(long second); }
int Named::relay(int first) {
    int spare = 0;
    int chosen = first;
    emit(chosen);
    return chosen;
}
long Named::relay(long second) {
    int other = 1;
    emit(other);
    return second;
}
"""
    result = _resolve(tmp_path, source, source_line, sink_line)
    assert isinstance(result, ResolvedFinding), result
    assert result.enclosing_function == "relay"
    assert result.cfg.params == (param,)
    assert result.source_node.lineno == source_line
    assert result.sink_node.lineno == sink_line


def test_fully_qualified_request_does_not_add_namespace_binding():
    assert build_cpp_intraproc_cfg(QUALIFIED, "Named::Box<scope_tag + 1>::relay", language="cpp") is None


def test_unqualified_operator_name_fallback_neighbor():
    source = """void emit(int);
struct Plain {
    int operator+(int value) {
        int chosen = value;
        emit(chosen);
        return chosen;
    }
};
"""
    cfg = _cfg(source, "operator+")
    assert cfg.function_name == "operator+"
    assert cfg.params == ("value",)
    assert any(node.lineno == 5 and node.call_sites for node in cfg.nodes())
