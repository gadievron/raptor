"""Equivalent Java array declarators retain complete source type/rank metadata."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_JAVA_ARRAY_EXPECTED_ROOT", "ANALYSIS_JAVA_ARRAY_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Java array diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, *, clean=True):
    cache = {}
    functions = extractors.extract_functions("C.java", "java", source, _tree_cache=cache)
    assert "tree" in cache, "authentic retained Java grammar required; regex cannot prove type geometry"
    if clean:
        assert not cache["tree"].root_node.has_error
    return functions


def _one(functions, name, owner="C"):
    matches = [item for item in functions if item.name == name and item.metadata.class_name == owner]
    assert len(matches) == 1
    return matches[0]


_PARAMETER_FORMS = [
    ("String[] value", "String value[]", "String[]"),
    ("String[][] value", "String[] value[]", "String[][]"),
    ("String[][] value", "String value[][]", "String[][]"),
    ("int[] value", "int value[]", "int[]"),
    ("java.util.List<String[]>[] value", "java.util.List<String[]> value[]", "java.util.List<String[]>[]"),
    ("java.lang.String[][] value", "java.lang.String[] value[]", "java.lang.String[][]"),
]


@pytest.mark.parametrize("kind", ["method", "constructor"])
@pytest.mark.parametrize("prefix,suffix,expected", _PARAMETER_FORMS,
                         ids=["reference", "mixed", "all-postfix", "primitive", "generic-inner", "qualified"])
def test_original_parameter_type_and_signature_are_invariant_to_valid_dimension_placement(kind, prefix, suffix, expected):
    for header in (prefix, suffix):
        name = "take" if kind == "method" else "C"
        declaration = f"void take({header}) {{}}" if kind == "method" else f"C({header}) {{}}"
        function = _one(_extract("class C {\n " + declaration + "\n}\n"), name)
        assert function.line_start == function.line_end == 2
        assert function.metadata.parameters == [("value", expected)]
        expected_return = "void" if kind == "method" else None
        assert function.metadata.return_type == expected_return
        expected_signature = f"{name}(value: {expected})"
        if kind == "method":
            expected_signature += " -> void"
        assert function.signature == expected_signature


@pytest.mark.parametrize("prefix,suffix,expected", [
    ("String[] get()", "String get()[]", "String[]"),
    ("String[][] get()", "String[] get()[]", "String[][]"),
    ("int[][] get()", "int get()[][]", "int[][]"),
])
def test_original_array_return_type_uses_actual_type_and_declarator_dimensions(prefix, suffix, expected):
    for declaration in (prefix, suffix):
        function = _one(_extract("class C { " + declaration + " { return null; } }"), "get")
        assert function.metadata.return_type == expected
        assert function.metadata.parameters == []
        assert function.signature == f"get() -> {expected}"


@pytest.mark.parametrize("role", ["parameter", "return"])
def test_type_use_dimension_annotation_text_is_preserved_without_counting_its_string_brackets(role):
    annotation = ('import java.lang.annotation.*;\n'
                  '@Target(ElementType.TYPE_USE) @interface A { String value(); }\n')
    if role == "parameter":
        forms = ['void take(String @A("[]]") [] value) {}',
                 'void take(String value @A("[]]") []) {}']
    else:
        forms = ['String @A("[]]") [] get() { return null; }',
                 'String get() @A("[]]") [] { return null; }']
    for declaration in forms:
        function = _one(_extract(annotation + "class C { " + declaration + " }"),
                        "take" if role == "parameter" else "get")
        actual = function.metadata.parameters[0][1] if role == "parameter" else function.metadata.return_type
        assert actual == 'String @A("[]]") []'


@pytest.mark.parametrize("role", ["parameter", "return"])
def test_dimension_comment_trivia_cannot_donate_extra_brackets(role):
    if role == "parameter":
        forms = ["void take(String[/* ][] */] value) {}", "void take(String value[/* ][] */]) {}"]
    else:
        forms = ["String[/* ][] */] get() { return null; }", "String get()[/* ][] */] { return null; }"]
    for declaration in forms:
        function = _one(_extract("class C { " + declaration + " }"),
                        "take" if role == "parameter" else "get")
        actual = function.metadata.parameters[0][1] if role == "parameter" else function.metadata.return_type
        assert actual == "String[]"


@pytest.mark.parametrize("header", ["String[][] value", "String[] value[]"])
def test_record_array_components_keep_written_compact_signature_and_semantic_metadata(header):
    # The second spelling is a grammar/source-geometry control, not a claim
    # of compiler-valid record syntax. No Java compilation is performed.
    source = "record R(" + header + ") { R {} void touch() {} }"
    function = _one(_extract(source), "R", "R")
    assert function.metadata.parameters == [("value", "String[][]")]
    assert function.signature == "R"
    assert function.metadata.return_type is None


@pytest.mark.parametrize("ptype,expected", [("String", "String"), ("int", None)])
def test_scalar_parameter_behavior_is_not_broadened_by_unrelated_array_locals(ptype, expected):
    source = "class C { void take(" + ptype + " value) { String local[] = null; } }"
    function = _one(_extract(source), "take")
    assert function.metadata.parameters == [("value", expected)]
    assert function.metadata.return_type == "void"
    assert function.signature == (f"take(value: {expected}) -> void" if expected
                                  else "take(value) -> void")


@pytest.mark.parametrize("rtype,body", [("String", "return null;"), ("void", "")])
def test_declared_scalar_and_void_returns_are_independent_of_unrelated_array_locals(rtype, body):
    source = "class C { " + rtype + " get() { String local[] = null; " + body + " } }"
    function = _one(_extract(source), "get")
    assert function.metadata.return_type == rtype
    assert function.signature == f"get() -> {rtype}"


@pytest.mark.parametrize("source,name", [
    ("class C { void take(String value[broken]) {} void anchor() {} }", "take"),
    ("class C { String get()[broken] { return null; } void anchor() {} }", "get"),
])
def test_malformed_dimensions_cannot_be_reported_as_a_proven_scalar_type(source, name):
    functions = [item for item in _extract(source, clean=False) if item.name == name]
    for function in functions:
        # Invalid parameter dimensions cannot donate a parameter type, but
        # they do not erase the independently declared void return. Invalid
        # return dimensions still cannot establish a scalar return type.
        assert function.metadata.return_type == ("void" if name == "take" else None)
        assert all(ptype is None for _name, ptype in function.metadata.parameters)


def test_non_java_original_python_ast_type_and_default_metadata_remain_unchanged():
    source = "def plain(value: list[str] = None) -> list[str]:\n    return value\n"
    function = _one(extractors.PythonExtractor().extract("p.py", source), "plain", None)
    assert function.metadata.parameters == [("value", "list[str]")]
    assert function.metadata.return_type == "list[str]"


def test_generic_collection_needs_no_task_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (0, ""), (1, "")])
def test_partial_or_empty_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(extractors.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("role", ["parameter", "return"])
@pytest.mark.parametrize("placement", ["prefix", "postfix", "both"])
def test_mixed_annotated_dimension_placement_declines_unproved_order(role, placement):
    annotation = ('import java.lang.annotation.*;\n'
                  '@Target(ElementType.TYPE_USE) @interface A { String value(); }\n')
    prefix = 'String @A("front") []' if placement != "postfix" else 'String[]'
    postfix = ' @A("declarator") []' if placement != "prefix" else ' []'
    declaration = (f"void take({prefix} value{postfix}) {{}}" if role == "parameter"
                   else f"{prefix} get(){postfix} {{ return null; }}")
    function = _one(_extract(annotation + "class C { " + declaration + " }"),
                    "take" if role == "parameter" else "get")
    if role == "parameter":
        assert function.metadata.parameters == [("value", None)]
    else:
        assert function.metadata.return_type is None
