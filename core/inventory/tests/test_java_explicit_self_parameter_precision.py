"""Java self is an ordinary formal name; positional metadata must retain it."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_JAVA_SELF_EXPECTED_ROOT", "ANALYSIS_JAVA_SELF_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Java self diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, *, rich=False):
    cache = {}
    if rich:
        functions = extractors.TreeSitterExtractor("java").extract(
            "C.java", source, _tree_cache=cache, raise_on_error=True,
        )
    else:
        functions = extractors.extract_functions("C.java", "java", source, _tree_cache=cache)
    assert "tree" in cache, "authentic Java grammar required; regex cannot prove the fix"
    assert not cache["tree"].root_node.has_error
    return functions


def _one(functions, name):
    matches = [item for item in functions if item.name == name and item.metadata.class_name == "C"]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.parametrize("kind", ["method", "constructor"])
@pytest.mark.parametrize("header,names", [
    ("String self", ["self"]),
    ("String self, String next", ["self", "next"]),
    ("String before, String self, String after", ["before", "self", "after"]),
    ("String before, String self", ["before", "self"]),
], ids=["only", "first", "middle", "last"])
def test_original_explicit_java_formal_order_and_signature_include_self(kind, header, names):
    declaration = f"public void take({header}) {{}}" if kind == "method" else f"public C({header}) {{}}"
    source = "class C {\n " + declaration + "\n}\n"
    function = _one(_extract(source), "take" if kind == "method" else "C")
    assert function.line_start == function.line_end == 2
    assert function.metadata.parameters == [(name, "String") for name in names]
    assert function.metadata.visibility == "public"
    expected = f"{function.name}(" + ", ".join(f"{name}: String" for name in names) + ")"
    if kind == "method":
        expected += " -> void"
    assert function.signature == expected


def test_lookalike_names_keep_their_existing_case_sensitive_identities():
    function = _one(_extract("class C { void take(String myself, String Self, String SELF) {} }"), "take")
    assert function.metadata.parameters == [("myself", "String"), ("Self", "String"), ("SELF", "String")]


def test_original_rich_extractor_also_retains_the_actual_java_identifier():
    function = _one(_extract("class C { void take(String self, String next) {} }", rich=True), "take")
    assert function.metadata.parameters == [("self", "String"), ("next", "String")]
    assert function.signature == "take(self: String, next: String) -> void"


@pytest.mark.parametrize("header,ptype", [
    ("@Marker String self", "String"), ("String[] self", "String[]"),
])
def test_annotations_and_array_type_do_not_change_the_ordinary_formal_name(header, ptype):
    source = "@interface Marker {}\nclass C { void take(" + header + ") {} }\n"
    function = _one(_extract(source), "take")
    assert function.metadata.parameters == [("self", ptype)]


def test_each_method_keeps_its_own_parameter_positions():
    source = ("class C {\n void left(String self, String tail) {}\n"
              " void right(String first, String self) {}\n}\n")
    functions = _extract(source)
    assert _one(functions, "left").metadata.parameters == [("self", "String"), ("tail", "String")]
    assert _one(functions, "right").metadata.parameters == [("first", "String"), ("self", "String")]


def test_ordinary_zero_argument_method_is_still_empty():
    function = _one(_extract("class C { void take() {} }"), "take")
    assert function.metadata.parameters == []
    assert function.signature == "take() -> void"


def test_existing_regex_fallback_already_retains_self_but_is_not_the_primary_oracle():
    source = "public class C {\n public void take(String self, String next) {}\n}\n"
    function = _one(extractors.JavaExtractor().extract("C.java", source), "take")
    assert function.metadata.parameters == [("self", "String"), ("next", "String")]


def test_parameter_comment_trivia_does_not_shift_the_source_ordinal():
    function = _one(_extract("class C { void take(String /* owned */ self, String next) {} }"), "take")
    assert function.metadata.parameters == [("self", "String"), ("next", "String")]


def test_original_non_java_python_ast_parameter_protocol_is_unchanged():
    source = "class P:\n    def take(self, next):\n        return next\n"
    functions = extractors.PythonExtractor().extract("p.py", source)
    functions = [item for item in functions if item.name == "take"]
    assert len(functions) == 1
    assert functions[0].metadata.parameters == [("self", None), ("next", None)]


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
