"""Java compact record constructors are real source bodies, not headers."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_RECORD_EXPECTED_ROOT", "ANALYSIS_RECORD_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty record diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, *, rich=False, clean=True):
    cache = {}
    if rich:
        functions = extractors.TreeSitterExtractor("java").extract(
            "PublicRecord.java", source, _tree_cache=cache, raise_on_error=clean,
        )
    else:
        functions = extractors.extract_functions("PublicRecord.java", "java", source,
                                                 _tree_cache=cache)
    assert "tree" in cache, "original retained Java grammar required; regex is not proof"
    if clean:
        assert not cache["tree"].root_node.has_error, "fixture must be valid authentic Java AST"
    return functions


def _only(functions, name, owner):
    matches = [item for item in functions
               if item.name == name and item.metadata.class_name == owner]
    assert len(matches) == 1
    return matches[0]


def _record(header):
    return (f"record R({header}) {{\n"
            "    R {\n"
            "        String marker = \"owned\";\n"
            "    }\n"
            "    void touch() {}\n"
            "}\n")


@pytest.mark.parametrize("rich", [False, True], ids=["public", "rich"])
@pytest.mark.parametrize("header,names", [
    ("String label", ["label"]),
    ("int value, String label", ["value", "label"]),
    ("", []),
], ids=["reference-component", "two-components", "empty-header"])
def test_compact_body_keeps_record_owner_implicit_parameters_and_written_signature(rich, header, names):
    source = _record(header)
    functions = _extract(source, rich=rich)
    constructor = _only(functions, "R", "R")
    assert constructor.line_start == 2 and constructor.line_end == 4
    assert source.splitlines()[constructor.line_start - 1].strip() == "R {"
    assert [name for name, _type in constructor.metadata.parameters] == names
    if header == "String label":
        assert constructor.metadata.parameters == [("label", "String")]
    assert constructor.signature == "R"
    assert constructor.metadata.return_type is None
    assert len([item for item in functions if item.name == "R"]) == 1
    assert _only(functions, "touch", "R").line_start == 5


def test_explicit_record_constructor_keeps_its_written_parameter_list():
    source = ("record R(String value) {\n"
              "    R(String value) { this.value = value; }\n"
              "    void touch() {}\n}\n")
    constructor = _only(_extract(source), "R", "R")
    assert constructor.line_start == constructor.line_end == 2
    assert constructor.metadata.parameters == [("value", "String")]
    assert constructor.signature == "R(value: String)"


def test_record_header_without_constructor_body_does_not_synthesize_function():
    functions = _extract("record R(String value) {\n    void touch() {}\n}\n")
    assert not any(item.name == "R" for item in functions)
    assert _only(functions, "touch", "R").line_start == 2


def test_homonymous_nested_records_take_only_their_own_component_header():
    source = ("class Left {\n record R(String left) {\n  R {}\n  void touch() {}\n }\n}\n"
              "class Right {\n record R(String right) {\n  R {}\n  void touch() {}\n }\n}\n")
    constructors = [item for item in _extract(source) if item.name == "R"]
    assert [(item.line_start, item.line_end, item.metadata.class_name,
             item.metadata.parameters, item.signature) for item in constructors] == [
        (3, 3, "R", [("left", "String")], "R"),
        (9, 9, "R", [("right", "String")], "R"),
    ]


def test_generic_record_component_is_metadata_not_another_written_constructor_parameter():
    source = "record Box<T>(T value) {\n Box {}\n T read() { return value; }\n}\n"
    constructor = _only(_extract(source), "Box", "Box")
    assert constructor.metadata.parameters == [("value", "T")]
    assert constructor.signature == "Box"
    assert constructor.line_start == constructor.line_end == 2


def test_record_and_compact_annotations_remain_attached_to_the_correct_source_owner():
    source = ("@Marker\nrecord R(String value) {\n"
              " @Marker public R {}\n void touch() {}\n}\n")
    constructor = _only(_extract(source), "R", "R")
    assert constructor.line_start == constructor.line_end == 3
    assert "Marker" in constructor.metadata.attributes
    assert "Marker" in constructor.metadata.class_attributes
    assert constructor.metadata.visibility == "public"
    assert constructor.signature == "R"


def test_ordinary_class_constructor_method_and_nested_class_keep_their_own_spans():
    source = ("class Plain {\n public Plain(String value) {}\n"
              " private void work() {}\n class Nested {\n Nested() {}\n }\n}\n")
    functions = _extract(source)
    constructor = _only(functions, "Plain", "Plain")
    assert constructor.metadata.parameters == [("value", "String")]
    assert constructor.signature == "Plain(value: String)"
    assert constructor.line_start == constructor.line_end == 2
    assert constructor.metadata.visibility == "public"
    assert _only(functions, "work", "Plain").metadata.visibility == "private"
    assert _only(functions, "Nested", "Nested").line_start == 5


def test_anonymous_body_method_remains_an_independent_function_span():
    source = ("class Plain {\n Plain() {\n"
              "  Runnable work = new Runnable() {\n   public void run() {}\n  };\n"
              " }\n void touch() {}\n}\n")
    functions = _extract(source)
    assert _only(functions, "Plain", "Plain").line_end == 6
    methods = [item for item in functions if item.name == "run"]
    assert len(methods) == 1 and methods[0].line_start == methods[0].line_end == 4
    assert _only(functions, "touch", "Plain").line_start == 7


@pytest.mark.parametrize("source,name", [
    ("record R(String value) { Other {} void touch() {} }", "Other"),
    ("class Plain { Plain {} void touch() {} }", "Plain"),
])
def test_compact_shape_without_matching_direct_record_owner_is_not_a_constructor(source, name):
    functions = _extract(source, clean=False)
    assert not any(item.name == name for item in functions)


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


def _many_component_record(count, bodies):
    header = ", ".join(f"String p{at}" for at in range(count))
    return (f"record R({header}) {{\n" + " R {}\n" * bodies
            + " void touch() {}\n}\n")


def _same_extractor(extractor, source):
    cache = {}
    functions = extractor.extract("PublicRecord.java", source, _tree_cache=cache)
    assert "tree" in cache and not cache["tree"].root_node.has_error
    return functions


def test_duplicate_compact_bodies_refuse_before_shared_header_parameter_parse(monkeypatch):
    original = extractors.TreeSitterExtractor._extract_parameters

    def no_header(self, node):
        if node.type == "record_declaration":
            pytest.fail("duplicate owner must not parse shared canonical parameters")
        return original(self, node)

    monkeypatch.setattr(extractors.TreeSitterExtractor, "_extract_parameters", no_header)
    # Syntactically clean, semantically invalid duplicates; no compiler is run.
    functions = _extract(_many_component_record(128, 32))
    assert not any(item.name == "R" for item in functions)
    assert _only(functions, "touch", "R").metadata.parameters == []


def test_large_single_compact_header_is_not_a_blanket_parameter_cap(monkeypatch):
    original = extractors.TreeSitterExtractor._extract_parameters
    headers = []

    def observe(self, node):
        if node.type == "record_declaration":
            headers.append(node.start_byte)
        return original(self, node)

    monkeypatch.setattr(extractors.TreeSitterExtractor, "_extract_parameters", observe)
    constructor = _only(_extract(_many_component_record(200, 1)), "R", "R")
    assert constructor.metadata.parameters == [(f"p{at}", "String") for at in range(200)]
    assert constructor.signature == "R"
    assert len(headers) == 1


def test_same_extractor_rebuilds_owner_eligibility_for_each_source():
    extractor = extractors.TreeSitterExtractor("java")
    first = _only(_same_extractor(extractor, _record("String first")), "R", "R")
    second = _only(_same_extractor(extractor, _record("String second")), "R", "R")
    assert first.metadata.parameters == [("first", "String")]
    assert second.metadata.parameters == [("second", "String")]
    duplicates = _same_extractor(extractor, _many_component_record(3, 2))
    assert not any(item.name == "R" for item in duplicates)
    final = _only(_same_extractor(extractor, _record("String finalValue")), "R", "R")
    assert final.metadata.parameters == [("finalValue", "String")]


def test_reentrant_same_extractor_does_not_replace_outer_owner_context(monkeypatch):
    extractor = extractors.TreeSitterExtractor("java")
    original = extractors.TreeSitterExtractor._extract_parameters
    entered = []

    def reenter(self, node):
        if self is extractor and node.type == "record_declaration" and not entered:
            entered.append(True)
            inner = _same_extractor(extractor,
                "record Inner(String nested) { Inner {} void touch() {} }\n")
            assert _only(inner, "Inner", "Inner").metadata.parameters == [("nested", "String")]
        return original(self, node)

    monkeypatch.setattr(extractors.TreeSitterExtractor, "_extract_parameters", reenter)
    outer = _same_extractor(extractor,
        "record A(String first) { A {} void touch() {} }\n"
        "record B(String second) { B {} void touch() {} }\n")
    assert entered == [True]
    assert _only(outer, "A", "A").metadata.parameters == [("first", "String")]
    assert _only(outer, "B", "B").metadata.parameters == [("second", "String")]


def test_non_java_original_python_ast_inventory_keeps_ordinary_function_identity():
    source = "def plain(value):\n    return value\n"
    functions = extractors.PythonExtractor().extract("sample.py", source)
    function = _only(functions, "plain", None)
    assert function.line_start == 1 and function.line_end == 2
    assert function.metadata.parameters == [("value", None)]


@pytest.mark.parametrize("name", ["self", "_anon"])
def test_actual_supported_component_names_are_not_skipped_or_guessed_sentinels(name):
    constructor = _only(_extract(_record(f"String {name}, String next")), "R", "R")
    assert constructor.metadata.parameters == [(name, "String"), ("next", "String")]
    assert constructor.signature == "R"


@pytest.mark.parametrize("header", ["String... values", "R this"], ids=["spread", "receiver"])
def test_unsupported_header_component_shape_refuses_before_generic_header_parse(monkeypatch, header):
    original = extractors.TreeSitterExtractor._extract_parameters

    def no_header(self, node):
        if node.type == "record_declaration":
            pytest.fail("unsupported compact header must not invent parameter metadata")
        return original(self, node)

    monkeypatch.setattr(extractors.TreeSitterExtractor, "_extract_parameters", no_header)
    # The retained grammar is required to parse this shape cleanly. Receiver
    # components are not a claim of Java semantic validity; no compiler runs.
    functions = _extract(_record(header))
    assert not any(item.name == "R" for item in functions)
    assert any(item.name == "touch" for item in functions)


def test_malformed_missing_component_name_never_supplies_false_zero_arity():
    source = "record R(String) { R {} void touch() {} }\n"
    functions = _extract(source, clean=False)
    assert not any(item.name == "R" for item in functions)
