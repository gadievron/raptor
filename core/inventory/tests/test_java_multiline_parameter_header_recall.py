"""Direct Java fallback retains bounded parameter lists across physical lines."""

import pytest
from core.inventory.extractors import JavaExtractor


@pytest.mark.parametrize("parameters, expected", [
    ("String input", [("input", "String")]),
    ("String input,\n int count", [("input", "String"), ("count", "int")]),
    ("java.util.Map<String, Integer> values", [("values", "java.util.Map<String, Integer>")]),
    ("", []),
])
def test_direct_api_retains_multiline_parameter_header(parameters, expected):
    source = "class C {\n public int work(\n " + parameters + "\n ) { return 1; }\n}\n"
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == ["work"]
    assert methods[0].line_start == 2
    assert methods[0].metadata.class_name == "C"
    assert methods[0].metadata.visibility == "public"
    assert methods[0].metadata.return_type == "int"
    assert methods[0].metadata.parameters == expected


def test_direct_api_preserves_neighbor_header():
    source = ("class C {\n public int before() { return 0; }\n"
              " public int work(\n String input\n ) { return 1; }\n"
              " public int after() { return 2; }\n}\n")
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == ["before", "work", "after"]
    assert [method.line_start for method in methods] == [2, 3, 6]
    assert all(method.metadata.class_name == "C" for method in methods)


@pytest.mark.parametrize("noncode", [
    "/* public int ghost(\n String input\n ) { } */",
    'String text = """\n public int ghost(\n String input\n ) { }\n """;',
])
def test_multiline_noncode_does_not_create_members(noncode):
    source = "class C {\n" + noncode + "\n public int real() { return 1; }\n}\n"
    assert [method.name for method in JavaExtractor().extract("C.java", source)] == ["real"]


def test_anonymous_creation_is_not_a_method():
    source = ("class C {\n Runnable value = new Runnable(\n ) {\n"
              " public void run() { }\n };\n}\n")
    assert [method.name for method in JavaExtractor().extract("C.java", source)] == ["run"]


@pytest.mark.parametrize("prefix", ["/* owner */", "// owner\n"])
def test_masked_layout_retains_physical_header_row(prefix):
    source = ("class C {\n " + prefix + " public int work(\n"
              " String value /* comment with ) { */\n ) { return 1; }\n}\n")
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == ["work"]
    assert methods[0].line_start == (3 if "\n" in prefix else 2)
    assert methods[0].metadata.parameters == [("value", "String")]


def test_named_nested_member_keeps_its_owner():
    source = "class Outer {\n class Inner {\n public int work(\n int value\n ) { return value; }\n }\n}\n"
    methods = JavaExtractor().extract("Outer.java", source)
    assert [method.name for method in methods] == ["work"]
    assert methods[0].metadata.class_name == "Inner"
    assert methods[0].line_start == 3


@pytest.mark.parametrize("body", [
    " public int missing(\n int value\n",  # unclosed
    " public int capped(\n" + "\n" * 8 + " int value) { return value; }\n",
    " public int wide(\n " + " " * 2100 + " int value) { return value; }\n",
])
def test_unclosed_or_capped_header_adds_no_fact(body):
    assert JavaExtractor().extract("C.java", "class C {\n" + body + "}\n") == []


def test_unrecognised_complex_class_scope_adds_no_multiline_fact():
    source = "class C extends Base {\n public int work(\n int value\n ) { return value; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


def test_constructor_header_is_not_a_method():
    source = "class C {\n public C(\n int value\n ) { }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


def test_new_path_does_not_admit_annotation_argument_grammar():
    source = "class C {\n public int work(\n @A(value = 1) int value\n ) { return value; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


def test_oversized_raw_continuation_does_not_hide_behind_mask():
    source = "class C {\n public int work(\n /*" + "x" * 17000 + "*/ int value\n ) { return value; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []



def test_generic_constructor_does_not_create_method():
    source = "class C {\n <T> C(\n T value\n ) {}\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


def test_explicit_constructor_type_arguments_do_not_create_method():
    source = ("class C {\n"
              " Object x = new <String> Box(\n \"x\"\n ) {};\n}\n")
    assert JavaExtractor().extract("C.java", source) == []


@pytest.mark.parametrize("return_type", ["int", "String", "T", "List<T>", "int[]"])
def test_rooted_return_type_spelling_is_retained(return_type):
    source = ("import java.util.List;\nclass T {}\nclass C {\n public " + return_type
              + " work(\n ) { return " + ("0" if return_type == "int" else "null") + "; }\n}\n")
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == ["work"]
    assert methods[0].metadata.return_type == return_type
    assert methods[0].metadata.visibility == "public"


@pytest.mark.parametrize("prefix,return_type", [
    ("staticpkg", "staticpkg"),
    ("@notpublic int", "int"),
    ("@a\u0301public int", "int"),
])
def test_modifier_spelling_cannot_be_borrowed_from_identifier(prefix, return_type):
    source = ("class staticpkg {}\n@interface notpublic {}\n@interface a\u0301public {}\nclass C {\n "
              + prefix + " work(\n ) { return " + ("0" if return_type == "int" else "null") + "; }\n}\n")
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == ["work"]
    assert methods[0].metadata.return_type == return_type
    assert methods[0].metadata.visibility is None


def test_spaced_annotation_on_constructor_does_not_supply_return_type():
    source = "class C {\n @ A C(\n ) {}\n}\n"
    assert JavaExtractor().extract("C.java", source) == []
