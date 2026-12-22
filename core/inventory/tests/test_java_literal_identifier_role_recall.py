"""Direct Java regex declarations retain closed literal currency/mark names."""

import pytest
from core.inventory.extractors import JavaExtractor


@pytest.mark.parametrize("name", ["£work", "€work", "co£st", "a\u0301", "ca\u0301fe"])
def test_literal_identifier_name_is_retained_exactly(name):
    source = "class C {\n public int " + name + "(int value) { return value; }\n}\n"
    methods = JavaExtractor().extract("C.java", source)
    assert [method.name for method in methods] == [name]
    assert methods[0].line_start == 2
    assert methods[0].metadata.class_name == "C"
    assert methods[0].metadata.visibility == "public"
    assert methods[0].metadata.return_type == "int"
    assert methods[0].metadata.parameters == [("value", "int")]


@pytest.mark.parametrize("name", ["ordinary", "π", "é", "$work"])
def test_existing_identifier_domains_keep_their_complete_name(name):
    source = "class C {\n public int " + name + "() { return 1; }\n}\n"
    assert [method.name for method in JavaExtractor().extract("C.java", source)] == [name]


@pytest.mark.parametrize("name", ["\u0301work", "1£work", "work-£part", "work$α", "$work\u0301"])
def test_outside_new_name_domain_never_becomes_a_shorter_alias(name):
    source = "class C {\n public int " + name + "() { return 1; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


@pytest.mark.parametrize("text", [
    "// public int £ghost() { return 0; }",
    "/* public int £ghost() { return 0; } */",
    'String text = "public int £ghost() { return 0; }";',
])
def test_noncode_names_add_no_member(text):
    source = "class C {\n" + text + "\n public int real() { return 1; }\n}\n"
    assert [method.name for method in JavaExtractor().extract("C.java", source)] == ["real"]


def test_nested_named_owner_is_retained():
    source = "class Outer {\n class Inner {\n public int £work() { return 1; }\n }\n}\n"
    methods = JavaExtractor().extract("Outer.java", source)
    assert [method.name for method in methods] == ["£work"]
    assert methods[0].metadata.class_name == "Inner"
    assert methods[0].line_start == 3


def test_unknown_class_shape_adds_no_new_fact():
    source = "class C extends Base {\n public int £work() { return 1; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []


def test_raw_escape_input_does_not_gain_new_identifier_authority():
    source = r"// unknown\u000a layout" + "\nclass C {\n public int £work() { return 1; }\n}\n"
    assert JavaExtractor().extract("C.java", source) == []
