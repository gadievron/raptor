"""Direct Java regex methods with closed qualified exception clauses."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors


@pytest.fixture(autouse=True)
def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = (os.environ.get("ANALYSIS_JAVA_THROWS_ROOT"),
            os.environ.get("ANALYSIS_JAVA_THROWS_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial qualified throws diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _extract(source):
    return extractors.JavaExtractor().extract("C.java", source)


def test_original_direct_extractor_keeps_fully_qualified_throws_method():
    source = "class C {\n public void work() throws java.io.IOException {}\n}\n"
    items = _extract(source)
    assert [item.name for item in items] == ["work"], "qualified throws method omitted"
    item = items[0]
    assert item.line_start == 2
    assert item.metadata.class_name == "C"
    assert item.metadata.return_type == "void"
    assert item.metadata.visibility == "public"
    assert item.metadata.parameters == []


@pytest.mark.parametrize("clause", [
    "java.io.IOException", "IOException, java.sql.SQLException",
    "java.io.IOException, java.sql.SQLException", "pkg.Outer.InnerError",
    "a.A, b.B, c.C, d.D, e.E, f.F, g.G, h.H",
])
def test_closed_qualified_and_mixed_exception_lists(clause):
    items = _extract("class C {\n public int work(String value) throws " + clause + " {return 1;}\n}")
    assert [item.name for item in items] == ["work"]
    assert items[0].metadata.parameters == [("value", "String")]
    assert items[0].metadata.return_type == "int"


def test_same_row_siblings_and_nested_named_class_keep_owners():
    source = ("class C { public void first() throws p.Error {} "
              "class N { public void nested() throws q.Error {} } "
              "public void last() throws r.Error {} }")
    items = _extract(source)
    assert [(item.name, item.metadata.class_name) for item in items] == [
        ("first", "C"), ("nested", "N"), ("last", "C")]
    assert all(item.line_start == 1 for item in items)


def test_comments_and_strings_do_not_create_methods_or_class_owners():
    source = ('class C {\n // public void fake() throws p.E {}\n'
              ' String text = "public void fakeString() throws p.E {}";\n'
              ' /* class Wrong { public void fakeBlock() throws p.E {} } */\n'
              ' public void real() throws p.E {}\n}\n')
    assert [(item.name, item.line_start, item.metadata.class_name)
            for item in _extract(source)] == [("real", 5, "C")]


@pytest.mark.parametrize("clause", [
    ".E", "p..E", "p.E.", "p.E,", ",p.E", "p.E,,q.E", "p.E[]",
    "p. E", "p .E", "p.int", "p.E q.E", "p.E = q.E",
    "p.E;", "p.É", "p.E, a.A, b.B, c.C, d.D, e.E, f.F, g.G, h.H",
])
def test_new_path_refuses_malformed_or_outside_closed_list(clause):
    assert _extract("class C {\n public void work() throws " + clause + " {}\n}") == []


def test_anonymous_body_and_generic_constructor_strings_are_not_new_methods():
    source = ("class C {\n Object x = new Box() { public void inner() throws p.E {} };\n"
              " <T> C(T value) throws p.E {}\n}\n")
    assert _extract(source) == []


def test_existing_plain_multiline_currency_and_qualified_return_neighbors():
    source = ("class C {\n public void plain() throws IOException {}\n"
              " public int multiline(\n int value\n ) {return value;}\n"
              " public int £work() {return 1;}\n"
              " public java.lang.String qualified(){return null;}\n}\n")
    assert [(item.name, item.metadata.class_name) for item in _extract(source)] == [
        ("plain", "C"), ("multiline", "C"), ("£work", "C"), ("qualified", "C")]


def test_long_physical_row_and_unclosed_header_add_no_new_fact():
    assert _extract("class C {\n public void work() throws p.E " + " " * 16385 + "{}\n}") == []
    assert _extract("class C {\n public void work() throws p.E\n}") == []
