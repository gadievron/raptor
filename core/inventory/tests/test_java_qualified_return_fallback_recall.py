"""Closed qualified return-type spellings remain whole fallback metadata."""

import pytest

from core.inventory import extractors


def _rows(source, route, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    if route == "direct":
        rows = extractors.JavaExtractor().extract("C.java", source)
    else:
        rows = extractors.extract_functions("C.java", "java", source)
    for row in rows:
        assert row.line_end is None and row.signature is None
        assert "span_hash" not in row.to_dict()
        assert extractors.FunctionInfo.from_dict(row.to_dict()).to_dict() == row.to_dict()
    return rows


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("return_type", ["java.lang.String", "java.lang.String[]", "java.util.Map.Entry"])
def test_qualified_return_header_is_not_lost_or_shortened(return_type, route, monkeypatch):
    source = "class C { public " + return_type + " work(int value){ return null; } }\n"
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.line_start, row.metadata.class_name) for row in rows] == [("work", 1, "C")]
    assert rows[0].metadata.return_type == return_type
    assert rows[0].metadata.visibility == "public"
    assert rows[0].metadata.parameters == [("value", "int")]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_qualified_and_existing_plain_headers_keep_source_order(route, monkeypatch):
    source = 'class C { public java.lang.String first(){return "x";} public int second(){return 2;} }\n'
    assert [(row.name, row.metadata.return_type) for row in _rows(source, route, monkeypatch)] == [
        ("first", "java.lang.String"), ("second", "int"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_each_same_row_class_keeps_its_own_qualified_header(route, monkeypatch):
    source = 'class C { public java.lang.String first(){return "x";} } class D { public java.lang.Object second(){return null;} }\n'
    assert [(row.name, row.metadata.class_name) for row in _rows(source, route, monkeypatch)] == [
        ("first", "C"), ("second", "D"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_anonymous_body_does_not_acquire_a_named_class_owner(route, monkeypatch):
    source = (
        'class C { public java.lang.String first(){ Object value=new Object(){'
        'public java.lang.String toString(){return "hidden";}}; return "x";} '
        'public java.lang.String second(){return "y";} }\n'
    )
    assert [(row.name, row.metadata.class_name) for row in _rows(source, route, monkeypatch)] == [
        ("first", "C"), ("second", "C"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_comments_and_strings_do_not_supply_qualified_headers(route, monkeypatch):
    source = (
        'class C { public int retained(){ String note="public java.lang.String ghost(){return null;}"; '
        '/* public java.lang.String fake(){return null;} */ return 1;} '
        'public java.lang.String actual(){return "x";} }\n'
    )
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["retained", "actual"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_constructor_does_not_become_a_qualified_return_method(route, monkeypatch):
    source = 'class C { public C() {} public java.lang.String actual(){return "x";} }\n'
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["actual"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_annotation_before_header_does_not_shorten_return_type(route, monkeypatch):
    source = 'class C { @Deprecated public java.lang.String actual(){return "x";} }\n'
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.metadata.return_type) for row in rows] == [("actual", "java.lang.String")]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_unverified_unicode_source_adds_no_qualified_header(route, monkeypatch):
    source = r"// raw\u0061 is not preprocessed here" + '\nclass C { public java.lang.String unknown(){return null;} public int retained(){return 1;} }\n'
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["retained"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_generic_qualified_type_remains_outside_the_closed_extension(route, monkeypatch):
    source = "class C { public java.util.List<java.lang.String> outside(){return null;} }\n"
    assert _rows(source, route, monkeypatch) == []


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_original_raw_line_cap_still_applies(route, monkeypatch):
    source = "class C {\n" + " " * 16385 + 'public java.lang.String outside(){return null;}\n public int retained(){return 1;}\n}\n'
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["retained"]


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("outer", ["publicclass", "staticpkg"])
def test_modifier_looking_type_prefix_is_not_removed_or_used_as_visibility(outer, route, monkeypatch):
    source = ("class " + outer + " { static class A {} } class C { "
              + outer + ".A work(){return null;} }\n")
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.metadata.return_type, row.metadata.visibility) for row in rows] == [
        ("work", outer + ".A", None),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("return_type", ["java.class.String", "static.A"])
def test_reserved_qualified_component_does_not_create_a_type_fragment(return_type, route, monkeypatch):
    source = "class C { public " + return_type + " ghost(){return null;} }\n"
    assert _rows(source, route, monkeypatch) == []


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("return_type", ["java. lang.String", "java./*gap*/lang.String"])
def test_spaced_qualified_type_does_not_create_a_contiguous_suffix_alias(return_type, route, monkeypatch):
    source = "class C { public " + return_type + " outside(){return null;} }\n"
    assert _rows(source, route, monkeypatch) == []


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_complete_modifier_tokens_keep_real_visibility(route, monkeypatch):
    source = "class C { public final java.lang.String work(){return null;} }\n"
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.metadata.return_type, row.metadata.visibility) for row in rows] == [
        ("work", "java.lang.String", "public"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_keyword_method_name_does_not_gain_qualified_header_authority(route, monkeypatch):
    source = "class C { public java.lang.String class(){return null;} }\n"
    assert _rows(source, route, monkeypatch) == []


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("annotation", ["notpublic", "a\u0301public"])
def test_annotation_identifier_suffix_does_not_forge_a_visibility_modifier(annotation, route, monkeypatch):
    source = ("@interface " + annotation + " {}\nclass C { @" + annotation
              + " java.lang.String work(){return null;} }\n")
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.metadata.return_type, row.metadata.visibility) for row in rows] == [
        ("work", "java.lang.String", None),
    ]
