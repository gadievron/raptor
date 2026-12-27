"""Multiple ordinary method headers must not collapse to one physical row."""

import pytest

from core.inventory import extractors


def _rows(source, route, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    if route == "direct":
        rows = extractors.JavaExtractor().extract("C.java", source)
    else:
        rows = extractors.extract_functions("C.java", "java", source)
    for row in rows:
        assert row.line_end is None
        assert row.signature is None
        assert "span_hash" not in row.to_dict()
        assert extractors.FunctionInfo.from_dict(row.to_dict()).to_dict() == row.to_dict()
    return rows


@pytest.mark.parametrize("route", ["direct", "factory"])
@pytest.mark.parametrize("layout, expected_line", [
    ("class C { public int alpha(){return 1;} public int beta(){return 2;} }\n", 1),
    ("class C {\n public int alpha(){return 1;} public int beta(){return 2;}\n}\n", 2),
])
def test_two_plain_methods_keep_both_original_names_and_metadata(layout, expected_line, route, monkeypatch):
    rows = _rows(layout, route, monkeypatch)
    assert [(row.name, row.line_start, row.metadata.class_name) for row in rows] == [
        ("alpha", expected_line, "C"), ("beta", expected_line, "C"),
    ]
    assert all(row.metadata.visibility == "public" for row in rows)
    assert all(row.metadata.return_type == "int" for row in rows)


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_constructor_does_not_consume_following_method(route, monkeypatch):
    source = "class C { public C() {} public int beta(int value){return value;} }\n"
    rows = _rows(source, route, monkeypatch)
    assert [(row.name, row.metadata.class_name) for row in rows] == [("beta", "C")]
    assert rows[0].metadata.parameters == [("value", "int")]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_annotations_do_not_hide_later_member(route, monkeypatch):
    source = "class C { @Deprecated public int alpha(){return 1;} @Deprecated public int beta(){return 2;} }\n"
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["alpha", "beta"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_same_row_sibling_classes_use_each_header_owner(route, monkeypatch):
    source = "class C { public int alpha(){return 1;} } class D { public int beta(){return 2;} }\n"
    assert [(row.name, row.metadata.class_name) for row in _rows(source, route, monkeypatch)] == [
        ("alpha", "C"), ("beta", "D"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_named_local_class_and_outer_member_keep_distinct_owners(route, monkeypatch):
    source = (
        "class C { public int alpha(){ class Local { public int inner(){return 3;} } "
        "Runnable r = new Runnable(){public void run(){}}; return 1;} "
        "public int beta(){return 2;} }\n"
    )
    assert [(row.name, row.metadata.class_name) for row in _rows(source, route, monkeypatch)] == [
        ("alpha", "C"), ("inner", "Local"), ("beta", "C"),
    ]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_noncode_and_method_body_calls_do_not_become_headers(route, monkeypatch):
    source = (
        'class C { public int alpha(){ String s="public int ghost(){return 0;}"; '
        '/* public int fake(){return 0;} */ if(true){System.out.println(s);} return 1;} '
        'public int beta(){return 2;} }\n'
    )
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["alpha", "beta"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_unverified_unicode_input_retains_legacy_first_match_only(route, monkeypatch):
    source = r"// raw\u0061 remains outside the verified-mask extension" + "\nclass C { public int alpha(){return 1;} public int beta(){return 2;} }\n"
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["alpha"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_original_line_cap_is_not_raised(route, monkeypatch):
    source = "class C {\n" + " " * 16385 + "public int alpha(){return 1;} public int beta(){return 2;}\n public int retained(){return 3;}\n}\n"
    assert [row.name for row in _rows(source, route, monkeypatch)] == ["retained"]


@pytest.mark.parametrize("route", ["direct", "factory"])
def test_nested_record_header_is_not_an_additional_method(route, monkeypatch):
    source = "class C { public int retained(){return 1;} record Pair(int value) {} }\n"
    assert [(row.name, row.metadata.class_name) for row in _rows(source, route, monkeypatch)] == [
        ("retained", "C"),
    ]
