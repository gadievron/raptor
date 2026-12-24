"""Closed named-generator fallback declarations, not JavaScript execution."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.js"
    if mode == "builder":
        path.write_text(source)
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [r for r in record["items"] if r["kind"] == "function"]
    if mode == "factory":
        return [f.to_dict() for f in extractors.extract_functions(str(path), "javascript", source)]
    return [f.to_dict() for f in extractors.JavaScriptExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
@pytest.mark.parametrize("prefix", ["function*", "function *", "async function*", "export function*", "export async function *"])
def test_named_generator_has_raw_name_physical_span_and_visibility(prefix, mode, tmp_path, monkeypatch):
    source = prefix + " values(first, second) {\n yield first;\n}\nfunction ordinary() { return 1; }\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(r["name"], r["line_start"], r["line_end"]) for r in rows] == [("values", 1, 3), ("ordinary", 4, 4)]
    row = rows[0]
    assert row["signature"] is None
    assert row["metadata"]["visibility"] == ("exported" if prefix.startswith("export ") else None)
    assert row["metadata"]["parameters"] == []
    assert row["metadata"]["class_name"] is None
    assert source.split("\n")[row["line_start"]-1] == prefix + " values(first, second) {"
    assert extractors.FunctionInfo.from_dict(row).name == "values"


@pytest.mark.parametrize("container", [
    "const note = `\nfunction* ghost() { yield 1; }\n`;",
    "/*\nfunction* ghost() { yield 1; }\n*/",
    "// function* ghost() { yield 1; }",
    'const note = "function* ghost() { yield 1; }";',
    "const pattern = /function\\* ghost\\(\\)/;",
])
def test_noncode_generator_head_does_not_mint_function(container, tmp_path, monkeypatch):
    source = container + "\nfunction ordinary() { return 2; }\n"
    assert [r["name"] for r in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]


@pytest.mark.parametrize("header", [
    "function* () { yield 1; }", "const values = function* () { yield 1; };",
    "const obj = { *values() { yield 1; } };", "class C { *values() { yield 1; } }",
    "function /* trivia */ * values() { yield 1; }", "function* values(a = 1) { yield a; }",
    "function* values({a}) { yield a; }", "function* values(a, a) { yield a; }",
    "function* return() { yield 1; }", "function* values(yield) { yield 1; }",
    "function* values<T>() { yield 1; }", "function* values():number { yield 1; }",
    "function* 1values() { yield 1; }", "function* values.more() { yield 1; }",
])
def test_unsupported_header_never_gains_new_values_or_shorter_name(header, tmp_path, monkeypatch):
    rows = _rows(header, "factory", tmp_path, monkeypatch)
    if header == "function /* trivia */ * values() { yield 1; }":
        # The closed comment-token route deliberately expands this formerly
        # unsupported header; every other negative stays below unchanged.
        assert [(row["name"], row["line_start"], row["line_end"]) for row in rows] == [("values", 1, 1)]
        row, = rows
        assert row["signature"] is None
        assert row["metadata"]["visibility"] is None
        assert row["metadata"]["parameters"] == []
        assert row["metadata"]["class_name"] is None
        assert extractors.FunctionInfo.from_dict(row).to_dict() == row
    else:
        assert not any(r["name"] in {"values", "1values", "return"} for r in rows)


def test_existing_seen_choice_and_source_order_stay_authoritative(tmp_path, monkeypatch):
    source = "function ordinary() {}\nfunction* values() {}\nfunction values() {}\nfunction* values() {}\n"
    # Legacy ordinary capture remains authoritative if it already claimed name.
    assert [(r["name"], r["line_start"]) for r in _rows(source, "factory", tmp_path, monkeypatch)] == [("ordinary",1),("values",3)]


def test_new_generator_and_existing_arrow_rows_both_survive(tmp_path, monkeypatch):
    source = "const arrow = value => value;\nfunction* values() {\n yield 1;\n}\n"
    assert [(r["name"],r["line_start"],r["line_end"]) for r in _rows(source,"factory",tmp_path,monkeypatch)] == [("arrow",1,1),("values",2,4)]


@pytest.mark.parametrize("prefix", ["const x = a < b;\n", r"// raw \u0061 source" + "\n", "// " + "x"*65536 + "\n"])
def test_unsupported_source_context_gains_no_new_generator_authority(prefix,tmp_path,monkeypatch):
    source=prefix+"function* values() { yield 1; }\nfunction ordinary() {}\n"
    assert [r["name"] for r in _rows(source,"factory",tmp_path,monkeypatch)] == ["ordinary"]


def test_single_event_scan_and_no_header_preflight_contract(tmp_path,monkeypatch):
    original=extractors.JavaScriptExtractor._scan_events
    calls=[]
    def counted(lines):
        calls.append(len(lines))
        return original(lines)
    monkeypatch.setattr(extractors.JavaScriptExtractor,"_scan_events",staticmethod(counted))
    assert [r["name"] for r in _rows("function* values() {}\n","direct",tmp_path,monkeypatch)] == ["values"]
    assert calls == [2]
    calls.clear()
    assert _rows("const number = 1;\n","direct",tmp_path,monkeypatch) == []
    assert calls == []


@pytest.mark.parametrize("prefix", ["function*", "async function *", "export async function*"])
def test_generator_parameter_delimiters_preserve_original_capture_and_span(prefix):
    import re

    original = re.compile('^[ \\t]*(?:export[ \\t]+)?(?:async[ \\t]+)?function[ \\t]*\\*[ \\t]*([A-Za-z_$][A-Za-z0-9_$]{0,127})[ \\t]*\\(([ \\t]*(?:[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \\t]*(?:,[ \\t]*[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \\t]*)*)?)\\)[ \\t]*\\{')
    for name in ('values', 'a' * 128, 'a' * 129):
        for parameters in ('', ' \t', 'first', ' first \t', 'first \t, second \t',
                           'a' * 128, 'a' * 129, 'first,', 'first second'):
            for closing in (') {', ') ;', '!'):
                source = prefix + ' ' + name + '(' + parameters + closing
                before = original.match(source)
                after = extractors.JavaScriptExtractor._NAMED_GENERATOR.match(source)
                assert (after is None) is (before is None)
                if before is not None:
                    assert after.span() == before.span()
                    assert after.groups() == before.groups()


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
@pytest.mark.parametrize("parameters", ['first \t', 'first \t, second \t', ' \t'])
def test_generator_parameter_layout_preserves_physical_span_and_metadata(parameters, mode, tmp_path, monkeypatch):
    source = 'export async function* values(' + parameters + ') {\n yield 1;\n}\n'
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row['name'], row['line_start'], row['line_end']) for row in rows] == [('values', 1, 3)]
    assert rows[0]['signature'] is None
    assert rows[0]['metadata']['visibility'] == 'exported'
    assert rows[0]['metadata']['parameters'] == []
    assert rows[0]['metadata']['class_name'] is None
