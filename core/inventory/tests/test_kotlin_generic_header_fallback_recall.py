"""Closed Kotlin generic declaration headers in the genuine fallback."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _real_origins(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve() == root / "core/inventory/extractors.py"
    # Select the genuine existing fallback, restored by pytest per case.
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)


def _rows(source, mode, tmp_path, suffix=".kt"):
    path = tmp_path / ("sample" + suffix)
    if mode == "builder":
        path.write_text(source, encoding="utf-8")
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None and record["language"] == "kotlin"
        assert path.read_text(encoding="utf-8") == source
        return [row for row in record["items"] if row["kind"] == "function"]
    if mode == "factory":
        return [row.to_dict() for row in extractors.extract_functions(str(path), "kotlin", source)]
    return [row.to_dict() for row in extractors.GenericExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
@pytest.mark.parametrize("header", [
    "fun <T> identity(value: T): T {",
    "private fun <T, U> identity(value: T, other: U): T {",
    "inline fun <T, // type trivia\n U> identity(\n value: T,\n other: U\n): T {",
])
def test_original_api_generic_name_header_row_and_unknown_span(header, mode, tmp_path):
    source = "// physical header follows\n" + header + "\n return value\n}\n"
    rows = _rows(source, mode, tmp_path)
    assert [(row["name"], row["line_start"]) for row in rows] == [("identity", 2)]
    row = rows[0]
    assert row["line_end"] is None and row["signature"] is None
    assert row.get("metadata") is None and "span_hash" not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict() == row
    assert source.split("\n")[row["line_start"] - 1] == header.split("\n")[0]


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
def test_ordinary_priority_nested_owner_unknown_and_existing_routes(mode, tmp_path):
    source = "fun identity() {}\nfun <T> identity(value: T): T { return value }\nfun after() {}\n"
    assert [(row["name"], row["line_start"]) for row in _rows(source, mode, tmp_path)] == [("identity", 1), ("after", 3)]
    source = "fun outer() {\nfun <T> identity(value: T): T { return value }\n}\n"
    rows = _rows(source, mode, tmp_path)
    assert [(row["name"], row["line_start"]) for row in rows] == [("outer", 1), ("identity", 2)]
    assert all(row.get("metadata") is None for row in rows)
    for source, expected in [("fun `ordinary name`() {}\n", "`ordinary name`"),
                             ("fun String.decorate(value: Int) {}\n", "decorate")]:
        assert [row["name"] for row in _rows(source, mode, tmp_path)] == [expected]


@pytest.mark.parametrize("source", [
    '// fun <T> ghost(value: T): T { return value }\n',
    'val text="fun <T> ghost(value: T): T { return value }"\n',
    'fun <T, T> ghost(value: T): T { return value }\n',
    'fun <T: Any> ghost(value: T): T { return value }\n',
    'inline fun <reified T> ghost(value: T): T { return value }\n',
    'fun <T> ghost(value: List<T>): T { return value }\n',
    'fun <T> T.ghost(value: T): T { return value }\n',
    'fun <T> ghost(value: T): T where T: Any { return value }\n',
    'fun <T> ghost(value: T) = value\n',
    'fun <T> ghost(value: T): T;\n',
    'fun <T> ghosté(value: T): T { return value }\n',
    'fun <T> ghost(value: T, value: T): T { return value }\n',
    'fun <T> ghost(value: T = default): T { return value }\n',
    'fun <T ghost(value: T): T { return value }\n',
    'fun <class> ghost(value: T): T { return value }\n',
])
def test_no_partial_or_noncode_or_unproved_new_generic_header(source, tmp_path):
    assert not any(row["name"] in {"ghost", "ghosté"} for row in _rows(source, "factory", tmp_path))


@pytest.mark.parametrize("marker", [
    'val text="""unverified"""', 'val text="$value"',
    '/* outer /* nested */ */', '// raw \\u0061', '#unknown',
    'val text="unclosed', 'val node=<node>text</node>',
    'val compare=left < right', 'val compare=left > right',
    'val text="nonASCII é"',
])
def test_unmodelled_source_declines_only_optional_route(marker, tmp_path):
    source = "fun ordinary() {}\n" + marker + "\nfun <T> ghost(value: T): T { return value }\n"
    rows = _rows(source, "factory", tmp_path)
    names = [row["name"] for row in rows]
    assert "ordinary" in names and "ghost" not in names


def test_source_header_caps_other_languages_and_literal_angle_contents(tmp_path):
    source = "fun <T> identity(value: T): T { return value }\n"
    assert _rows(source, "generic", tmp_path, ".kts")[0]["name"] == "identity"
    for suffix in (".cs", ".inc", ".java", ".rs"):
        assert extractors.GenericExtractor().extract("sample" + suffix, source) == []
    assert _rows("//" + "x" * 65536 + "\n" + source, "generic", tmp_path) == []
    assert _rows("fun <" + " " * 4097 + "T> identity(value: T): T { return value }\n", "generic", tmp_path) == []
    # Ordinary quoted angle contents do not become code/XML/type arguments.
    source = 'val text="<node>"\nfun <T> identity(value: T): T { return value }\n'
    assert [row["name"] for row in _rows(source, "generic", tmp_path)] == ["identity"]
