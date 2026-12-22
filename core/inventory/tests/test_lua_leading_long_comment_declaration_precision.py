"""Closed leading Lua long-comment declaration admission, not a Lua lexer."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.lua"
    if mode == "builder":
        path.write_text(source, encoding="utf-8")
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [row for row in record["items"] if row["kind"] == "function"]
    if mode == "factory":
        return [row.to_dict() for row in extractors.extract_functions(str(path), "lua", source)]
    return [row.to_dict() for row in extractors.LuaExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
@pytest.mark.parametrize("level", ["", "=", "=="])
def test_leading_long_comment_is_not_a_function_declaration(mode, level, tmp_path, monkeypatch):
    source = "--[" + level + "[\nfunction documented()\nend\n]" + level + "]\nfunction actual()\n return 1\nend\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["line_end"]) for row in rows] == [("actual", 5, 7)]
    assert rows[0]["signature"] == "actual()"
    assert source.split("\n")[4] == "function actual()"
    assert extractors.FunctionInfo.from_dict(rows[0]).name == "actual"


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
def test_comment_name_does_not_poison_real_definition_seen(mode, tmp_path, monkeypatch):
    source = "--[[\nfunction actual(fake)\nend\n]]\nlocal function actual(value)\n return value\nend\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["line_end"]) for row in rows] == [("actual", 5, 7)]
    assert rows[0]["signature"] == "actual(value)"
    assert rows[0]["metadata"]["visibility"] == "private"
    assert [p[0] for p in rows[0]["metadata"]["parameters"]] == ["value"]


def test_leading_short_comments_blank_lines_repeated_levels_and_crlf(tmp_path, monkeypatch):
    source = "-- docs\r\n\r\n--[=[\r\nfunction ghost()\r\nend\r\n]=]\r\n--[[ empty ]]\r\nfunction actual()\r\nend\r\n"
    assert [(r["name"], r["line_start"], r["line_end"]) for r in _rows(source, "factory", tmp_path, monkeypatch)] == [("actual", 8, 9)]


def test_code_after_close_same_line_has_original_physical_row(tmp_path, monkeypatch):
    source = "--[[ docs ]] function actual(value)\nreturn value\nend\n"
    assert [(r["name"], r["line_start"], r["line_end"]) for r in _rows(source, "factory", tmp_path, monkeypatch)] == [("actual", 1, 3)]


@pytest.mark.parametrize("source", [
    "--[[\nfunction unknown()\nend\n",  # unterminated
    "--[[ --[=[ nested ]=] ]]\nfunction unknown()\nend\n",  # nested-looking
    "local text = [=[\n--[[\nfunction unknown()\nend\n]]\n]=]\n",  # after code
    'local text = "prefix"\n--[[\nfunction unknown()\nend\n]]\n',
    "-- note\n" * 257 + "--[[\nfunction unknown()\nend\n]]\n",
    "-- " + "x" * 65536 + "\n--[[\nfunction unknown()\nend\n]]\n",
])
def test_unsupported_prefix_or_postcode_keeps_legacy_header_observations(source, tmp_path, monkeypatch):
    # Explicit unchanged legacy/unknown contract, not evidence that these are code.
    rows = _rows(source, "direct", tmp_path, monkeypatch)
    assert [r["name"] for r in rows] == ["unknown"]


def test_ordinary_lua_named_assigned_method_and_local_controls(tmp_path, monkeypatch):
    source = "function Module.first(value)\nend\nlocal function second()\nend\nM.third = function(a, ...)\nend\nfunction Class:fourth(v)\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(r["name"], r["line_start"], r["line_end"]) for r in rows] == [("Module.first",1,2),("second",3,4),("M.third",5,6),("Class.fourth",7,8)]
    assert rows[-1]["signature"] == "Class.fourth(v)"
