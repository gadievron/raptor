"""Ruby fallback operator headers are raw bounded declaration observations."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    path = tmp_path / "sample.rb"
    if mode == "builder":
        path.write_text(source, encoding="utf-8")
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None
        return [row for row in record["items"] if row["kind"] == "function"]
    if mode == "factory":
        return [row.to_dict() for row in extractors.extract_functions(str(path), "ruby", source)]
    return [row.to_dict() for row in extractors.RubyExtractor().extract(str(path), source)]


@pytest.mark.parametrize("mode", ["generic", "factory", "builder"])
def test_class_operator_declarations_preserve_raw_symbol_and_physical_header(mode, tmp_path, monkeypatch):
    source = ("class Vector\n  def +(other)\n    self\n  end\n"
              "  def [](index)\n    index\n  end\n  def ordinary(value)\n    value\n  end\nend\n")
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["signature"]) for row in rows] == [
        ("+", 2, "def +"), ("[]", 5, "def []"), ("ordinary", 8, "def ordinary")]
    for row in rows:
        assert row["line_end"] is None
        assert row.get("metadata") is None
        assert "span_hash" not in row  # Original unknown-end stamping policy.
    assert source.encode().split(b"\n")[rows[0]["line_start"] - 1] == b"  def +(other)"
    assert source.encode().split(b"\n")[rows[1]["line_start"] - 1] == b"  def [](index)"


@pytest.mark.parametrize("name", [
    "+", "-", "*", "/", "%", "**", "[]", "[]=", "<<", ">>", "<", "<=", ">", ">=",
    "<=>", "==", "===", "!=", "=~", "!~", "|", "&", "^", "~", "!", "+@", "-@", "`",
])
def test_complete_operator_name_is_not_shorter_prefix(name, tmp_path, monkeypatch):
    parameters = "()" if name in {"~", "!", "+@", "-@"} else "(index, value)" if name == "[]=" else "(value)"
    source = "class Vector\n  def " + name + parameters + "\n    self\n  end\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["signature"]) for row in rows] == [(name, 2, "def " + name)]


def test_exact_self_singleton_receiver_retains_legacy_display_convention(tmp_path, monkeypatch):
    source = "class Vector\n  def self.[](index)\n    index\n  end\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["signature"]) for row in rows] == [("[]", "def []")]


@pytest.mark.parametrize("header", [
    "def object.+(value)", "def Vector::[](value)", "def (object).+(value)",
    "def +++(value)", "def &&(value)", "def ||(value)", "def ***(value)",
])
def test_dynamic_receiver_or_incomplete_operator_token_never_mints_new_symbol(header, tmp_path, monkeypatch):
    rows = _rows(header + "\n  self\nend\n", "factory", tmp_path, monkeypatch)
    assert not any(row["name"] in {"+", "[]", "&", "|", "**"} for row in rows)
    assert not any(row["name"] in {"object", "Vector", "self"} for row in rows)


@pytest.mark.parametrize("noncode", [
    "text = <<DOC\ndef +(value)\nDOC",
    "text = <<~DOC\ndef +(value)\nDOC",
    'text = "\ndef +(value)\n"',
    "text = '\ndef +(value)\n'",
    "text = %q{\ndef +(value)\n}",
    "text = /\ndef +(value)\n/",
    "text = `\ndef +(value)\n`",
    "=begin\ndef +(value)\n=end",
    "__END__\ndef +(value)",
])
def test_unmodelled_literal_block_and_data_contexts_decline_entire_new_route(noncode, tmp_path, monkeypatch):
    source = "def ordinary(value)\n  value\nend\n" + noncode + "\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["ordinary"]


def test_whole_line_comment_markers_do_not_poison_known_operator_header(tmp_path, monkeypatch):
    source = '# quoted " heredoc <<DOC and %q{ comments only\nclass Vector\n  # def /(other)\n  def +(other)\n    self\n  end\nend\n'
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("+", 4)]


def test_heredoc_default_is_not_hidden_by_exempting_operator_token(tmp_path, monkeypatch):
    source = "def <<(value = <<DOC)\ndef +(other)\nDOC\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert not any(row["name"] in {"<<", "+"} for row in rows)


def test_ordinary_receiver_refusal_and_named_rows_are_unchanged(tmp_path, monkeypatch):
    source = "object = Object.new\ndef object.work\n  42\nend\ndef self.normal?\n  true\nend\ndef setter=(value)\n  value\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("normal?", 5), ("setter=", 8)]


def test_crlf_layout_keeps_physical_lf_rows(tmp_path, monkeypatch):
    source = "class Vector\r\n  def +(other)\r\n    self\r\n  end\r\nend\r\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("+", 2)]


def test_source_and_line_caps_decline_only_optional_operator_route(tmp_path, monkeypatch):
    source = "#" + "x" * 65536 + "\ndef ordinary\n  self\nend\ndef +(other)\n  self\nend\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]
    source = "def ordinary\n  self\nend\n" + " " * 16385 + "def +(other)\n  self\nend\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]


def test_operator_count_cap_is_all_or_unknown_not_partial(tmp_path, monkeypatch):
    source = "def ordinary\n  self\nend\n" + "def +(value)\n  self\nend\n" * 257
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["ordinary"]
