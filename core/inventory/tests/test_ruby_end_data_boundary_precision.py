"""Known Ruby code/data boundary only; ambiguous decoded prefixes stay legacy."""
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


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
def test_named_data_headers_are_not_code_after_proved_column_zero_marker(mode, tmp_path, monkeypatch):
    source = "def real(value)\n  value\nend\n__END__\ndef fake(value)\n  value\nend\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["signature"]) for row in rows] == [("real", 1, "def real")]
    assert rows[0]["line_end"] is None and rows[0].get("metadata") is None
    assert "span_hash" not in rows[0]
    assert source.encode().split(b"\n")[rows[0]["line_start"] - 1] == b"def real(value)"


@pytest.mark.parametrize("mode", ["direct", "factory", "builder"])
def test_real_operator_before_data_is_kept_but_data_operator_is_not_a_declaration(mode, tmp_path, monkeypatch):
    source = "class Vector\n  def +(other)\n    self\n  end\nend\n__END__\ndef [](index)\n  index\nend\ndef fake\nend\n"
    rows = _rows(source, mode, tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"], row["signature"]) for row in rows] == [("+", 2, "def +")]
    assert rows[0]["line_end"] is None


def test_first_line_marker_has_no_code_declarations(tmp_path, monkeypatch):
    assert _rows("__END__\ndef fake\nend\n", "factory", tmp_path, monkeypatch) == []


def test_marker_in_whole_line_comment_does_not_hide_later_real_method(tmp_path, monkeypatch):
    source = "# __END__ is only comment text\ndef real\n  self\nend\n"
    assert [(row["name"], row["line_start"]) for row in _rows(source, "factory", tmp_path, monkeypatch)] == [("real", 2)]


@pytest.mark.parametrize("prefix,suffix", [
    ('text = "\n', '"\ndef real\nend\n'),
    ("text = <<DOC\n", "DOC\ndef real\nend\n"),
    ("text = %q{\n", "}\ndef real\nend\n"),
    ("=begin\n", "=end\ndef real\nend\n"),
])
def test_literal_heredoc_and_doc_ambiguous_marker_retains_later_real_legacy_method(prefix, suffix, tmp_path, monkeypatch):
    source = prefix + "__END__\n" + suffix
    # The marker is not proven code context by the closed helper, so the
    # original full-input scan remains. No literal/content absence is inferred.
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["real"]
    assert rows[0]["line_start"] == 4


@pytest.mark.parametrize("marker", ["  __END__", "__END__suffix", "__END__ # trailing"])
def test_only_exact_column_zero_marker_gets_new_boundary_authority(marker, tmp_path, monkeypatch):
    source = marker + "\ndef real\nend\n"
    assert [(row["name"], row["line_start"]) for row in _rows(source, "factory", tmp_path, monkeypatch)] == [("real", 2)]


def test_crlf_marker_keeps_original_physical_lf_rows(tmp_path, monkeypatch):
    source = "def real\r\n  self\r\nend\r\n__END__\r\ndef fake\r\nend\r\n"
    assert [(row["name"], row["line_start"]) for row in _rows(source, "factory", tmp_path, monkeypatch)] == [("real", 1)]


def test_unknown_first_marker_does_not_trigger_later_speculative_prefix_retries(tmp_path, monkeypatch):
    source = 'text = "\n__END__\n"\ndef real\nend\n__END__\ndef legacy_data_observation\nend\n'
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [row["name"] for row in rows] == ["real", "legacy_data_observation"]
    # This inherited observation is deliberately unqualified, not code/absence
    # proof. A full Ruby lexer would be needed to recover the later boundary.


def test_caps_keep_unknown_legacy_input_without_raising_bounds(tmp_path, monkeypatch):
    source = "#" + "x" * 65536 + "\n__END__\ndef legacy_observation\nend\n"
    assert [row["name"] for row in _rows(source, "factory", tmp_path, monkeypatch)] == ["legacy_observation"]


def test_no_marker_operator_and_receiver_contracts_remain(tmp_path, monkeypatch):
    source = "def self.[](index)\n  index\nend\ndef object.work\n  42\nend\ndef ordinary\n  self\nend\n"
    rows = _rows(source, "factory", tmp_path, monkeypatch)
    assert [(row["name"], row["line_start"]) for row in rows] == [("[]", 1), ("ordinary", 7)]
