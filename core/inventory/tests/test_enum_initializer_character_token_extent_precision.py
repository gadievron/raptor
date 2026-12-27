"""Raw enum initializer context retains complete character-literal tokens."""
from collections import OrderedDict
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import macro_resolve as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/macro_resolve.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _private_owned_tables(monkeypatch):
    _origin(os.getenv("ANALYSIS_ENUM_TOKEN_ROOT"), os.getenv("ANALYSIS_ENUM_TOKEN_SHA"))
    monkeypatch.setattr(module, "_table_cache", OrderedDict())
    monkeypatch.setattr(module, "_rust_table_cache", OrderedDict())


def _observe(tmp_path, source, root="CODE"):
    path = tmp_path / "owned.h"
    path.write_bytes(source.encode("ascii"))
    table = module._build_macro_table(tmp_path)
    supplied = module.resolve_macros(tmp_path, root, table=table)
    original = module.resolve_macros(tmp_path, root)
    return path, table, supplied, original


def test_character_comma_cannot_truncate_known_enum_context(tmp_path):
    source = "enum { CODE = ',', NEXT = 1 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table["CODE"] == ("", "','")
    assert supplied == original == [("CODE", "','")]
    assert table["NEXT"] == ("", "1")
    assert path.read_bytes() == source.encode("ascii")


@pytest.mark.parametrize("initializer", ["','", "'('", "')'", "'}'", "'{'"],
                         ids=["comma", "open-paren", "close-paren", "close-brace", "open-brace"])
def test_quoted_delimiters_are_raw_source_not_structure(tmp_path, initializer):
    source = "enum tagged { CODE = " + initializer + ", NEXT = 1 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table == {"CODE": ("", initializer), "NEXT": ("", "1")}
    assert supplied == original == [("CODE", initializer)]
    assert path.read_bytes() == source.encode("ascii")


@pytest.mark.parametrize("initializer", ["(',')", "sizeof('(')", "(')') + 1"],
                         ids=["parenthesized-comma", "sizeof-open", "close-plus-one"])
def test_real_parentheses_keep_balancing_around_character_tokens(tmp_path, initializer):
    source = "enum { CODE = " + initializer + ", NEXT = 2 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table["CODE"] == ("", initializer)
    assert table["NEXT"] == ("", "2")
    assert supplied == original == [("CODE", initializer)]
    assert path.read_bytes() == source.encode("ascii")


def test_literal_text_cannot_mint_an_enumerator_identity(tmp_path):
    source = "enum { CODE = 'X=1', NEXT = 2 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table == {"CODE": ("", "'X=1'"), "NEXT": ("", "2")}
    assert supplied == original == [("CODE", "'X=1'")]
    assert path.read_bytes() == source.encode("ascii")


def test_quoted_close_brace_keeps_following_enum_declarations(tmp_path):
    source = "enum first { CODE = '}', NEXT = 1 };\nenum second { LATER = 3 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table == {"CODE": ("", "'}'"), "NEXT": ("", "1"), "LATER": ("", "3")}
    assert supplied == original == [("CODE", "'}'")]
    assert path.read_bytes() == source.encode("ascii")


@pytest.mark.parametrize("source", [
    "enum { CODE = ', NEXT = 1 };\n",
    "enum { CODE = 'a\nb', NEXT = 1 };\n",
    "enum { CODE = L',', NEXT = 1 };\n",
], ids=["unclosed", "physical-newline", "unmodelled-prefixed-character"])
def test_unproved_literal_context_does_not_export_partial_known_entries(tmp_path, source):
    path, table, supplied, original = _observe(tmp_path, source)
    assert "CODE" not in table and "NEXT" not in table
    assert supplied == original == []
    assert path.read_bytes() == source.encode("ascii")


def test_existing_number_separators_and_macro_priority_are_preserved(tmp_path):
    source = "#define OWNED 9\nenum { CODE = 1'000, OWNED = ',', NEXT = 2 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table == {"OWNED": ("", "9"), "CODE": ("", "1'000"), "NEXT": ("", "2")}
    assert supplied == original == [("CODE", "1'000")]
    assert path.read_bytes() == source.encode("ascii")


def test_plain_expression_and_rust_context_keep_original_behavior(tmp_path):
    source = "enum { BASE = (4 * 1024), CODE = BASE + 1 };\n"
    path, table, supplied, original = _observe(tmp_path, source)
    rust = tmp_path / "owned.rs"
    rust.write_text("macro_rules! kept { () => { 7 }; }\n", encoding="ascii")
    rust_table = module._build_rust_macro_table(tmp_path)
    rust_context = module.resolve_rust_macros(tmp_path, "kept!()")
    assert table["CODE"] == ("", "BASE + 1")
    assert supplied == original == [("BASE", "(4 * 1024)"), ("CODE", "BASE + 1")]
    assert rust_table == {"kept": "() => { 7 };"}
    assert rust_context == [("kept", "() => { 7 };")]
    assert path.read_bytes() == source.encode("ascii")


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
