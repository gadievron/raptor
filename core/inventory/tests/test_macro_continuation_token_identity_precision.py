"""Backslash-newline joins preprocessing spelling; no compiler/target executes."""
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
def _owned_module_and_private_ram_tables(monkeypatch):
    _origin(os.getenv("ANALYSIS_MACRO_SPLICE_ROOT"), os.getenv("ANALYSIS_MACRO_SPLICE_SHA"))
    monkeypatch.setattr(module, "_table_cache", OrderedDict())
    monkeypatch.setattr(module, "_rust_table_cache", OrderedDict())


def _observe(tmp_path, source, root="TOP", max_depth=3):
    path = tmp_path / "owned.h"
    path.write_bytes(source)
    table = module._build_macro_table(tmp_path)
    supplied = module.resolve_macros(tmp_path, root, max_depth=max_depth, table=table)
    original = module.resolve_macros(tmp_path, root, max_depth=max_depth)
    return path, table, supplied, original


@pytest.mark.parametrize("newline", [b"\n", b"\r\n", b"\r"], ids=["lf", "crlf", "cr"])
def test_continuation_does_not_invent_two_macro_dependencies(tmp_path, newline):
    source = newline.join([b"#define ABCD 7", b"#define AB 1", b"#define CD 2",
                           b"#define TOP AB\\", b"CD", b""])
    path, table, supplied, original = _observe(tmp_path, source)
    # Both original public APIs have completed before any behavioral assertion.
    assert table["TOP"] == ("", "ABCD")
    assert supplied == original == [("ABCD", "7"), ("TOP", "ABCD")]
    assert path.read_bytes() == source


@pytest.mark.parametrize("left,right,body", [
    (b" ", b"", "AB CD"),
    (b"", b" ", "AB CD"),
    (b"\t", b"", "AB\tCD"),
    (b" ", b" ", "AB  CD"),
], ids=["before", "after", "tab", "both"])
def test_physical_whitespace_still_separates_replacement_tokens(tmp_path, left, right, body):
    source = (b"#define AB 1\n#define CD 2\n#define TOP AB" + left + b"\\\n" + right + b"CD\n")
    path, table, supplied, original = _observe(tmp_path, source)
    assert table["TOP"] == ("", body)
    assert supplied == original == [("AB", "1"), ("CD", "2"), ("TOP", body)]
    assert path.read_bytes() == source


def test_spliced_macro_name_retains_its_complete_identity(tmp_path):
    source = b"#define ABCD 7\n#define TO\\\nP ABCD\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table == {"ABCD": ("", "7"), "TOP": ("", "ABCD")}
    assert supplied == original == [("ABCD", "7"), ("TOP", "ABCD")]
    assert path.read_bytes() == source


def test_splice_does_not_invent_space_before_function_like_parameters(tmp_path):
    source = b"#define TOP\\\n(x) ((x))\n"
    path, table, supplied, original = _observe(tmp_path, source, "TOP(3)")
    assert table == {"TOP": ("(x)", "((x))")}
    assert supplied == original == [("TOP(x)", "((x))")]
    assert path.read_bytes() == source


def test_multiple_splices_preserve_one_identifier_not_three(tmp_path):
    source = b"#define ABCD 7\n#define TOP A\\\nBC\\\nD\n"
    path, table, supplied, original = _observe(tmp_path, source)
    assert table["TOP"] == ("", "ABCD")
    assert supplied == original == [("ABCD", "7"), ("TOP", "ABCD")]
    assert path.read_bytes() == source


def test_existing_depth_budget_does_not_expand_the_returned_body(tmp_path):
    source = b"#define ABCD 7\n#define TOP AB\\\nCD\n"
    path, table, supplied, original = _observe(tmp_path, source, max_depth=0)
    assert table["TOP"] == ("", "ABCD")
    assert supplied == original == [("TOP", "ABCD")]
    assert path.read_bytes() == source


def test_rust_macro_table_and_context_are_unchanged(tmp_path):
    source = b"macro_rules! kept { () => { 7 }; }\n"
    path = tmp_path / "owned.rs"
    path.write_bytes(source)
    table = module._build_rust_macro_table(tmp_path)
    context = module.resolve_rust_macros(tmp_path, "kept!()")
    assert table == {"kept": "() => { 7 };"}
    assert context == [("kept", "() => { 7 };")]
    assert path.read_bytes() == source


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
