"""Header callee context must retain the real body through its closing brace."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.header_functions as header_module
from core.inventory.header_functions import build_header_function_index, lookup_header_function

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    assert Path(header_module.__file__).resolve() == SRC / "core/inventory/header_functions.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(header_module.__file__).read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_HEADER_BODY_ROOT"), os.getenv("ANALYSIS_HEADER_BODY_SHA"))


def _observe(tmp_path, source, name="value"):
    header = tmp_path / "owned.h"
    header.write_text(source, encoding="utf-8")
    index = build_header_function_index(tmp_path)
    found = lookup_header_function(tmp_path, name)
    return index, found, header.read_text(encoding="utf-8")


def test_line_comment_close_brace_cannot_truncate_real_header_body(tmp_path):
    body = "static inline int value(void) {\n    // }\n    return 1;\n}"
    index, found, unchanged = _observe(tmp_path, body + "\n")
    assert "value" in index
    assert found == index["value"]
    assert unchanged == body + "\n"
    assert found == ("owned.h", body)


@pytest.mark.parametrize("comment", [
    "    // }", "    // {", "    /* } */", "    /* { */",
    "    /*\n     }\n     */", "    /*\n     {\n     */",
], ids=["line-close", "line-open", "block-close", "block-open", "multi-block-close", "multi-block-open"])
def test_only_code_braces_determine_exact_returned_source_extent(tmp_path, comment):
    body = "static inline int value(void) {\n" + comment + "\n    return 1;\n}"
    index, found, unchanged = _observe(tmp_path, body + "\n")
    assert found == ("owned.h", body)
    assert index == {"value": ("owned.h", body)}
    assert unchanged == body + "\n"


def test_opening_row_comment_does_not_close_the_function(tmp_path):
    body = "static inline int value(void) { // }\n    return 2;\n}"
    index, found, _ = _observe(tmp_path, body + "\n")
    assert found == ("owned.h", body)
    assert index == {"value": ("owned.h", body)}


def test_block_comment_opened_before_candidate_cannot_create_fake_body(tmp_path):
    real = "static inline int value(void) {\n    return 3;\n}"
    source = "/*\nstatic inline int ghost(void) { return 9; }\n*/\n" + real + "\n"
    index, found, unchanged = _observe(tmp_path, source)
    assert index == {"value": ("owned.h", real)}
    assert found == ("owned.h", real)
    assert unchanged == source


def test_real_nested_braces_and_quoted_noncode_preserve_exact_source(tmp_path):
    body = ("static inline int value(void) {\n"
            '    const char *s = "http://host/{/* }";\n'
            "    char c = '}';\n"
            "    if (s[0] && c) { return 1; }\n"
            "    return 0;\n}")
    index, found, _ = _observe(tmp_path, body + "\n")
    assert found == ("owned.h", body)
    assert index == {"value": ("owned.h", body)}


def test_digit_separator_does_not_start_a_character_literal(tmp_path):
    body = "static inline int value(void) {\n    return 1'000;\n}"
    _, found, _ = _observe(tmp_path, body + "\n")
    assert found == ("owned.h", body)


def test_multiline_signature_retains_original_rows(tmp_path):
    body = "static inline int\nvalue(void)\n{\n    // }\n    return 4;\n}"
    _, found, _ = _observe(tmp_path, body + "\n")
    assert found == ("owned.h", body)


@pytest.mark.parametrize("rows,admitted", [(30, True), (31, False)], ids=["thirty", "thirty-one"])
def test_real_source_row_budget_ignores_comment_brace_values(tmp_path, rows, admitted):
    body = "static inline int value(void) {\n" + "    // } {\n" * (rows - 3) + "    return 1;\n}"
    assert len(body.split("\n")) == rows
    index, found, _ = _observe(tmp_path, body + "\n")
    if admitted:
        assert found == ("owned.h", body)
        assert index == {"value": ("owned.h", body)}
    else:
        assert found is None and index == {}


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_origin_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
