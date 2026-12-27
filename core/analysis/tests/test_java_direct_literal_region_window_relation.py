"""Prospective bounded direct-literal case-sensitive region relation, no JVM execution."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

SRC = Path(__file__).resolve().parents[3]
CHARSET_IMPORT = "import java.nio.charset.StandardCharsets;"


def _origin(root=None, sha=None):
    actual = Path(folder.__file__).resolve()
    assert actual == SRC / "core/analysis/const_fold_java.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_REGION_WINDOW_ROOT"), os.getenv("ANALYSIS_REGION_WINDOW_SHA"))


def _index(expression, *, imports="", members="", owner="class C",
           parameters="String unknown, int count",
           deferred=False):
    prefix = imports + "\n" + owner + " { " + members + " void m(" + parameters + ") throws Exception {\n"
    if deferred:
        prefix += "java.util.function.Supplier<Object> deferred = () -> {\n"
    source = prefix + "Object result = " + expression + ";\n"
    source += "return result; };\n" if deferred else ""
    source += "} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    line = prefix.count("\n") + 1
    if not index.ok:
        assert folder._parser() is not None, "retained original native Java parser required"
        return index, None
    rhs = index.rhs_at(line, "result")
    if rhs is None:
        return index, None  # An unindexed source context supplies no proof.
    assert rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


def test_original_indexed_two_offset_region_relation():
    expression = '"xxsafe!".regionMatches(2,"--safe?",2,4)'
    index, rhs = _index(expression)
    assert index.ok and rhs is not None
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"regionMatches"
    assert rhs.child_by_field_name("object").type == "string_literal"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children
                 if n.type not in {"line_comment", "block_comment"}]
    assert [n.type for n in arguments] == ["decimal_integer_literal", "string_literal",
                                          "decimal_integer_literal", "decimal_integer_literal"]
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is True


@pytest.mark.parametrize("expression,expected", [
    ('"xxsafe!".regionMatches(2,"--safe?",2,4)', True),
    ('"xxsafe!".regionMatches(2,"--sAfe?",2,4)', False),
    ('"ab".regionMatches(0,"ab",0,2)', True),
    ('"ab".regionMatches(1,"ba",0,1)', True),
    ('"ab".regionMatches(1,"ba",1,1)', False),
    ('"ab".regionMatches(2,"cd",2,0)', True),
    ('"".regionMatches(0,"",0,0)', True),
    ('"ab".regionMatches(3,"cd",0,0)', False),
    ('"ab".regionMatches(0,"cd",3,0)', False),
    ('"ab".regionMatches(1,"ab",0,2)', False),
    ('"ab".regionMatches(0,"ab",1,2)', False),
    ('"safe".regionMatches(/* offset */0,"safe",0,4)', True),
], ids=["two-offset-match", "case-sensitive-mismatch", "whole", "shifted-single", "unequal-single",
        "empty-at-ends", "both-empty", "receiver-offset-outside", "other-offset-outside",
        "receiver-window-outside", "other-window-outside", "comments"])
def test_manually_known_interval_relations(expression, expected):
    result = _fold(expression)
    assert result is expected


@pytest.mark.parametrize("expression", [
    'unknown.regionMatches(0,"safe",0,4)',
    '"safe".regionMatches(0,unknown,0,4)',
    '"safe".regionMatches(-1,"safe",0,4)',
    '"safe".regionMatches(0,"safe",-1,4)',
    '"safe".regionMatches(0,"safe",0,-1)',
    '"safe".regionMatches(0L,"safe",0,4)',
    '"safe".regionMatches(0,"safe",0,4L)',
    '"safe".regionMatches(count,"safe",0,4)',
    '"safe".regionMatches(0,null,0,4)',
    '"safe".regionMatches(true,0,"SAFE",0,4)',
    '"safe".regionMatches(0,"safe",0)',
    '"safe".regionMatches(0,"safe",0,4,0)',
    '"safe".regionMatches(0,"safe",0,2147483647)',
    '"safe".regionMatches(0,"safe",0,0x4)',
    '"safe".regionMatches(0,"safe",0,1+3)',
    r'"\351".regionMatches(0,"x",0,1)',
], ids=["unknown-receiver", "unknown-other", "negative-receiver-offset", "negative-other-offset",
        "negative-length", "long-offset", "long-length", "dynamic-offset", "null-other",
        "ignore-case-outside-domain", "arity-short", "arity-long", "int-width", "hex-outside-domain",
        "computed-outside-domain", "nonascii-decoded-outside-domain"])
def test_outside_direct_ascii_literal_interval_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


def test_literal_and_interval_work_caps_refuse_instead_of_truncate():
    expression = '"' + 'x' * 4097 + '".regionMatches(0,"x",0,1)'
    assert _fold(expression) is folder.REFUSE
    assert _fold('"x".regionMatches(0,"x",0,4097)') is folder.REFUSE


def test_existing_string_predicate_neighbors_are_preserved():
    prefix = _fold('"xxsafe".startsWith("safe",2)')
    equality = _fold('"safe".equals("safe")')
    assert prefix is True and equality is True


def test_partial_diagnostic_pins_refuse():
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(str(SRC), None)
