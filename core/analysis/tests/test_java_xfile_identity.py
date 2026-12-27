"""Cross-file literal folding requires an applicable own method signature."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import java_xfile_const
from core.analysis.const_fold_java import REFUSE, fold_expr


@pytest.fixture(autouse=True)
def _original_resolver_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(java_xfile_const.__file__).resolve()
    assert actual == root / "core/analysis/java_xfile_const.py"
    pins = tuple(os.environ.get(name) for name in (
        "ANALYSIS_XFILE_EXPECTED_ROOT", "ANALYSIS_XFILE_EXPECTED_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty cross-file diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _resolver(tmp_path, own, base=""):
    package = tmp_path / "app"
    package.mkdir()
    current = package / "Main.java"
    current.write_text("package app; class Main {}", encoding="utf-8")
    (package / "Cfg.java").write_text(
        "package app; class Cfg extends Base { " + own + " }", encoding="utf-8",
    )
    (package / "Base.java").write_text(
        "package app; class Base { static String input; " + base + " }", encoding="utf-8",
    )
    resolver = java_xfile_const.XFileConst(str(current), str(tmp_path))
    assert resolver.ok, "original Java parser required; absence is not a pass"
    return resolver


def _fold(resolver, expression):
    tree = resolver._parser.parse(
        ("class Query { void query() { Object result = " + expression + "; } }").encode(),
    )
    stack = [tree.root_node]
    expression_node = None
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            if name is not None and name.text == b"result":
                expression_node = node.child_by_field_name("value")
                break
        stack.extend(node.named_children)
    assert expression_node is not None
    return fold_expr(expression_node, lambda _name, _depth: REFUSE, xfile_resolver=resolver)


@pytest.mark.parametrize("own,base,argc,expression", [
    ('static String literal(int ignored) { return "own"; }',
     'static String literal() { return input; }', 0, "Cfg.literal()"),
    ('static String literal(int ignored) { return "own"; }',
     'static String literal(int first, int second) { return input; }', 2, "Cfg.literal(1, 2)"),
    ('static String literal(int first, String... rest) { return "own"; }',
     'static String literal() { return input; }', 0, "Cfg.literal()"),
])
def test_inherited_different_arity_never_borrows_own_literal(tmp_path, own, base, argc, expression):
    resolver = _resolver(tmp_path, own, base)
    assert resolver.resolve_method("Cfg", "literal", argc, False) is REFUSE
    assert _fold(resolver, expression) is REFUSE


@pytest.mark.parametrize("own,argc,expression", [
    ('static String literal() { return "own"; }', 0, "Cfg.literal()"),
    ('static String literal(int ignored) { return "own"; }', 1, "Cfg.literal(1)"),
    ('static String literal(int first, int second) { return "own"; }', 2, "Cfg.literal(1, 2)"),
    ('static String literal(String... rest) { return "own"; }', 0, "Cfg.literal()"),
    ('static String literal(String... rest) { return "own"; }', 2, 'Cfg.literal("a", "b")'),
    ('static String literal(int first, String... rest) { return "own"; }', 1, "Cfg.literal(1)"),
    ('static String literal(int first, String... rest) { return "own"; }', 3, 'Cfg.literal(1, "a", "b")'),
    ('String literal(Cfg this) { return "own"; }', 0, "new Cfg().literal()"),
])
def test_applicable_own_literal_preserved(tmp_path, own, argc, expression):
    resolver = _resolver(tmp_path, own)
    assert resolver.resolve_method("Cfg", "literal", argc, False) == "own"
    assert _fold(resolver, expression) == "own"


@pytest.mark.parametrize("own,expression", [
    ('static final String value = "field"; static String literal(String value) { return value; }',
     'Cfg.literal("arg")'),
    ('static String literal() { return "zero"; } static String literal(int ignored) { return "one"; }',
     "Cfg.literal()"),
    ('static String literal(int ignored) { return Base.input; }', "Cfg.literal(1)"),
])
def test_applicable_signature_does_not_weaken_existing_refusals(tmp_path, own, expression):
    assert _fold(_resolver(tmp_path, own), expression) is REFUSE


def test_arity_cache_entries_do_not_lend_a_prior_literal(tmp_path):
    resolver = _resolver(
        tmp_path, 'static String literal(int ignored) { return "own"; }',
        'static String literal() { return input; }',
    )
    assert resolver.resolve_method("Cfg", "literal", 1, False) == "own"
    assert resolver.resolve_method("Cfg", "literal", 0, False) is REFUSE
    assert resolver.resolve_method("Cfg", "literal", 1, False) == "own"
