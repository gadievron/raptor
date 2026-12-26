"""Comments are source metadata, not Java invocation arguments."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java, java_xfile_const


_PIN_NAMES = (
    "ANALYSIS_ARGUMENT_EXPECTED_ROOT",
    "ANALYSIS_ARGUMENT_FOLD_SHA256",
    "ANALYSIS_ARGUMENT_XFILE_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    modules = (const_fold_java, java_xfile_const)
    relatives = ("core/analysis/const_fold_java.py", "core/analysis/java_xfile_const.py")
    actual = [Path(module.__file__).resolve() for module in modules]
    assert actual == [root / relative for relative in relatives]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty argument diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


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
    assert resolver.ok, "original Java grammar required; unavailable is not a pass"
    return resolver


def _expression(resolver, expression):
    tree = resolver._parser.parse(
        ("class Query { void query() { Object result = " + expression + "; } }").encode(),
    )
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            if name is not None and name.text == b"result":
                value = node.child_by_field_name("value")
                assert value is not None and value.type == "method_invocation"
                return value
        stack.extend(node.named_children)
    pytest.fail("original parser must retain the actual invocation")


def _fold(resolver, expression):
    return const_fold_java.fold_expr(
        _expression(resolver, expression),
        lambda _name, _depth: const_fold_java.REFUSE,
        xfile_resolver=resolver,
    )


@pytest.mark.parametrize("own,base,expression,true_argc", [
    ('static String literal(int a, int b) { return "own-two"; }',
     'static String literal(int a) { return input; }',
     "Cfg.literal(1 /* trailing */)", 1),
    ('static String literal(int a, int b) { return "own-two"; }',
     'static String literal(int a) { return input; }',
     "Cfg.literal(/* leading */ 1)", 1),
    ('static String literal(int a, int b) { return "own-two"; }',
     'static String literal(int a) { return input; }',
     "Cfg.literal(1 // trailing\n)", 1),
    ('static String literal(int a, int b, int c) { return "own-three"; }',
     'static String literal(int a, int b) { return input; }',
     "Cfg.literal(1, /* between */ 2)", 2),
    ('static String literal(int a) { return "own-one"; }',
     'static String literal() { return input; }',
     "Cfg.literal(/* no arguments */)", 0),
])
def test_argument_comments_cannot_select_inapplicable_own_literal(
    tmp_path, own, base, expression, true_argc,
):
    resolver = _resolver(tmp_path, own, base)
    node = _expression(resolver, expression)
    args = node.child_by_field_name("arguments")
    assert args is not None and not args.has_error
    types = [child.type for child in args.named_children]
    assert any(kind in {"line_comment", "block_comment"} for kind in types)
    assert sum(kind not in {"line_comment", "block_comment"} for kind in types) == true_argc
    assert resolver.resolve_method("Cfg", "literal", true_argc, False) is const_fold_java.REFUSE
    assert _fold(resolver, expression) is const_fold_java.REFUSE


@pytest.mark.parametrize("own,expression", [
    ('static String literal() { return "own"; }', "Cfg.literal(/* no arguments */)"),
    ('static String literal(int a) { return "own"; }', "Cfg.literal(1 /* trailing */)"),
    ('static String literal(int a) { return "own"; }', "Cfg.literal(/* leading */ 1)"),
    ('static String literal(int a) { return "own"; }', "Cfg.literal(1 // trailing\n)"),
    ('static String literal(int a, int b) { return "own"; }', "Cfg.literal(1, /* between */ 2)"),
])
def test_comments_preserve_applicable_own_literal(tmp_path, own, expression):
    assert _fold(_resolver(tmp_path, own), expression) == "own"


@pytest.mark.parametrize("own,expression", [
    ('static String literal(int a) { return "own"; }', "Cfg.literal((1 /* nested */))"),
    ('static String literal(int a) { return "own"; }', "Cfg.literal(other(1 /* nested */))"),
    ('static String literal(int a) { return "own"; }', "Cfg.literal(1)"),
    ('static String literal() { return "own"; }', "Cfg.literal()"),
])
def test_nested_and_comment_free_arguments_keep_actual_arity(tmp_path, own, expression):
    assert _fold(_resolver(tmp_path, own), expression) == "own"


@pytest.mark.parametrize("own,expression", [
    ('static final String value = "field"; static String literal(String value) { return value; }',
     'Cfg.literal("argument" /* metadata */)'),
    ('static String literal() { return "zero"; } static String literal(int a) { return "one"; }',
     "Cfg.literal(/* metadata */)"),
    ('static String literal(int a) { return Base.input; }', "Cfg.literal(1 /* metadata */)"),
])
def test_comment_metadata_does_not_weaken_value_or_overload_refusal(tmp_path, own, expression):
    assert _fold(_resolver(tmp_path, own), expression) is const_fold_java.REFUSE


def test_argument_count_cache_cannot_borrow_a_previous_applicable_literal(tmp_path):
    resolver = _resolver(
        tmp_path, 'static String literal(int a, int b) { return "own-two"; }',
        'static String literal(int a) { return input; }',
    )
    assert _fold(resolver, "Cfg.literal(1, 2)") == "own-two"
    assert _fold(resolver, "Cfg.literal(1 /* metadata */)") is const_fold_java.REFUSE
    assert _fold(resolver, "Cfg.literal(1, 2)") == "own-two"


def test_comment_inside_formal_parameter_does_not_change_signature(tmp_path):
    resolver = _resolver(tmp_path, 'static String literal(int /* inside */ a) { return "own"; }')
    assert _fold(resolver, "Cfg.literal(1)") == "own"


def test_existing_top_level_formal_comment_refusal_stays_conservative(tmp_path):
    resolver = _resolver(
        tmp_path, 'static String literal(int a, /* between formals */ int b) { return "own"; }',
    )
    assert _fold(resolver, "Cfg.literal(1, 2)") is const_fold_java.REFUSE


def test_malformed_argument_list_cannot_select_own_literal(tmp_path):
    resolver = _resolver(tmp_path, 'static String literal(int a) { return "own"; }')
    node = _expression(resolver, "Cfg.literal(1, )")
    args = node.child_by_field_name("arguments")
    assert args is not None and args.has_error
    assert const_fold_java.fold_expr(
        node, lambda _name, _depth: const_fold_java.REFUSE, xfile_resolver=resolver,
    ) is const_fold_java.REFUSE


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()
