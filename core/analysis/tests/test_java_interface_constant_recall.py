"""Source-owned Java interface constants have implicit static final modifiers."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java, java_xfile_const


_PIN_NAMES = (
    "ANALYSIS_INTERFACE_EXPECTED_ROOT",
    "ANALYSIS_INTERFACE_XFILE_SHA256",
    "ANALYSIS_INTERFACE_FOLD_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve()
              for module in (java_xfile_const, const_fold_java)]
    assert actual == [root / "core/analysis/java_xfile_const.py",
                      root / "core/analysis/const_fold_java.py"]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty interface diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _resolver(tmp_path, declaration, *, extra=None, current=None):
    sources = {"app/Names.java": "package app; " + declaration,
               "app/Main.java": current or "package app; class Main {}"}
    sources.update(extra or {})
    for relative, content in sources.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    resolver = java_xfile_const.XFileConst(str(tmp_path / "app/Main.java"), str(tmp_path))
    assert resolver.ok, "original Java grammar required; unavailable is not a pass"
    return resolver


def _fold(resolver, expression):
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
                assert value is not None
                return const_fold_java.fold_expr(
                    value, lambda _name, _depth: const_fold_java.REFUSE,
                    xfile_resolver=resolver,
                )
        stack.extend(node.named_children)
    pytest.fail("original parser must retain the actual field expression")


@pytest.mark.parametrize("modifiers", ["", "public ", "static ", "final ",
                                        "public static final "])
def test_interface_literal_uses_implicit_static_final_contract(tmp_path, modifiers):
    resolver = _resolver(
        tmp_path, f'interface Names {{ {modifiers}String VALUE = "interface-value"; }}',
    )
    assert resolver.resolve_field("Names", "VALUE", False) == "interface-value"
    assert _fold(resolver, "Names.VALUE") == "interface-value"


def test_original_parser_and_owner_are_actual_interface_constant(tmp_path):
    resolver = _resolver(tmp_path, 'interface Names { String VALUE = "fixed"; }')
    located = resolver._locate_class("Names")
    assert located is not None
    owner, path = located
    assert path == tmp_path / "app/Names.java"
    assert owner.type == "interface_declaration"
    body = owner.child_by_field_name("body")
    assert body is not None
    assert [member.type for member in body.named_children] == ["constant_declaration"]


def test_same_owner_constant_reference_uses_original_restricted_folder(tmp_path):
    resolver = _resolver(
        tmp_path,
        'interface Names { String PREFIX = "first"; String VALUE = PREFIX + "-second"; }',
    )
    assert resolver.resolve_field("Names", "VALUE", False) == "first-second"
    assert _fold(resolver, "Names.VALUE") == "first-second"


@pytest.mark.parametrize("declaration,expected", [
    ("int VALUE = 17;", 17),
    ("boolean VALUE = true;", True),
    ("char VALUE = 'x';", "x"),
])
def test_interface_constant_keeps_existing_supported_value_types(tmp_path, declaration, expected):
    resolver = _resolver(tmp_path, "interface Names { " + declaration + " }")
    actual = resolver.resolve_field("Names", "VALUE", False)
    assert actual == expected
    if isinstance(expected, bool):
        assert type(actual) is bool
    elif isinstance(expected, int):
        assert type(actual) is int
    assert _fold(resolver, "Names.VALUE") == expected


def test_exact_imported_declaring_interface_wins_over_same_simple_name(tmp_path):
    resolver = _resolver(
        tmp_path, 'interface Names { String VALUE = "same-package"; }',
        extra={"other/Names.java":
               'package other; public interface Names { String VALUE = "imported"; }'},
        current="package app; import other.Names; class Main {}",
    )
    assert resolver.resolve_field("Names", "VALUE", False) == "imported"
    assert _fold(resolver, "Names.VALUE") == "imported"


def test_annotations_do_not_remove_real_interface_finality(tmp_path):
    resolver = _resolver(
        tmp_path, 'interface Names { @Mark("not-explicit") String VALUE = "fixed"; }',
        extra={"app/Mark.java": "package app; @interface Mark { String value(); }"},
    )
    assert resolver.resolve_field("Names", "VALUE", False) == "fixed"


@pytest.mark.parametrize("member", [
    'String VALUE = "mutable";',
    'static String VALUE = "mutable";',
    'final String VALUE = "instance";',
    '@Mark("static final") String VALUE = "annotated-mutable";',
])
def test_class_fields_still_require_token_exact_explicit_modifiers(tmp_path, member):
    resolver = _resolver(
        tmp_path, "class Names { " + member + " }",
        extra={"app/Mark.java": "package app; @interface Mark { String value(); }"},
    )
    assert resolver.resolve_field("Names", "VALUE", False) is const_fold_java.REFUSE
    assert _fold(resolver, "Names.VALUE") is const_fold_java.REFUSE


def test_explicit_static_final_class_field_positive_is_unchanged(tmp_path):
    resolver = _resolver(tmp_path, 'class Names { static final String VALUE = "class"; }')
    assert resolver.resolve_field("Names", "VALUE", False) == "class"
    assert _fold(resolver, "Names.VALUE") == "class"


@pytest.mark.parametrize("member", [
    'String[] VALUE = {"mutable-element"};',
    "Character VALUE = 'x';",
    'String VALUE = System.getenv("ANALYSIS_SAMPLE");',
])
def test_implicit_finality_does_not_make_unsupported_initializers_constant(tmp_path, member):
    resolver = _resolver(tmp_path, "interface Names { " + member + " }")
    assert resolver.resolve_field("Names", "VALUE", False) is const_fold_java.REFUSE
    assert resolver.resolve_field("Names", "VALUE", True) is const_fold_java.REFUSE
    assert _fold(resolver, "Names.VALUE") is const_fold_java.REFUSE


def test_qualified_interface_cycle_refuses_without_recursion_escape(tmp_path):
    resolver = _resolver(
        tmp_path,
        "interface Names { String VALUE = Names.OTHER; String OTHER = Names.VALUE; }",
    )
    assert resolver.resolve_field("Names", "VALUE", False) is const_fold_java.REFUSE
    assert resolver.resolve_field("Names", "OTHER", False) is const_fold_java.REFUSE


@pytest.mark.parametrize("declaration,extra", [
    ('interface Names extends Base {}',
     {"app/Base.java": 'package app; interface Base { String VALUE = "base"; }'}),
    ('interface Names { class Inner { static final String VALUE = "nested"; } }', {}),
    ('class Names { interface Inner { String VALUE = "nested"; } }', {}),
])
def test_only_the_exact_declaring_owner_can_supply_the_field(tmp_path, declaration, extra):
    resolver = _resolver(tmp_path, declaration, extra=extra)
    assert resolver.resolve_field("Names", "VALUE", False) is const_fold_java.REFUSE


def test_duplicate_declaring_candidates_remain_ambiguous(tmp_path):
    resolver = _resolver(
        tmp_path, 'interface Names { String VALUE = "one"; }',
        extra={"duplicate/Names.java": 'package app; interface Names { String VALUE = "two"; }'},
    )
    assert resolver.resolve_field("Names", "VALUE", False) is const_fold_java.REFUSE


def test_cached_interface_values_do_not_fill_missing_fields(tmp_path):
    resolver = _resolver(tmp_path, 'interface Names { String VALUE = "fixed"; }')
    assert resolver.resolve_field("Names", "VALUE", False) == "fixed"
    assert resolver.resolve_field("Names", "MISSING", False) is const_fold_java.REFUSE
    assert resolver.resolve_field("Names", "VALUE", False) == "fixed"


def test_optional_diagnostic_pins_can_all_be_absent(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()
