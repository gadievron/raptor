"""Bounded source-backed inherited public Java constant recall."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java, java_xfile_const


_PIN_NAMES = (
    "ANALYSIS_INHERITED_EXPECTED_ROOT",
    "ANALYSIS_INHERITED_XFILE_SHA256",
    "ANALYSIS_INHERITED_FOLD_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve()
              for module in (java_xfile_const, const_fold_java)]
    assert actual == [root / "core/analysis/java_xfile_const.py",
                      root / "core/analysis/const_fold_java.py"]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty inherited diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _resolver(tmp_path, declaration="class Derived extends Base {}", *, extra=None, current=None):
    sources = {"app/Derived.java": "package app; " + declaration,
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


@pytest.mark.parametrize("declaration,base", [
    ("class Derived extends Base {}", 'class Base { public static final String VALUE = "base"; }'),
])
def test_sole_source_parent_constant_resolves_and_folds(tmp_path, declaration, base):
    resolver = _resolver(tmp_path, declaration, extra={"app/Base.java": "package app; " + base})
    assert resolver.resolve_field("Derived", "VALUE", False) == "base"
    assert _fold(resolver, "Derived.VALUE") == "base"


def test_declaring_owner_and_import_context_supply_initializer(tmp_path):
    resolver = _resolver(tmp_path,
        "class Derived extends other.Base { static final String PREFIX = \"wrong\"; }",
        extra={
            "other/Base.java": 'package other; import correct.Helper; public class Base { static final String PREFIX = "own"; public static final String VALUE = PREFIX + Helper.SUFFIX; }',
            "correct/Helper.java": 'package correct; public class Helper { public static final String SUFFIX = "-correct"; }',
            "app/Helper.java": 'package app; class Helper { static final String SUFFIX = "-wrong"; }',
        })
    assert resolver.resolve_field("Derived", "VALUE", False) == "own-correct"
    assert _fold(resolver, "Derived.VALUE") == "own-correct"


@pytest.mark.parametrize("member", [
    'public static String VALUE = "mutable";',
    'public final String VALUE = "instance";',
    'public static final String VALUE = System.getenv("ANALYSIS_SAMPLE");',
    'public static final String[] VALUE = {"unsupported"};',
    'private static final String VALUE = "private";',
])
def test_own_declaration_blocks_parent_even_when_unfoldable(tmp_path, member):
    resolver = _resolver(tmp_path, "class Derived extends Base { " + member + " }",
        extra={"app/Base.java": 'package app; class Base { public static final String VALUE = "parent"; }'})
    # Existing direct-own private constants still fold; mutable/unsupported do not.
    expected = "private" if member.startswith("private") else const_fold_java.REFUSE
    actual = resolver.resolve_field("Derived", "VALUE", False)
    folded = _fold(resolver, "Derived.VALUE")
    if expected is const_fold_java.REFUSE:
        assert actual is expected
        assert folded is expected
    else:
        assert actual == expected
        assert folded == expected


@pytest.mark.parametrize("member", [
    'static final String VALUE = "package";',
    'protected static final String VALUE = "protected";',
    'private static final String VALUE = "private";',
    'public static String VALUE = "mutable";',
    'public final String VALUE = "instance";',
    'public static final String[] VALUE = {"unsupported"};',
])
def test_inherited_member_requires_public_static_final_supported_value(tmp_path, member):
    resolver = _resolver(tmp_path, extra={"app/Base.java": "package app; class Base { " + member + " }"})
    assert resolver.resolve_field("Derived", "VALUE", False) is const_fold_java.REFUSE
    assert _fold(resolver, "Derived.VALUE") is const_fold_java.REFUSE


@pytest.mark.parametrize("declaration,extra", [
    ("class Derived extends Missing {}", {}),
    ("class Derived implements Base {}", {"app/Base.java": 'package app; interface Base { String VALUE = "base"; }'}),
    ("interface Derived extends Base {}", {"app/Base.java": 'package app; interface Base { String VALUE = "base"; }'}),
    ("class Derived extends Bridge {}", {"app/Bridge.java": "package app; interface Bridge extends Base {}"}),
    ("class Derived extends Bridge {}", {"app/Bridge.java": "package app; class Bridge extends Base implements Missing {}"}),
    ("class Derived extends Base implements Missing {}", {}),
    ("class Derived implements Base, Missing {}", {}),
    ("class Derived extends Base<String> {}", {}),
    ("record Derived() implements Base {}", {}),
    ("enum Derived implements Base { ONE }", {}),
    ("class Derived extends Base {}", {"copy/Base.java": 'package app; class Base { public static final String VALUE = "copy"; }'}),
    ("class Derived extends Loop {}", {"app/Loop.java": "package app; class Loop extends Derived {}"}),
])
def test_unknown_multiple_ambiguous_generic_cycle_record_enum_refuse(tmp_path, declaration, extra):
    sources={"app/Base.java": 'package app; class Base { public static final String VALUE = "base"; }'}
    sources.update(extra)
    resolver = _resolver(tmp_path, declaration, extra=sources)
    assert resolver.resolve_field("Derived", "VALUE", False) is const_fold_java.REFUSE
    assert _fold(resolver, "Derived.VALUE") is const_fold_java.REFUSE


def test_intermediate_mutable_declaration_blocks_more_distant_constant(tmp_path):
    resolver = _resolver(tmp_path, extra={
        "app/Base.java": 'package app; class Base extends Ancestor { public static String VALUE = "mutable"; }',
        "app/Ancestor.java": 'package app; class Ancestor { public static final String VALUE = "ancestor"; }',
    })
    assert resolver.resolve_field("Derived", "VALUE", False) is const_fold_java.REFUSE


@pytest.mark.parametrize("edges,expected", [(4, "bounded"), (5, None)])
def test_inheritance_edge_bound(tmp_path, edges, expected):
    sources={}
    for i in range(edges):
        parent=f" extends Parent{i+1}" if i+1 < edges else ""
        member='public static final String VALUE = "bounded";' if i+1 == edges else ""
        sources[f"app/Parent{i}.java"] = f"package app; class Parent{i}{parent} {{ {member} }}"
    resolver=_resolver(tmp_path, "class Derived extends Parent0 {}", extra=sources)
    result=resolver.resolve_field("Derived", "VALUE", False)
    if expected is None:
        assert result is const_fold_java.REFUSE
    else:
        assert result == expected


def test_original_source_grammar_exposes_actual_inheritance_nodes(tmp_path):
    resolver=_resolver(tmp_path, extra={"app/Base.java": 'package app; class Base { public static final String VALUE = "base"; }'})
    owner,path=resolver._locate_class("Derived")
    assert path == tmp_path / "app/Derived.java"
    assert owner.type == "class_declaration"
    clauses=[node for node in owner.named_children if node.type == "superclass"]
    assert len(clauses)==1
    assert [node.type for node in clauses[0].named_children] == ["type_identifier"]
    assert clauses[0].named_children[0].text == b"Base"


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


def test_same_file_parent_uses_declaring_unit_context(tmp_path):
    resolver = _resolver(tmp_path,
        'class Derived extends Base {} class Base { public static final String VALUE = "same-file"; }')
    located = resolver._locate_class("Derived")
    assert located is not None
    owner, path = located
    tree = resolver._parser.parse(path.read_bytes())
    owners = [node for node in tree.root_node.named_children
              if node.type == "class_declaration"]
    assert len(owners) == 2
    assert owners[0].start_byte != owners[1].start_byte
    assert resolver._locate_class("Base") is None
    # The explicit superclass edge resolves in Derived's admitted unit,
    # independently of Main's filename-based class lookup.
    assert resolver.resolve_field("Derived", "VALUE", False) == "same-file"
    assert _fold(resolver, "Derived.VALUE") == "same-file"
    context = resolver._context_for_file(path)
    assert context is not None
    parent = context._locate_class("Base")
    assert parent is not None
    parent_owner, parent_path = parent
    assert parent_path == path
    assert parent_owner.start_byte == owners[1].start_byte
    assert parent_owner.end_byte == owners[1].end_byte
    # Discovering that secondary type does not grant a direct field model.
    assert context.resolve_field("Base", "VALUE", False) is const_fold_java.REFUSE


def test_actual_class_cycle_refuses(tmp_path):
    resolver = _resolver(tmp_path, extra={
        "app/Base.java": "package app; class Base extends Derived {}",
    })
    assert resolver.resolve_field("Derived", "VALUE", False) is const_fold_java.REFUSE
    assert _fold(resolver, "Derived.VALUE") is const_fold_java.REFUSE


def test_declaring_parent_interface_clause_keeps_conservative_refusal(tmp_path):
    resolver = _resolver(tmp_path, extra={
        "app/Base.java": 'package app; class Base implements Missing { public static final String VALUE = "base"; }',
    })
    assert resolver.resolve_field("Derived", "VALUE", False) is const_fold_java.REFUSE
    assert _fold(resolver, "Derived.VALUE") is const_fold_java.REFUSE
