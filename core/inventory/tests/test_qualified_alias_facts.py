"""Real parser alias facts remain bounded candidates, never lookup authority."""
from copy import deepcopy
from dataclasses import replace

import pytest

from core.inventory.qualified_aliases import (
    QualifiedAliasLimits, build_alias_index, capture_qualified_alias,
    resolve_qualified_alias,
)
from core.inventory.symbols import analyse_symbols


def captured(language, source, *, limits=QualifiedAliasLimits()):
    ts = pytest.importorskip("tree_sitter")
    grammar = pytest.importorskip("tree_sitter_" + ("c_sharp" if language == "csharp" else language))
    tree = ts.Parser(ts.Language(grammar.language())).parse(source.encode())
    records = analyse_symbols(source, language, tree)
    # Rebuild only this helper's alias channel under its explicit test limits;
    # analyse_symbols now captures the default channel in production itself.
    for scope in records["scopes"]:
        scope["imports"].pop("qualified_aliases", None)
        scope["imports"].pop("qualified_aliases_refused", None)
    nodes = []
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type in ("namespace_alias_definition", "using_directive"):
            nodes.append(node)
        pending.extend(node.named_children)
    for node in sorted(nodes, key=lambda value: value.start_byte):
        owners = [scope for scope in records["scopes"]
                  if scope["start_byte"] <= node.start_byte and node.end_byte <= scope["end_byte"]]
        owner = min(owners, key=lambda scope: (scope["end_byte"] - scope["start_byte"],
                                               scope["kind"] == "file"))
        capture_qualified_alias(node, language, owner,
                                identity_valid=records["scopes"][0]["identity_complete"], limits=limits)
    scopes = {scope["id"]: scope for scope in records["scopes"]}
    scope_names = {(language, ".".join(scope["segments"])) for scope in records["scopes"]
                   if scope["kind"] in ("namespace", "class")}
    return records, scopes, scope_names


def resolve(records, scopes, names, language, chain, *, call=0, limits=QualifiedAliasLimits()):
    site = records["call_regions"][call]
    return resolve_qualified_alias(build_alias_index(scopes, language, limits=limits), chain,
                                   scope_id=site["scope_id"], call_start=site["start_byte"],
                                   scope_names=names)


@pytest.mark.parametrize(("language", "source", "chain", "expected"), [
    ("cpp", "namespace A { void f(){} } namespace X = A; void g(){X::f();}", ["X", "f"], "A.f"),
    ("cpp", "namespace A { namespace B { void f(){} } } namespace X = ::A::B; void g(){X::f();}", ["X", "f"], "A.B.f"),
    ("csharp", "using X = A.C; namespace A { class C { public static void F(){} } } class T { void G(){X.F();} }", ["X", "F"], "A.C.F"),
    ("csharp", "using X = global::A.C; namespace A { class C { public static void F(){} } } class T { void G(){X.F();} }", ["X", "F"], "A.C.F"),
])
def test_exact_alias_spelling_yields_physical_candidate_suffix(language, source, chain, expected):
    records, scopes, names = captured(language, source)
    assert resolve(records, scopes, names, language, chain) == expected
    # Capturing an alias does not certify the old lexical lookup environment.
    assert records["lookup_complete"] is False
    assert any(scope["imports"].get("qualified_aliases") for scope in scopes.values())


def test_cpp_relative_target_uses_declaring_namespace():
    source = "namespace Outer { namespace Target { void f(){} } namespace X=Target; void g(){X::f();} }"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) == "Outer.Target.f"


def test_nearer_namespace_head_prevents_global_fallback():
    source = "namespace A { namespace C { void f(){} } } namespace Outer { namespace A {} namespace X=A::C; void g(){X::f();} }"
    records, scopes, names = captured("cpp", source)
    # The nearer A exists; its missing C cannot silently bind global A::C.
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) == "Outer.A.C.f"


def test_cpp_namespace_reopening_preserves_prior_alias():
    source = "namespace Target { void f(){} } namespace Outer { namespace X=Target; } namespace Outer { void g(){X::f();} }"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) == "Target.f"


def test_cpp_sibling_namespace_does_not_inherit_alias():
    source = "namespace Target { void f(){} } namespace A { namespace X=Target; } namespace B { void g(){X::f();} }"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


def test_csharp_reopened_namespace_part_does_not_inherit_using_alias():
    source = "namespace A { class C { public static void F(){} } } namespace B { using X=A.C; } namespace B { class T { void G(){X.F();} } }"
    records, scopes, names = captured("csharp", source)
    assert resolve(records, scopes, names, "csharp", ["X", "F"]) is None


def test_cpp_alias_chain_uses_declaration_time_lexical_scope():
    source = "namespace A { void f(){} } namespace Y=A; namespace X=Y; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) == "A.f"


def test_cpp_alias_chain_cannot_use_later_alias():
    source = "namespace A { void f(){} } namespace X=Y; namespace Y=A; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


@pytest.mark.parametrize("count", [16, 17])
def test_cpp_alias_chain_depth_is_bounded(count):
    declarations = ["namespace X0=A;"] + [f"namespace X{i}=X{i-1};" for i in range(1, count)]
    source = "namespace A { void f(){} } " + " ".join(declarations) + f" void g(){{X{count-1}::f();}}"
    records, scopes, names = captured("cpp", source)
    expected = "A.f" if count == 16 else None
    assert resolve(records, scopes, names, "cpp", [f"X{count-1}", "f"]) == expected


def test_cpp_self_alias_refuses_cycle():
    source = "namespace X=X; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


def test_csharp_alias_rhs_does_not_recurse_into_peer_using():
    source = "using Y=A; using X=Y.C; namespace A { class C { public static void F(){} } } class T { void G(){X.F();} }"
    records, scopes, names = captured("csharp", source)
    assert resolve(records, scopes, names, "csharp", ["X", "F"]) is None


@pytest.mark.parametrize("declaration", [
    "global using X=A.C;", "using unsafe X=int*;", "using X=A.C<int>;",
])
def test_unsupported_csharp_alias_refuses_whole_map(declaration):
    source = declaration + " namespace A { class C { public static void F(){} } } class T { void G(){X.F();} }"
    records, scopes, names = captured("csharp", source)
    assert not any(scope["imports"].get("qualified_aliases") for scope in scopes.values())
    assert resolve(records, scopes, names, "csharp", ["X", "F"]) is None


def test_duplicate_alias_refuses_earlier_facts_atomically():
    source = "namespace A { void f(){} } namespace X=A; namespace X=A; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    assert not any(scope["imports"].get("qualified_aliases") for scope in scopes.values())
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


@pytest.mark.parametrize("count", [128, 129])
def test_alias_map_boundary_refuses_whole_oversized_map(count):
    source = "namespace A { void f(){} } " + " ".join(f"namespace X{i}=A;" for i in range(count)) + " void g(){X127::f();}"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X127", "f"]) == ("A.f" if count == 128 else None)


def test_value_binding_refuses_alias_head_refinement():
    source = "using X=A.C; namespace A { class C { public static void F(){} } } class T { void G(object X){X.F();} }"
    records, scopes, names = captured("csharp", source)
    assert resolve(records, scopes, names, "csharp", ["X", "F"]) is None


def test_call_before_alias_declaration_has_no_candidate():
    source = "namespace A { void f(){} } void g(){X::f();} namespace X=A;"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


def test_index_owns_copied_facts_and_rejects_malformed_serialized_maps():
    source = "namespace A { void f(){} } namespace X=A; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    index = build_alias_index(scopes, "cpp")
    site = records["call_regions"][0]
    damaged = deepcopy(scopes)
    for scope in damaged.values():
        for fact in scope["imports"].get("qualified_aliases", {}).values():
            fact["absolute"] = "false"
    assert build_alias_index(damaged, "cpp")._scopes != index._scopes
    assert resolve_qualified_alias(build_alias_index(damaged, "cpp"), ["X", "f"], scope_id=site["scope_id"],
                                   call_start=site["start_byte"], scope_names=names) is None
    assert resolve_qualified_alias(index, ["X", "f"], scope_id=site["scope_id"],
                                   call_start=site["start_byte"], scope_names=names) == "A.f"


def test_index_budgets_and_missing_parent_fail_closed():
    source = "namespace A { void f(){} } namespace X=A; void g(){X::f();}"
    records, scopes, names = captured("cpp", source)
    small = replace(QualifiedAliasLimits(), scopes=1)
    assert build_alias_index(scopes, "cpp", limits=small).losses == ("alias-index-scope-limit",)
    broken = deepcopy(scopes)
    broken[records["call_regions"][0]["scope_id"]]["parent_id"] = "missing"
    assert build_alias_index(broken, "cpp").losses == ("alias-index-missing-parent",)
    assert resolve(records, scopes, names, "cpp", ["X"]) is None


def test_cpp_alias_names_are_case_sensitive():
    source = "namespace A { void f(){} } namespace B { void f(){} } namespace X=A; namespace x=B; void g(){X::f(); x::f();}"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"], call=0) == "A.f"
    assert resolve(records, scopes, names, "cpp", ["x", "f"], call=1) == "B.f"


def test_cpp_duplicate_alias_in_reopening_has_no_winner():
    source = "namespace Target { void f(){} } namespace Outer { namespace X=Target; } namespace Outer { namespace X=Target; void g(){X::f();} }"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X", "f"]) is None


def test_cpp_alias_lookup_index_bounds_combined_reopened_namespace():
    source = "namespace Target { void f(){} } " + " ".join(
        f"namespace Outer {{ namespace X{i}=Target; }}" for i in range(129)
    ) + " namespace Outer { void g(){X0::f();} }"
    records, scopes, names = captured("cpp", source)
    assert resolve(records, scopes, names, "cpp", ["X0", "f"]) is None
