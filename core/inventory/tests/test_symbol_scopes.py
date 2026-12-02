"""Lexical source records use real parser nodes and exact physical spans."""
from __future__ import annotations

import hashlib

import pytest

from core.inventory.symbols import analyse_symbols


def _analyse(language: str, source: str) -> dict:
    ts = pytest.importorskip("tree_sitter")
    module = pytest.importorskip("tree_sitter_" + ("c_sharp" if language == "csharp" else language))
    grammar = module.language_php if language == "php" else module.language
    tree = ts.Parser(ts.Language(grammar())).parse(source.encode())
    return analyse_symbols(source, language, tree)


@pytest.mark.parametrize(("language", "source"), [
    pytest.param("cpp", "namespace A { void f() {} } namespace B { void f() {} }", id="cpp"),
    pytest.param("csharp", "namespace A { class C { void F() {} } } namespace B { class C { void F() {} } }", id="csharp"),
    pytest.param("php", "<?php namespace A { function f(){} } namespace B { function f(){} }", id="php"),
    pytest.param("ruby", "module A; def f; end; end; module B; def f; end; end", id="ruby"),
])
def test_sibling_namespace_definitions_have_physical_identity(language, source):
    actual = _analyse(language, source)
    functions = [d for d in actual["definitions"] if d["kind"] == "function"]
    assert len(functions) == 2
    assert functions[0]["id"] != functions[1]["id"]
    assert functions[0]["line_start"] == functions[1]["line_start"] == 1
    assert functions[0]["qualified_name"].startswith("A.")
    assert functions[1]["qualified_name"].startswith("B.")
    assert all(d["lookup_complete"] for d in functions)
    assert _analyse(language, source) == actual
    assert actual["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()


def test_php_semicolon_namespace_region_ends_before_next_namespace():
    source = "<?php namespace A; function f(){} namespace B; function f(){}"
    actual = _analyse("php", source)
    definitions = actual["definitions"]
    assert [d["qualified_name"] for d in definitions] == ["A.f", "B.f"]
    scopes = {s["id"]: s for s in actual["scopes"]}
    assert scopes[definitions[0]["scope_id"]]["end_byte"] == source.index("namespace B")


def test_csharp_file_scoped_namespace_applies_to_sibling_class():
    actual = _analyse("csharp", "namespace A.B; class C { void F() {} }")
    assert [d["qualified_name"] for d in actual["definitions"]] == ["A.B.C", "A.B.C.F"]


def test_cpp_reopened_namespace_keeps_distinct_declaration_ids():
    actual = _analyse("cpp", "namespace A { void f() {} } namespace A { void f() {} }")
    functions = actual["definitions"]
    assert [d["qualified_name"] for d in functions] == ["A.f", "A.f"]
    assert len({d["id"] for d in functions}) == 2
    assert len({d["scope_id"] for d in functions}) == 2


def test_cpp_anonymous_namespace_is_file_local_and_not_global_name():
    actual = _analyse("cpp", "namespace { void f() {} } void g() {}")
    first, second = actual["definitions"]
    assert first["linkage"] == "internal"
    assert first["qualified_name"].startswith("<anonymous>.")
    assert second["qualified_name"] == "g"


def test_import_uncertainty_stays_in_its_namespace():
    actual = _analyse("cpp", "namespace A { using namespace X; void f() {} } namespace B { void f() {} }")
    first, second = actual["definitions"]
    assert first["lookup_complete"] is False
    assert second["lookup_complete"] is True


def test_call_region_contains_actual_caller_and_excludes_module_call():
    source = "<?php function f(){ g(); } h();"
    actual = _analyse("php", source)
    function, = actual["definitions"]
    inside, outside = actual["call_regions"]
    assert inside["caller_definition_id"] == function["id"]
    assert source.encode()[inside["start_byte"]:inside["end_byte"]] == b"g()"
    assert outside["caller_definition_id"] is None
    assert outside["start_byte"] > function["end_byte"]


def test_ruby_qualified_reopening_preserves_name_but_refuses_lexical_equivalence():
    actual = _analyse("ruby", "module A; class C; def f; end; end; end; class A::C; def g; end; end")
    methods = [d for d in actual["definitions"] if d["kind"] == "function"]
    assert [d["qualified_name"] for d in methods] == ["A.C.f", "A.C.g"]
    assert methods[0]["lookup_complete"] is True
    assert methods[1]["lookup_complete"] is False


def test_parse_error_retains_records_without_complete_lookup():
    actual = _analyse("cpp", "namespace A { void f() {}")
    assert actual["scopes"][0]["lookup_complete"] is False
    assert not any(d["lookup_complete"] for d in actual["definitions"])


def test_foreign_tree_cannot_mint_identity_for_different_source():
    ts = pytest.importorskip("tree_sitter")
    module = pytest.importorskip("tree_sitter_cpp")
    tree = ts.Parser(ts.Language(module.language())).parse(b"void f() {}")
    actual = analyse_symbols("void g() {}", "cpp", tree)
    assert actual["definitions"] == []
    assert actual["scopes"][0]["lookup_complete"] is False


def test_cpp_argument_dependent_lookup_is_not_complete():
    actual = _analyse("cpp", "void f() {} void g() { f(value); }")
    call, = actual["call_regions"]
    assert call["lookup_complete"] is False
    assert actual["lookup_complete"] is False


def test_cpp_zero_argument_lexical_call_remains_complete():
    actual = _analyse("cpp", "namespace A { void f() {} void g() { f(); } }")
    call, = actual["call_regions"]
    assert call["lookup_complete"] is True
    assert actual["lookup_complete"] is True


def test_cpp_template_declaration_cannot_establish_unique_lookup():
    actual = _analyse("cpp", "template<class T> void f() { g(); }")
    definition, = actual["definitions"]
    call, = actual["call_regions"]
    assert definition["lookup_complete"] is False
    assert call["lookup_complete"] is False


def test_ruby_calls_preserve_identity_without_assuming_runtime_receiver():
    actual = _analyse("ruby", "class C; def f; self.g(); end; def g; end; end")
    call, = actual["call_regions"]
    assert call["caller_definition_id"] in {d["id"] for d in actual["definitions"]}
    assert call["lookup_complete"] is False
    assert actual["lookup_complete"] is False


def test_csharp_grammar_language_alias_uses_same_identity():
    ts = pytest.importorskip("tree_sitter")
    module = pytest.importorskip("tree_sitter_c_sharp")
    source = "namespace A; class C { void F() {} }"
    tree = ts.Parser(ts.Language(module.language())).parse(source.encode())
    assert analyse_symbols(source, "c_sharp", tree) == analyse_symbols(source, "csharp", tree)


def test_cpp_out_of_line_qualified_method_keeps_lexical_prefix():
    actual = _analyse("cpp", "namespace A { void C::f() {} }")
    definition, = actual["definitions"]
    assert definition["name"] == "f"
    assert definition["qualified_name"] == "A.C.f"


def test_deep_syntax_retains_explicit_loss_and_cannot_establish_absence():
    source = "void f(){" + "{" * 140 + "f();" + "}" * 140 + "}"
    result = _analyse("cpp", source)
    assert result["lookup_complete"] is False
    assert result["excluded_regions"]
    assert {r["reason"] for r in result["excluded_regions"]} == {"syntax_depth_limit"}
    assert result["definitions"][0]["name"] == "f"


def test_cpp_using_uncertainty_survives_namespace_reopening():
    result = _analyse("cpp", "namespace A { using namespace X; } namespace A { void f(){} void g(){ f(); } }")
    assert not any(d["lookup_complete"] for d in result["definitions"])
    assert result["call_regions"][0]["lookup_complete"] is False


def test_same_bytes_wrong_grammar_cannot_issue_cpp_physical_definitions():
    ts = pytest.importorskip("tree_sitter")
    grammar = pytest.importorskip("tree_sitter_python")
    source = "def Caller():\n    return leaf()\n"
    tree = ts.Parser(ts.Language(grammar.language())).parse(source.encode())
    assert not tree.root_node.has_error
    assert tree.root_node.text == source.encode()
    # This real Python node kind/name also occurs in the C++ symbol walker.
    assert tree.root_node.named_children[0].type == "function_definition"
    assert tree.root_node.named_children[0].child_by_field_name("name").text == b"Caller"
    actual = analyse_symbols(source, "cpp", tree)
    assert actual["definitions"] == [] and actual["call_regions"] == []
    assert actual["lookup_complete"] is False
    root, = actual["scopes"]
    assert root["identity_complete"] is False and root["lookup_complete"] is False


def test_wrong_tree_and_changed_cached_parser_cannot_rebaseline_cpp_identity():
    ts = pytest.importorskip("tree_sitter")
    grammar = pytest.importorskip("tree_sitter_python")
    pytest.importorskip("tree_sitter_cpp")
    from core.inventory.extractors import _ts_parser_for

    source = "def Caller():\n    return leaf()\n"
    tree = ts.Parser(ts.Language(grammar.language())).parse(source.encode())
    assert not tree.root_node.has_error and tree.root_node.text == source.encode()
    cached = _ts_parser_for("cpp")
    assert cached is not None
    # The maintained cache returns BoundedParser. Mutate the actual enclosed
    # tree-sitter Parser; setting a forwarding proxy attribute is not a fault.
    parser = cached._parser
    assert type(parser) is ts.Parser
    original_language = parser.language
    assert original_language != tree.language
    try:
        parser.language = tree.language
        assert cached.language == tree.language
        actual = analyse_symbols(source, "cpp", tree)
        assert actual["definitions"] == [] and actual["call_regions"] == []
        assert actual["lookup_complete"] is False
        root, = actual["scopes"]
        assert root["identity_complete"] is False and root["lookup_complete"] is False
    finally:
        parser.language = original_language
    assert cached.language == original_language
    healthy_source = "namespace Owned { void Caller() {} }"
    healthy_tree = parser.parse(healthy_source.encode())
    assert not healthy_tree.root_node.has_error
    healthy = analyse_symbols(healthy_source, "cpp", healthy_tree)
    definition, = healthy["definitions"]
    assert definition["qualified_name"] == "Owned.Caller"
    assert definition["identity_complete"] and definition["lookup_complete"]


def test_node_text_preserves_real_parser_source_instead_of_report_sanitising():
    from core.inventory import symbols

    ts = pytest.importorskip("tree_sitter")
    grammar = pytest.importorskip("tree_sitter_cpp")
    source = "// parser payload: \x1b[31m <tag> café\nvoid f() {}\n"
    tree = ts.Parser(ts.Language(grammar.language())).parse(source.encode())
    assert symbols._node_text(tree.root_node) == source
