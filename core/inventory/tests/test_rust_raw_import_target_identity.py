"""Rust raw import target names retain semantic export identity, not r# syntax."""
import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import extract_items
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

PATH = "sample.rs"


@pytest.fixture(autouse=True)
def _indexes():
    with isolated_reachability_caches():
        yield


def _inventory(declaration, expression):
    source = declaration + "\nfn caller() { " + expression + "; }\n"
    tree = producer._ts_tree(source, "tree_sitter_rust", "Rust", None)
    assert tree is not None, "authentic retained Rust grammar required"
    assert not tree.root_node.has_error
    graph = producer.extract_call_graph_rust(source, _tree=tree)
    items = [item.to_dict() for item in extract_items(PATH, "rust", source)]
    assert any(item["name"] == "caller" and item["line_start"] == 2 for item in items)
    return source, graph, {"files": [{"path": PATH, "language": "rust", "items": items,
                                     "call_graph": graph.to_dict()}]}


@pytest.mark.parametrize("declaration,expression,bound,chain,target", [
    ("use library::r#type as callback;", "callback()", "callback", ["callback"], "library.type"),
    ("use library::r#type;", "r#type()", "r#type", ["r#type"], "library.type"),
    ("use library::work as r#callback;", "r#callback()", "r#callback", ["r#callback"], "library.work"),
    ("use r#library::r#type as callback;", "callback()", "callback", ["callback"], "library.type"),
    ("use library::{r#type as callback};", "callback()", "callback", ["callback"], "library.type"),
    ("use library::{r#type};", "r#type()", "r#type", ["r#type"], "library.type"),
    ("use r#library::{r#module::{r#type as callback}};", "callback()", "callback", ["callback"], "library.module.type"),
    ("use library::r#type as callback;", "callback::<u32>()", "callback", ["callback"], "library.type"),
    ("use library::work as callback;", "callback()", "callback", ["callback"], "library.work"),
])
def test_original_import_and_four_query_apis_keep_raw_binding_but_semantic_target(
        declaration, expression, bound, chain, target):
    source, graph, inv = _inventory(declaration, expression)
    assert graph.imports == {bound: target}
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [(chain, "caller", 2)]
    assert expression in source.splitlines()[1]
    result = reach.function_called(inv, target)
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((PATH, 2),)
    caller = reach.InternalFunction(PATH, "caller", 2)
    external = reach.ExternalFunction(target)
    assert reach.callers_of(inv, external).definitive == (caller,)
    assert reach.callees_of(inv, caller).definitive == (external,)
    assert reach.call_lines_of(inv, caller, external) == (2,)
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    assert reach.function_called(inv, target.rsplit(".", 1)[0] + ".unrelated").verdict is reach.Verdict.NOT_CALLED


def test_imported_raw_identifier_reference_is_not_a_call():
    _, graph, inv = _inventory("use library::r#type as callback;", "register(callback)")
    assert graph.imports == {"callback": "library.type"}
    assert [site.chain for site in graph.calls] == [["register"]]
    assert reach.function_called(inv, "library.type").verdict is reach.Verdict.NOT_CALLED


def test_source_local_raw_definition_and_signature_contract_are_unchanged():
    source = "pub fn r#type() {}\nfn caller() { r#type(); }\n"
    tree = producer._ts_tree(source, "tree_sitter_rust", "Rust", None)
    assert tree is not None and not tree.root_node.has_error
    graph = producer.extract_call_graph_rust(source, _tree=tree)
    items = [item.to_dict() for item in extract_items(PATH, "rust", source)]
    assert any(item["name"] == "r#type" and "r#type" in item["signature"] for item in items)
    assert graph.imports == {}
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [(["r#type"], "caller", 2)]


def test_group_sibling_plain_import_and_real_wildcard_remain_distinct():
    _, graph, inv = _inventory("use library::{r#type as callback, safe};", "safe()")
    assert graph.imports == {"callback": "library.type", "safe": "library.safe"}
    assert reach.function_called(inv, "library.safe").verdict is reach.Verdict.CALLED
    assert reach.function_called(inv, "library.type").verdict is reach.Verdict.NOT_CALLED
    _, wildcard, _ = _inventory("use library::*;", "unknown()")
    assert producer.INDIRECTION_WILDCARD_IMPORT in wildcard.indirection


@pytest.mark.parametrize("expression", ["::library::r#type::<u32>()", "receiver.r#type::<u32>()"])
def test_unsupported_generic_contexts_keep_original_refusal(expression):
    _, graph, _ = _inventory("use library::r#type as callback;", expression)
    assert graph.calls == []
    # Unsupported reference proof does not authorize an absence/clean verdict.


@pytest.mark.parametrize("prefix", ["crate", "self", "super", "::library"])
def test_context_dependent_or_absolute_group_prefix_remains_unknown(prefix):
    _, graph, _ = _inventory("use " + prefix + "::{r#type as callback};", "callback()")
    assert graph.imports == {}
    assert [(site.chain, site.caller, site.line) for site in graph.calls] == [(["callback"], "caller", 2)]
    assert graph.indirection == set()
    # No unknown-as-clean query; module/root identity is still unsupported.


@pytest.mark.parametrize("prefix,legacy", [
    ("::library", "library.library.r#type"),
    ("crate", "r#type"), ("self", "r#type"), ("super", "r#type"),
])
@pytest.mark.parametrize("aliased", [False, True])
def test_unsupported_direct_root_keeps_legacy_raw_target_without_canonical_upgrade(prefix, legacy, aliased):
    alias = " as callback" if aliased else ""
    expression = "callback()" if aliased else "r#type()"
    _, graph, _ = _inventory("use " + prefix + "::r#type" + alias + ";", expression)
    key = "callback" if aliased else "r#type"
    assert graph.imports == {key: legacy}
    assert "r#" in graph.imports[key]
    # This preserves the old raw observation, not module/root resolution or
    # an absence/clean verdict. Never canonicalize the unproved duplicated path.
