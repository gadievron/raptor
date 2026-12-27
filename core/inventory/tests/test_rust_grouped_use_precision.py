"""Complete grouped Rust use paths retain original static call identities."""
import pytest
from core.inventory.call_graph import (
    FileCallGraph, INDIRECTION_REFLECT, INDIRECTION_WILDCARD_IMPORT,
    extract_call_graph_rust,
)
from core.inventory.extractors import extract_items
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

pytest.importorskip("tree_sitter_rust")
PATH = "sample.rs"


@pytest.fixture(autouse=True)
def _owned_indexes():
    with isolated_reachability_caches():
        yield


def _inventory(declaration, expression):
    source = declaration + "\nfn caller() { " + expression + "; }\n"
    graph = extract_call_graph_rust(source)
    items = [item.to_dict() for item in extract_items(PATH, "rust", source)]
    assert any(item["name"] == "caller" and item["line_start"] == 2 for item in items)
    return graph, {"files": [{"path": PATH, "language": "rust", "items": items, "call_graph": graph.to_dict()}]}


@pytest.mark.parametrize("declaration,bound,target", [
    ("use dep::run;", "run", "dep.run"),
    ("use dep::{run};", "run", "dep.run"),
    ("use dep::{sub::{run}};", "run", "dep.sub.run"),
    ("use {dep::run};", "run", "dep.run"),
    ("use {dep::{sub::{run}}};", "run", "dep.sub.run"),
    ("use dep::{sub::{run as callback}};", "callback", "dep.sub.run"),
    ("use dep::{sub::{deep::run}};", "run", "dep.sub.deep.run"),
    ("use {dep::run as callback};", "callback", "dep.run"),
    ("use dep::{sub::{deeper::{run}}};", "run", "dep.sub.deeper.run"),
])
def test_grouping_preserves_original_import_and_call_target(declaration, bound, target):
    graph, inv = _inventory(declaration, bound + "()")
    assert graph.imports == {bound: target}
    assert graph.indirection == set()
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [([bound], "caller", 2)]
    result = reach.function_called(inv, target)
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((PATH, 2),)
    caller = reach.InternalFunction(PATH, "caller", 2)
    external = reach.ExternalFunction(target)
    assert reach.callers_of(inv, external).definitive == (caller,)
    assert reach.callees_of(inv, caller).definitive == (external,)
    assert reach.call_lines_of(inv, caller, external) == (2,)
    assert reach.function_called(inv, target.rsplit(".", 1)[0] + ".unrelated").verdict is reach.Verdict.NOT_CALLED
    restored = FileCallGraph.from_dict(graph.to_dict())
    assert restored.imports == graph.imports
    assert [(call.chain, call.caller, call.line) for call in restored.calls] == [([bound], "caller", 2)]


@pytest.mark.parametrize("declaration", [
    "use dep::{left::{run as left}, right::{run as right}};",
    "use {dep::{left::{run as left}}, dep::{right::{run as right}}};",
])
def test_sibling_group_prefixes_do_not_leak_into_each_other(declaration):
    graph, inv = _inventory(declaration, "left(); right()")
    assert graph.imports == {"left": "dep.left.run", "right": "dep.right.run"}
    assert list(graph.imports) == ["left", "right"]
    caller = reach.InternalFunction(PATH, "caller", 2)
    assert set(reach.callees_of(inv, caller).definitive) == {
        reach.ExternalFunction("dep.left.run"), reach.ExternalFunction("dep.right.run"),
    }
    for target in ("dep.left.run", "dep.right.run"):
        assert reach.function_called(inv, target).verdict is reach.Verdict.CALLED
        assert reach.call_lines_of(inv, caller, reach.ExternalFunction(target)) == (2,)
    assert reach.function_called(inv, "dep.left.right.run").verdict is reach.Verdict.NOT_CALLED


@pytest.mark.parametrize("declaration", ["use dep::{sub::{*}};", "use {dep::*};"])
def test_only_real_group_wildcard_syntax_produces_wildcard_uncertainty(declaration):
    graph, inv = _inventory(declaration, "run()")
    assert graph.imports == {}
    assert INDIRECTION_WILDCARD_IMPORT in graph.indirection
    assert INDIRECTION_REFLECT not in graph.indirection
    assert [(call.chain, call.caller) for call in graph.calls] == [(["run"], "caller")]
    assert reach.function_called(inv, "dep.sub.run").verdict is reach.Verdict.UNCERTAIN


@pytest.mark.parametrize("declaration,unused_target", [
    ("use dep::{sub::{run}, other::unused};", "dep.other.unused"),
    ("use {dep::{sub::{run}}, other::unused};", "other.unused"),
])
def test_unrelated_group_member_does_not_change_bound_target(declaration, unused_target):
    graph, inv = _inventory(declaration, "run()")
    assert graph.imports == {"run": "dep.sub.run", "unused": unused_target}
    assert graph.indirection == set()
    assert reach.function_called(inv, "dep.sub.run").verdict is reach.Verdict.CALLED
    assert reach.function_called(inv, "dep.run").verdict is reach.Verdict.NOT_CALLED
    assert reach.function_called(inv, unused_target).verdict is reach.Verdict.NOT_CALLED


def test_module_context_keyword_does_not_invent_absolute_group_binding():
    graph, _ = _inventory("use crate::{sub::{run}};", "run()")
    assert "run" not in graph.imports
    assert graph.indirection == set()
    assert [(call.chain, call.caller) for call in graph.calls] == [(["run"], "caller")]
    # Module-context resolution remains unsupported; no NOT_CALLED/clean claim.



@pytest.mark.parametrize("declaration,bound,target,call_line", [
    ("use dep::{sub /* middle */ :: run};", "run", "dep.sub.run", 2),
    ("use dep::{sub /* middle */ :: run as callback};", "callback", "dep.sub.run", 2),
    ("use dep::{sub::{deep /* middle */ :: run}};", "run", "dep.sub.deep.run", 2),
    ("use dep::{sub /* middle */ :: deeper::{run}};", "run", "dep.sub.deeper.run", 2),
    ("use dep::{sub // middle\n :: run};", "run", "dep.sub.run", 3),
    ("use dep::{sub::{deep // middle\n :: run}};", "run", "dep.sub.deep.run", 3),
])
def test_original_comment_extras_preserve_scoped_group_identity(declaration, bound, target, call_line):
    source = declaration + "\nfn caller() { " + bound + "(); }\n"
    graph = extract_call_graph_rust(source)
    items = [item.to_dict() for item in extract_items(PATH, "rust", source)]
    assert any(item["name"] == "caller" and item["line_start"] == call_line for item in items)
    assert graph.imports == {bound: target}
    assert graph.indirection == set()
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [([bound], "caller", call_line)]
    inv = {"files": [{"path": PATH, "language": "rust", "items": items, "call_graph": graph.to_dict()}]}
    result = reach.function_called(inv, target)
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((PATH, call_line),)
    caller = reach.InternalFunction(PATH, "caller", call_line)
    external = reach.ExternalFunction(target)
    assert reach.callers_of(inv, external).definitive == (caller,)
    assert reach.callees_of(inv, caller).definitive == (external,)
    assert reach.call_lines_of(inv, caller, external) == (call_line,)



@pytest.mark.parametrize("declaration,bound,call_line", [
    ("use {::dep::run};", "run", 2),
    ("use {::dep::run as callback};", "callback", 2),
    ("use {::dep /* middle */ :: run};", "run", 2),
    ("use {::dep // middle\n :: run};", "run", 3),
    ("use {::dep::{run}};", "run", 2),
    ("use dep::{::other::run};", "run", 2),
])
def test_absolute_or_unary_group_route_never_invents_duplicated_prefix(declaration, bound, call_line):
    source = declaration + "\nfn caller() { " + bound + "(); }\n"
    graph = extract_call_graph_rust(source)
    items = [item.to_dict() for item in extract_items(PATH, "rust", source)]
    assert any(item["name"] == "caller" and item["line_start"] == call_line for item in items)
    assert bound not in graph.imports
    assert graph.indirection == set()
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [([bound], "caller", call_line)]
    # Absolute/module-context binding is deliberately unqualified here;
    # no NOT_CALLED, clean verdict, or invented exact fallback is asserted.


def test_refused_absolute_member_does_not_poison_supported_sibling_binding():
    graph, inv = _inventory("use {::dep::run, good::safe};", "run(); safe()")
    assert graph.imports == {"safe": "good.safe"}
    assert graph.indirection == set()
    assert [(call.chain, call.caller) for call in graph.calls] == [(["run"], "caller"), (["safe"], "caller")]
    result = reach.function_called(inv, "good.safe")
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((PATH, 2),)
    caller = reach.InternalFunction(PATH, "caller", 2)
    assert reach.callers_of(inv, reach.ExternalFunction("good.safe")).definitive == (caller,)
    assert reach.call_lines_of(inv, caller, reach.ExternalFunction("good.safe")) == (2,)
