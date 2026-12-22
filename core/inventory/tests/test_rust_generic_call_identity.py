"""Direct Rust generic instantiation keeps named static callee identity."""
import pytest
from core.inventory.call_graph import INDIRECTION_REFLECT, extract_call_graph_rust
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


@pytest.mark.parametrize("declaration,expression,chain,target", [
    ("use dep::run;", "run::<u32>()", ["run"], "dep.run"),
    ("use dep::run as callback;", "callback::<u32>()", ["callback"], "dep.run"),
    ("use dep;", "dep::run::<u32>()", ["dep", "run"], "dep.run"),
    ("use dep::sub as alias;", "alias::run::<u32>()", ["alias", "run"], "dep.sub.run"),
    ("use dep::Factory;", "Factory::build::<u32>()", ["Factory", "build"], "dep.Factory.build"),
    ("use dep::run;", "run::<u32, u64>()", ["run"], "dep.run"),
    ("use dep::run;", "run::<3>()", ["run"], "dep.run"),
    ("use dep;", "dep /* middle */ :: run::<u32>()", ["dep", "run"], "dep.run"),
    ("use dep;", "dep::run()", ["dep", "run"], "dep.run"),
])
def test_generic_call_preserves_named_callee_and_exact_source_site(declaration, expression, chain, target):
    graph, inv = _inventory(declaration, expression)
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [(chain, "caller", 2)]
    assert graph.indirection == set()
    result = reach.function_called(inv, target)
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((PATH, 2),)
    caller = reach.InternalFunction(PATH, "caller", 2)
    external = reach.ExternalFunction(target)
    assert reach.callers_of(inv, external).definitive == (caller,)
    assert reach.callees_of(inv, caller).definitive == (external,)
    assert reach.call_lines_of(inv, caller, external) == (2,)
    assert reach.function_called(inv, target.rsplit(".", 1)[0] + ".unrelated").verdict is reach.Verdict.NOT_CALLED


def test_generic_function_value_reference_is_not_a_call_to_that_function():
    graph, inv = _inventory("use dep::run;", "register(run::<u32>)")
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [(["register"], "caller", 2)]
    assert reach.function_called(inv, "dep.run").verdict is reach.Verdict.NOT_CALLED


def test_generic_call_keeps_argument_expression_call_observation():
    graph, inv = _inventory("use dep::run;", "run::<u32>(argument())")
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [(["run"], "caller", 2), (["argument"], "caller", 2)]
    assert reach.function_called(inv, "dep.run").verdict is reach.Verdict.CALLED


@pytest.mark.parametrize("expression", ["::dep::run::<u32>()", "<Widget as Trait>::run::<u32>()", "receiver.run::<u32>()"])
def test_unsupported_generic_context_does_not_invent_plain_function_identity(expression):
    graph, _ = _inventory("use dep::run;", expression)
    assert graph.calls == []
    assert graph.indirection == set()
    # These contexts lack the bounded reference proof; no absence/clean verdict.


def test_field_turbofish_reflection_masking_stays_original_and_unqualified():
    source = "fn caller(receiver: &dyn Any) { receiver.downcast_ref::<Widget>(); }\n"
    graph = extract_call_graph_rust(source)
    assert graph.calls == []
    assert INDIRECTION_REFLECT in graph.indirection


def test_direct_transmute_turbofish_keeps_original_reflection_flag():
    graph, inv = _inventory("use std::mem::transmute;", "transmute::<usize, usize>(value)")
    assert [(call.chain, call.caller, call.line) for call in graph.calls] == [(["transmute"], "caller", 2)]
    assert INDIRECTION_REFLECT in graph.indirection
    assert reach.function_called(inv, "std.mem.transmute").verdict is reach.Verdict.CALLED
