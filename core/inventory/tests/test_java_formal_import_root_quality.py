"""A Java formal value name cannot prove an identically spelled type import."""
import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import extract_items
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

PATH = "Sample.java"


@pytest.fixture(autouse=True)
def _indexes():
    with isolated_reachability_caches():
        yield


def _inventory(members):
    source = ("import library.Runtime;\nclass Sample {\n" + members +
              "\n}\nclass Custom { void run() {} }\n")
    tree = producer._ts_tree(source, "tree_sitter_java", "Java", None)
    assert tree is not None, "authentic retained Java grammar required"
    assert not tree.root_node.has_error
    graph = producer.extract_call_graph_java(source, _tree=tree)
    items = [item.to_dict() for item in extract_items(PATH, "java", source)]
    assert any(item["name"] == "caller" for item in items)
    return source, graph, {"files": [{"path": PATH, "language": "java", "items": items,
                                     "call_graph": graph.to_dict()}]}


def _caller(items, name="caller"):
    row, = [item for item in items if item.get("kind") == "function" and item["name"] == name]
    return reach.InternalFunction(PATH, name, row["line_start"])


@pytest.mark.parametrize("body", [
    "void caller(Custom Runtime) { Runtime.run(); }",
    "void caller(final Custom Runtime) { Runtime.run(); }",
    "void caller(Custom Runtime) { Runnable lazy=()->Runtime.run(); }",
    "void caller(Custom Runtime) { if(true) { Runtime.run(); } }",
])
def test_formal_shadow_never_proves_imported_type_target_across_original_apis(body):
    source, graph, inv = _inventory(body)
    call, = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert call.caller == "caller" and call.line == 3
    assert call.receiver_unbound is True
    assert call.receiver_type == "Custom"  # Existing declared-type hint retained, not new exact dispatch.
    assert "Runtime.run()" in source.splitlines()[call.line - 1]
    target = reach.ExternalFunction("library.Runtime.run")
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    caller = _caller(inv["files"][0]["items"])
    assert caller not in reach.callers_of(inv, target).definitive
    assert caller in reach.callers_of(inv, target).uncertain
    assert target not in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == ()
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


def test_unshadowed_sibling_still_proves_the_real_import_call():
    _, graph, inv = _inventory("void caller(Custom Runtime) { Runtime.run(); }\nvoid sibling() { Runtime.run(); }")
    calls = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert [(site.caller, site.receiver_unbound, site.line) for site in calls] == [
        ("caller", True, 3), ("sibling", False, 4)]
    target = reach.ExternalFunction("library.Runtime.run")
    sibling = _caller(inv["files"][0]["items"], "sibling")
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.CALLED and result.evidence == ((PATH, 4),)
    assert reach.callers_of(inv, target).definitive == (sibling,)
    assert target in reach.callees_of(inv, sibling).definitive
    assert reach.call_lines_of(inv, sibling, target) == (4,)


def test_constructor_formal_is_negative_without_leaking_to_later_method():
    _, graph, inv = _inventory("Sample(Custom Runtime) { Runtime.run(); }\nvoid caller() { Runtime.run(); }")
    calls = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert [(site.caller, site.receiver_unbound) for site in calls] == [("Sample", True), ("caller", False)]
    assert reach.function_called(inv, "library.Runtime.run").evidence == ((PATH, 4),)


def test_captured_outer_formal_does_not_become_a_type_import_in_local_class():
    _, graph, inv = _inventory("void caller(Custom Runtime) { class Local { void inner() { Runtime.run(); } } }")
    call, = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert call.caller == "inner" and call.receiver_unbound is True
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.UNCERTAIN


def test_unrelated_formal_retains_import_and_typed_receiver_evidence():
    _, graph, inv = _inventory("void caller(Custom value) { value.run(); Runtime.run(); }")
    value, imported = graph.calls
    assert value.chain == ["value", "run"] and value.receiver_type == "Custom"
    assert value.receiver_unbound is False
    assert imported.chain == ["Runtime", "run"] and imported.receiver_unbound is False
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.CALLED


def test_reassignment_of_formal_cannot_restore_an_import_binding():
    _, graph, inv = _inventory("void caller(Custom Runtime) { Runtime=new Custom(); Runtime.run(); }")
    call, = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert call.receiver_unbound is True and call.receiver_type == "Custom"
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.UNCERTAIN


def test_reference_and_literal_text_are_not_new_calls():
    _, graph, inv = _inventory('void caller(Custom Runtime) { String text="Runtime.run()"; java.util.function.Supplier<Custom> lazy=()->Runtime; }')
    assert graph.calls == []
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.NOT_CALLED


def test_parameter_row_overcap_is_unknown_not_unshadowed_import_proof():
    params = ", ".join("Custom p" + str(index) for index in range(2001))
    _, graph, inv = _inventory("void caller(" + params + ") { Runtime.run(); }")
    call, = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert call.receiver_unbound is True
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.UNCERTAIN
    # Syntactically complete source-channel cap test, not a JVM arity-validity claim.



def _explicit_inventory(source):
    tree = producer._ts_tree(source, "tree_sitter_java", "Java", None)
    assert tree is not None, "authentic retained Java grammar required; unavailable not a pass"
    graph = producer.extract_call_graph_java(source, _tree=tree)
    items = [item.to_dict() for item in extract_items(PATH, "java", source)]
    assert any(item["name"] == "caller" for item in items)
    inventory = {"files": [{"path": PATH, "language": "java", "items": items,
                            "call_graph": graph.to_dict()}]}
    return tree, graph, inventory


def test_bare_static_method_import_is_not_shadowed_by_a_formal_value_name():
    source = ("import static library.Runtime.run;\nclass Sample {\n"
              "void caller(Custom run) { run(); }\n}\nclass Custom {}\n")
    tree, graph, inv = _explicit_inventory(source)
    assert not tree.root_node.has_error
    call, = graph.calls
    assert call.chain == ["run"] and call.receiver_unbound is False
    assert call.caller == "caller" and call.line == 3
    target = reach.ExternalFunction("library.Runtime.run")
    caller = _caller(inv["files"][0]["items"])
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.CALLED and result.evidence == ((PATH, 3),)
    assert reach.callers_of(inv, target).definitive == (caller,)
    assert target in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == (3,)


@pytest.mark.parametrize("formal", [r"Runtim\u0065", r"\u0052untime"])
def test_rawescaped_formal_cannot_prove_the_canonical_type_import(formal):
    source = ("import library.Runtime;\nclass Sample {\n"
              "void caller(Custom " + formal + ") { Runtime.run(); }\n}\n"
              "class Custom { void run() {} }\n")
    tree, graph, inv = _explicit_inventory(source)
    # This is valid Java after Unicode preprocessing. The retained raw grammar
    # may reject that lexical shape: its raw tree is not preprocessing proof.
    # Either explicit uncertainty or producer refusal is required, never a
    # clean/exact imported edge. No skip/unsupported-as-passing capability claim.
    observations = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert all(site.receiver_unbound is True for site in observations)
    target = reach.ExternalFunction("library.Runtime.run")
    caller = _caller(inv["files"][0]["items"])
    assert reach.function_called(inv, target.qualified_name).verdict is not reach.Verdict.CALLED
    assert caller not in reach.callers_of(inv, target).definitive
    assert target not in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == ()
    if not tree.root_node.has_error:
        assert observations and reach.function_called(inv, target.qualified_name).verdict is reach.Verdict.UNCERTAIN
    # A raw-grammar error branch is a refusal/negative control only, not a
    # validated Java source-binding capability or an absence conclusion.


def test_active_formal_frame_overcap_declines_import_proof_without_fake_flags():
    body = "Runtime.run();"
    for number in reversed(range(65)):
        body = "class Local" + str(number) + " { void inner" + str(number) + "() { " + body + " } }"
    _, graph, inv = _inventory("void caller() { " + body + " }")
    call, = [site for site in graph.calls if site.chain == ["Runtime", "run"]]
    assert call.receiver_unbound is True
    assert reach.function_called(inv, "library.Runtime.run").verdict is reach.Verdict.UNCERTAIN
    # Cap refusal is not an extra source fix or runtime callability claim.
