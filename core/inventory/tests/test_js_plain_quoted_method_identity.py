"""Source-owned literal method names; target JavaScript is never executed."""
import hashlib
import os
from pathlib import Path
import pytest
import core.inventory.call_graph as graph_module
import core.inventory.extractors as extractor_module
from core.inventory.extractors import TreeSitterExtractor, extract_items
from core.inventory.call_graph import extract_call_graph_javascript, FileCallGraph
from core.analysis.reachability import function_called, Verdict
from core.testing.reachability_state import isolated_reachability_caches

@pytest.fixture(autouse=True)
def origin():
    root = Path(__file__).resolve().parents[3]
    modules = ((graph_module, "core/inventory/call_graph.py"), (extractor_module, "core/inventory/extractors.py"))
    pins = [os.getenv(key) for key in ("ANALYSIS_QUOTED_ROOT", "ANALYSIS_QUOTED_GRAPH_SHA", "ANALYSIS_QUOTED_EXTRACTOR_SHA")]
    for module, relative in modules:
        assert Path(module.__file__).resolve() == root / relative
    if any(value is not None for value in pins):
        assert all(value is not None for value in pins)
        assert Path(pins[0]).resolve() == root
        for (module, _), expected in zip(modules, pins[1:]):
            assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == expected
    with isolated_reachability_caches():
        yield

def observe(source):
    cache = {}
    factory = extract_items("src/app.js", "javascript", source, _tree_cache=cache)
    direct = TreeSitterExtractor("javascript").extract("src/app.js", source)
    graph = extract_call_graph_javascript(source)
    encoded = graph.to_dict()
    inventory = {"files": [{"path": "src/app.js", "language": "javascript", "items": [item.to_dict() for item in factory], "call_graph": encoded}]}
    called = function_called(inventory, "src.app.C.run")
    restored = FileCallGraph.from_dict(encoded)
    root = cache["tree"].root_node
    cls = next(node for node in root.named_children if node.type == "class_declaration")
    body = cls.child_by_field_name("body")
    method = next(node for node in body.named_children if node.type == "method_definition")
    return root, method, factory, direct, graph, called, restored

def test_quoted_target_is_a_real_declared_method():
    source = 'class C {\n "run"() { return 1; }\n caller(){ this.run(); }\n}\n'
    root, method, factory, direct, graph, called, restored = observe(source)
    name = method.child_by_field_name("name")
    assert not root.has_error
    assert name is not None and name.type == "string" and name.text == b'"run"'
    assert [node.type for node in name.named_children] == ["string_fragment"]
    assert {item.name for item in direct} == {"run", "caller"}
    assert ("run", 2) in graph.classes[0].methods
    call = next(call for call in graph.calls if call.chain == ["this", "run"])
    assert (call.caller, call.line, call.receiver_class) == ("caller", 3, "C")
    assert [item.to_dict() for item in factory if item.name in {"run", "caller"}] == [item.to_dict() for item in direct]
    assert restored.to_dict() == graph.to_dict()
    assert called.verdict == Verdict.CALLED
    assert ("src/app.js", 3) in called.evidence

def test_quoted_caller_body_has_its_declared_name():
    root, method, _, direct, graph, called, _ = observe('class C {\n "caller"(){ this.run(); }\n run(){}\n}')
    name = method.child_by_field_name("name")
    assert not root.has_error and name.type == "string" and name.text == b'"caller"'
    call = next(call for call in graph.calls if call.chain == ["this", "run"])
    assert (call.caller, call.line, call.receiver_class) == ("caller", 2, "C")
    assert {item.name for item in direct} == {"caller", "run"}
    assert called.verdict == Verdict.CALLED

@pytest.mark.parametrize("name", ['"run"', "'run'", '"$run"', '"_run2"'], ids=["double", "single", "dollar", "underscore"])
def test_plain_quoted_identifier_neighbors(name):
    source = "class C { " + name + "(){} }"
    _, _, _, direct, graph, _, _ = observe(source)
    expected = name[1:-1]
    assert [item.name for item in direct] == [expected]
    assert graph.classes[0].methods == [(expected, 1)]

@pytest.mark.parametrize("name", ['["run"]', '[unknown]', '12', '"not-a-name"', '""', '"r\\u0075n"'], ids=["computed", "dynamic", "numeric", "hyphen", "empty", "escaped"])
def test_unadmitted_name_shapes_do_not_become_run(name):
    _, _, _, direct, graph, _, _ = observe("class C { " + name + "(){} }")
    assert "run" not in {item.name for item in direct}
    assert "run" not in {name for name, _ in graph.classes[0].methods}

@pytest.mark.parametrize("name", ["run", "#privateRun"], ids=["ordinary", "private"])
def test_existing_native_method_names_preserved(name):
    _, _, _, direct, graph, _, _ = observe("class C { " + name + "(){} }")
    assert [item.name for item in direct] == [name]
    assert graph.classes[0].methods == [(name, 1)]
