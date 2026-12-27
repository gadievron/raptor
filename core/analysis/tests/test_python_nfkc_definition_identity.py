"""Canonical Python definition joins retain authentic raw inventory display."""
import pytest

from core.inventory.call_graph import FileCallGraph, extract_call_graph_python
from core.inventory.extractors import TreeSitterExtractor, PythonExtractor
from core.analysis.package_callgraph import build_package_callgraph, TIER_RESOLVED_STATIC


def _record(path, source):
    # Genuine TS frontend is required: AST fallback already normalizes display names.
    items = TreeSitterExtractor("python").extract(path, source)
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in items],
            "call_graph": extract_call_graph_python(source).to_dict()}


def _edges(*records):
    graph = build_package_callgraph({"files": list(records)})
    nodes = {node.node_id: node for node in graph.nodes}
    return graph, [(nodes[edge.src].name, nodes[edge.dst].name,
                    nodes[edge.dst].file_path, edge.lines, edge.tier)
                   for edge in graph.edges]


def test_source_channel_raw_and_canonical_roundtrip():
    source = "def K():\n    return 1\n"
    graph = extract_call_graph_python(source)
    expected = [{"raw": "K", "name": "K", "line": 1, "end": 2, "calls": []}]
    assert graph.to_dict()["python_definitions"] == expected
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict()["python_definitions"] == expected
    assert "python_definitions" not in FileCallGraph.from_dict({}).to_dict()
    assert PythonExtractor().extract("worker.py", source)[0].name == "K"


def test_imported_callee_raw_display_and_site():
    worker = _record("pkg/worker.py", "def K():\n    return 1\n")
    assert worker["items"][0]["name"] == "K"
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    return K()\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


def test_canonical_caller_retains_raw_owner_and_target():
    record = _record("pkg/worker.py", "def target():\n    return 1\ndef K():\n    return target()\n")
    _, edges = _edges(record)
    assert ("K", "target", "pkg/worker.py", (4,), TIER_RESOLVED_STATIC) in edges
    assert not any(src == "<module>" and dst == "target" for src, dst, *_ in edges)


@pytest.mark.parametrize("damage", ["missing", "malformed", "wrong_span", "forged_raw"])
def test_no_new_authority_for_legacy_or_unmatched_inventory(damage):
    worker = _record("pkg/worker.py", "def K():\n    return 1\n")
    if damage == "missing":
        worker["call_graph"].pop("python_definitions", None)
    elif damage == "malformed":
        worker["call_graph"]["python_definitions"] = [{"raw": "K"}]
    elif damage == "wrong_span":
        worker["items"][0]["line_end"] += 1
    else:
        worker = _record("pkg/worker.py", "def K():\n    return 1\n")
        worker["items"][0]["name"] = "K"
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    return K()\n")
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("source", [
    "def K(): return 1\ndef K(): return 2\n",
    "def K(): return 1\nK = replacement\n",
    "from other import *\ndef K(): return 1\n",
    "if flag:\n    def K(): return 1\n",
    "class Owner:\n    def K(self): return 1\n",
    "def outer():\n    def K(): return 1\n    return K()\n",
    "def K(): return 1\ndef caller(K): return K()\n",
    "def K(): return 1\ndef caller():\n    K = replacement\n    return K()\n",
])
def test_uncertain_module_or_local_binding_has_no_channel(source):
    assert "python_definitions" not in extract_call_graph_python(source).to_dict()


def test_filename_is_not_identifier_normalized():
    worker = _record("pkg/K.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.K import K\ndef caller(): return K()\n")
    _, edges = _edges(worker, caller)
    assert not any(path == "pkg/K.py" for _, _, path, *_ in edges)


def test_plain_names_remain_legacy_when_channel_missing():
    worker = _record("pkg/worker.py", "def target(): return 1\n")
    worker["call_graph"].pop("python_definitions", None)
    caller = _record("pkg/client.py", "from pkg.worker import target\ndef caller(): return target()\n")
    _, edges = _edges(worker, caller)
    assert any(dst == "target" and tier == TIER_RESOLVED_STATIC for _, dst, _, _, tier in edges)


@pytest.mark.parametrize("value", [[], {}, [{"raw": "K", "name": "K", "line": True, "end": 2}]])
def test_malformed_roundtrip_does_not_authorize(value):
    assert "python_definitions" not in FileCallGraph.from_dict({"python_definitions": value}).to_dict()


def test_source_caps_refuse_only_optional_channel():
    graph = extract_call_graph_python("#" + "x" * 65536 + "\ndef K(): return 1\n")
    assert "python_definitions" not in graph.to_dict()


@pytest.mark.parametrize("body", [
    "return (K() for value in values)",
    "return [K() for value in values]",
    "return {K() for value in values}",
    "return {value: K() for value in values}",
    "return (value for value in K())",
])
def test_anonymous_body_and_first_iterable_gain_no_new_alias_authority(body):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller(values):\n    " + body + "\n")
    assert "python_definitions" not in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)
    assert caller["call_graph"]["calls"]  # raw observations retained


@pytest.mark.parametrize("header", [
    "def caller(value=K()):", "async def caller(value=K()):",
    "def caller(*, value=K()):", "def caller(value: K()):",
    "def caller() -> K():",
])
def test_function_header_never_borrows_named_body_caller(header):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\n" + header + "\n    pass\n")
    assert "python_definitions" not in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)
    assert caller["call_graph"]["calls"]


@pytest.mark.parametrize("damage", ["missing", "malformed", "moved_site", "changed_caller"])
def test_good_callee_cannot_authorize_unproved_caller_file(damage):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    return K()\n")
    if damage == "missing":
        caller["call_graph"].pop("python_definitions", None)
    elif damage == "malformed":
        caller["call_graph"]["python_definitions"][0]["calls"] = "unknown"
    elif damage == "moved_site":
        caller["call_graph"]["calls"][0]["line"] = 2
    else:
        caller["call_graph"]["calls"][0]["caller"] = "other"
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("body", [
    "return (target() for value in values)",
    "return (value for value in target())",
    "return target()",
])
def test_old_ascii_deferred_and_eager_observations_unchanged(body):
    # This feature neither upgrades nor suppresses existing ASCII resolution.
    source = "def target(): return ()\ndef caller(values):\n    " + body + "\n"
    record = _record("pkg/plain.py", source)
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]


def test_body_call_channel_roundtrip_is_owned_and_bounded():
    source = "def target(): return 1\ndef K():\n    return target()\n"
    original = extract_call_graph_python(source).to_dict()
    assert original["python_definitions"][1]["calls"] == [{"line": 3, "chain": ["target"]}]
    assert FileCallGraph.from_dict(original).to_dict() == original


@pytest.mark.parametrize("body", [
    "return HANDLERS[value]()",
    "return (HANDLERS[value]() for value in values)",
    "return (item for item in HANDLERS[value]())",
])
def test_canonical_aliases_are_not_dispatch_table_candidates(body):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\nHANDLERS = {'x': K}\ndef caller(values, value):\n    " + body + "\n")
    graph, edges = _edges(worker, caller)
    assert caller["call_graph"]["subscript_calls"]
    assert not any(dst == "K" for _, dst, *_ in edges)
    assert graph.stats["dispatch_values_unresolved"] >= 1


def test_legacy_ascii_table_dispatch_stays_available():
    worker = _record("pkg/worker.py", "def target(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import target\nHANDLERS = {'x': target}\ndef caller(value):\n    return HANDLERS[value]()\n")
    _, edges = _edges(worker, caller)
    assert any(dst == "target" for _, dst, *_ in edges)


def test_legacy_raw_getattr_dispatch_is_unchanged():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "def caller(obj):\n    return getattr(obj, 'K')()\n")
    without = {**worker, "call_graph": dict(worker["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(worker, caller)[1] == _edges(without, caller)[1]


def test_imported_function_copy_is_not_a_new_canonical_route():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "def caller():\n    from pkg.worker import K\n    callback = K\n    return callback()\n")
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


def test_decorator_callback_cannot_see_canonical_export_table():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\n@K\ndef caller(): pass\n")
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("body", [
    "value: K()\n    return 0",
    "value: object = K()\n    return value",
])
def test_local_annotation_context_has_no_new_canonical_authority(body):
    # Function-local annotations are not executed. The actual RHS variant is
    # deliberately outside this closed channel too, rather than guessed eager.
    source = "from pkg.worker import K\ndef caller():\n    " + body + "\n"
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", source)
    assert "python_definitions" not in caller["call_graph"]
    assert any(site["chain"] == ["K"] for site in caller["call_graph"]["calls"])
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


def test_ordinary_actual_value_call_remains_owned():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    value = K()\n    return value\n")
    assert caller["call_graph"]["python_definitions"][0]["calls"] == [{"line": 3, "chain": ["K"]}]
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


@pytest.mark.parametrize("body", [
    "value: target()\n    return 0",
    "value: object = target()\n    return value",
])
def test_legacy_ascii_annotation_observations_are_unchanged(body):
    source = "def target(): return 1\ndef caller():\n    " + body + "\n"
    record = _record("pkg/plain.py", source)
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]


@pytest.mark.parametrize("source", [
    "from pkg.worker import K\nvalue: K()\n",
    "from pkg.worker import K\nclass C:\n    value: K()\n",
    "from __future__ import annotations\nfrom pkg.worker import K\nvalue: K()\n",
])
def test_module_and_class_annotation_contexts_gain_no_new_alias_authority(source):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", source)
    assert "python_definitions" not in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)



def test_lazy_type_alias_value_has_no_new_canonical_authority():
    worker = _record("pkg/worker.py", "def K(): return int\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    type A = K()\n    return 0\n")
    assert "python_definitions" not in caller["call_graph"]
    # The original visitor's lexical observation remains available, but a
    # declaration does not execute this lazy type-alias value expression.
    assert any(site["chain"] == ["K"] for site in caller["call_graph"]["calls"])
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


def test_ordinary_eager_type_value_assignment_stays_owned():
    worker = _record("pkg/worker.py", "def K(): return int\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ndef caller():\n    A = K()\n    return A\n")
    assert caller["call_graph"]["python_definitions"][0]["calls"] == [{"line": 3, "chain": ["K"]}]
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


def test_ascii_lazy_alias_raw_observations_and_legacy_edges_unchanged():
    source = "def target(): return int\ndef caller():\n    type A = target()\n    return 0\n"
    record = _record("pkg/plain.py", source)
    assert "python_definitions" not in record["call_graph"]
    assert any(site["chain"] == ["target"] for site in record["call_graph"]["calls"])
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]


def test_module_lazy_alias_cannot_enable_canonical_lookup():
    worker = _record("pkg/worker.py", "def K(): return int\n")
    caller = _record("pkg/client.py", "from pkg.worker import K\ntype A = K()\n")
    assert "python_definitions" not in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)



@pytest.mark.parametrize("imports,rewrite", [
    ("import builtins", "builtins.exec('global K; K = replacement')"),
    ("import builtins as b", "b.exec('global K; K = replacement')"),
    ("from builtins import exec as mutate", "mutate('global K; K = replacement')"),
    ("import builtins as b", "mutate = b.exec\n    mutate('global K; K = replacement')"),
    ("", "mutate = exec\n    mutate('global K; K = replacement')"),
    ("", "namespace = globals\n    namespace()['K'] = replacement"),
    ("", "namespace = __builtins__\n    namespace['exec']('global K; K = replacement')"),
])
def test_known_namespace_rewrite_exposure_has_no_canonical_authority(imports, rewrite):
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    source = ("from pkg.worker import K\n" + (imports + "\n" if imports else "")
              + "def caller(replacement):\n    " + rewrite + "\n    return K()\n")
    caller = _record("pkg/client.py", source)
    assert "python_definitions" not in caller["call_graph"]
    assert any(site["chain"] == ["K"] for site in caller["call_graph"]["calls"])
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("expression", [
    "obj.exec", "obj.eval", "obj.globals", "obj.locals", "obj.vars",
    "__builtins__", "__import__",
])
def test_namespace_operation_value_references_decline_optional_channel(expression):
    source = "def K(): return 1\ndef caller(obj):\n    operation = " + expression + "\n    return K()\n"
    graph = extract_call_graph_python(source).to_dict()
    assert "python_definitions" not in graph
    assert any(site["chain"] == ["K"] for site in graph["calls"])


def test_ordinary_qualified_module_call_does_not_poison_owned_call():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "import helper as h\nfrom pkg.worker import K\ndef caller():\n    h.fetch()\n    return K()\n")
    assert "python_definitions" in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (5,), TIER_RESOLVED_STATIC) in edges


def test_ascii_namespace_operation_observations_and_legacy_edges_unchanged():
    source = "import builtins as b\ndef target(): return 1\ndef caller():\n    operation = b.exec\n    return target()\n"
    record = _record("pkg/plain.py", source)
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]



@pytest.mark.parametrize("rewrite", [
    "sys._getframe().f_globals['K'] = replacement",
    "namespace = sys._getframe().f_globals\n    namespace['K'] = replacement",
    "namespace = sys._getframe().f_locals\n    namespace['K'] = replacement",
    "namespace = caller.__globals__\n    namespace['K'] = replacement",
    "namespace = module.__dict__\n    namespace['K'] = replacement",
])
def test_explicit_namespace_attribute_exposure_has_no_canonical_authority(rewrite):
    # These are inert target-source strings. No frame or function introspection
    # is performed by the test process or by the production source parser.
    source = ("import sys\nimport helper as module\nfrom pkg.worker import K\n"
              "def caller(replacement):\n    " + rewrite + "\n    return K()\n")
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", source)
    assert "python_definitions" not in caller["call_graph"]
    assert any(site["chain"] == ["K"] for site in caller["call_graph"]["calls"])
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("attribute", ["f_globals", "f_locals", "__globals__", "__dict__"])
def test_namespace_attribute_value_references_decline_optional_channel(attribute):
    source = "def K(): return 1\ndef caller(obj):\n    namespace = obj." + attribute + "\n    return K()\n"
    graph = extract_call_graph_python(source).to_dict()
    assert "python_definitions" not in graph
    assert any(site["chain"] == ["K"] for site in graph["calls"])


def test_non_namespace_attribute_and_known_body_call_remain_owned():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "import helper as h\nfrom pkg.worker import K\ndef caller(obj):\n    metadata = obj.info\n    h.fetch(metadata)\n    return K()\n")
    assert "python_definitions" in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (6,), TIER_RESOLVED_STATIC) in edges


def test_ascii_namespace_attribute_observations_and_legacy_edges_unchanged():
    source = "import sys\ndef target(): return 1\ndef caller():\n    namespace = sys._getframe().f_globals\n    return target()\n"
    record = _record("pkg/plain.py", source)
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]



@pytest.mark.parametrize("imports,rewrite", [
    ("", "getattr(caller, '__globals__')['K'] = replacement"),
    ("", "getter = getattr\n    getter(caller, '__globals__')['K'] = replacement"),
    ("from builtins import getattr as get", "get(caller, '__globals__')['K'] = replacement"),
    ("import builtins as b", "b.getattr(caller, '__globals__')['K'] = replacement"),
    ("import operator as op", "getter = op.attrgetter('__globals__')\n    getter(caller)['K'] = replacement"),
    ("from operator import attrgetter as get", "getter = get('__globals__')\n    getter(caller)['K'] = replacement"),
    ("import sys", "getattr(sys._getframe(), 'f_globals')['K'] = replacement"),
    ("", "caller.__getattribute__('__globals__')['K'] = replacement"),
])
def test_known_reflective_namespace_getter_has_no_canonical_authority(imports, rewrite):
    # Only parse inert target-source strings; never invoke reflection in this process.
    source = ("from pkg.worker import K\n" + (imports + "\n" if imports else "")
              + "def caller(replacement):\n    " + rewrite + "\n    return K()\n")
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", source)
    assert "python_definitions" not in caller["call_graph"]
    assert any(site["chain"] == ["K"] for site in caller["call_graph"]["calls"])
    _, edges = _edges(worker, caller)
    assert not any(dst == "K" for _, dst, *_ in edges)


@pytest.mark.parametrize("reference", [
    "getattr", "setattr", "delattr", "hasattr", "obj.__getattribute__",
    "obj.__getattr__", "obj.attrgetter", "obj.methodcaller",
])
def test_known_reflection_value_reference_declines_optional_channel(reference):
    source = "def K(): return 1\ndef caller(obj):\n    operation = " + reference + "\n    return K()\n"
    graph = extract_call_graph_python(source).to_dict()
    assert "python_definitions" not in graph
    assert any(site["chain"] == ["K"] for site in graph["calls"])


def test_known_reflection_import_alias_declines_before_use():
    source = "from operator import attrgetter as lookup\ndef K(): return 1\ndef caller():\n    return K()\n"
    assert "python_definitions" not in extract_call_graph_python(source).to_dict()


def test_ordinary_object_attribute_and_module_call_still_owned():
    worker = _record("pkg/worker.py", "def K(): return 1\n")
    caller = _record("pkg/client.py", "import helper as h\nfrom pkg.worker import K\ndef caller(obj):\n    info = obj.info\n    h.fetch(info)\n    return K()\n")
    assert "python_definitions" in caller["call_graph"]
    _, edges = _edges(worker, caller)
    assert ("caller", "K", "pkg/worker.py", (6,), TIER_RESOLVED_STATIC) in edges


def test_ascii_reflective_observations_and_legacy_edges_unchanged():
    source = "def target(): return 1\ndef caller(obj):\n    getter = getattr\n    getter(obj, 'target')\n    return target()\n"
    record = _record("pkg/plain.py", source)
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_definitions", None)
    assert _edges(record)[1] == _edges(without)[1]
