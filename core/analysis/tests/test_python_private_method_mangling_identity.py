"""Source-bound private method aliases preserve raw Python inventory identity."""
import pytest
from core.inventory.call_graph import FileCallGraph, extract_call_graph_python
from core.inventory.extractors import TreeSitterExtractor
from core.analysis.package_callgraph import build_package_callgraph, TIER_RESOLVED_STATIC


def _record(path, source):
    return {"path": path, "language": "python",
            "items": [item.to_dict() for item in TreeSitterExtractor("python").extract(path, source)],
            "call_graph": extract_call_graph_python(source).to_dict()}


def _edges(*records):
    graph = build_package_callgraph({"files": list(records)})
    nodes = {node.node_id: node for node in graph.nodes}
    return graph, [(nodes[edge.src].name, nodes[edge.dst].name,
                    nodes[edge.dst].file_path, edge.lines, edge.tier)
                   for edge in graph.edges]


WORKER = "class Worker:\n    def __run(self):\n        return 1\n"


@pytest.mark.parametrize("imports,call", [
    ("from pkg.worker import Worker", "Worker._Worker__run(None)"),
    ("import pkg.worker as w", "w.Worker._Worker__run(None)"),
    ("from .worker import Worker", "Worker._Worker__run(None)"),
])
def test_explicit_mangled_imported_method_keeps_raw_identity_and_site(imports, call):
    worker = _record("pkg/worker.py", WORKER)
    assert worker["items"][0]["name"] == "__run"
    assert worker["items"][0]["metadata"]["class_name"] == "Worker"
    caller = _record("pkg/client.py", imports + "\ndef caller():\n    return " + call + "\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "Worker.__run", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


def test_private_alias_channel_roundtrip():
    graph = extract_call_graph_python(WORKER)
    expected = [{"class": "Worker", "class_line": 1, "raw": "__run",
                 "name": "_Worker__run", "line": 2, "end": 3}]
    assert graph.to_dict()["python_private_methods"] == expected
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    assert "python_private_methods" not in FileCallGraph.from_dict({}).to_dict()


@pytest.mark.parametrize("class_name,mangled", [("_Worker", "_Worker__run"),
                                                  ("__Worker", "_Worker__run")])
def test_class_leading_underscores_are_removed_only_from_mangling_prefix(class_name, mangled):
    source = WORKER.replace("class Worker:", "class " + class_name + ":")
    worker = _record("pkg/worker.py", source)
    caller = _record("pkg/client.py", "from pkg.worker import " + class_name + "\ndef caller():\n    return " + class_name + "." + mangled + "(None)\n")
    _, edges = _edges(worker, caller)
    assert any(dst == class_name + ".__run" and lines == (3,) for _, dst, _, lines, _ in edges)


@pytest.mark.parametrize("damage", ["missing", "malformed", "wrong_span", "forged_raw"])
def test_unknown_or_unmatched_private_identity_never_gains_alias(damage):
    worker = _record("pkg/worker.py", WORKER)
    if damage == "missing":
        worker["call_graph"].pop("python_private_methods", None)
    elif damage == "malformed":
        worker["call_graph"]["python_private_methods"] = [{"raw": "__run"}]
    elif damage == "wrong_span":
        worker["items"][0]["line_end"] += 1
    else:
        worker = _record("pkg/worker.py", WORKER.replace("__run", "__other"))
        worker["items"][0]["name"] = "__run"
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)


@pytest.mark.parametrize("source", [
    "class Worker(Base):\n    def __run(self): return 1\n",
    "class Worker(metaclass=Meta):\n    def __run(self): return 1\n",
    "@decorate\nclass Worker:\n    def __run(self): return 1\n",
    "class Worker:\n    @staticmethod\n    def __run(): return 1\n",
    "class Worker:\n    def __run(self): return 1\n    _Worker__run = replacement\n",
    "class Worker:\n    def __run(self): return 1\n    def _Worker__run(self): return 2\n",
    "class Worker:\n    def __run(self): return 1\nclass Worker: pass\n",
    "class Outer:\n    class Worker:\n        def __run(self): return 1\n",
    "class ___:\n    def __run(self): return 1\n",
    "class Worker:\n    def __run__(self): return 1\n",
    "class Worker:\n    def _run(self): return 1\n",
])
def test_closed_class_proof_refuses_uncertain_or_nonmangled_contexts(source):
    assert "python_private_methods" not in extract_call_graph_python(source).to_dict()


@pytest.mark.parametrize("caller_source", [
    "from pkg.worker import Worker\ndef caller(values):\n    return (Worker._Worker__run(None) for value in values)\n",
    "from pkg.worker import Worker\ndef caller(value=Worker._Worker__run(None)):\n    return value\n",
    "from pkg.worker import Worker\ndef caller(Worker):\n    return Worker._Worker__run(None)\n",
    "from pkg.worker import Worker\ndef caller():\n    Worker = replacement\n    return Worker._Worker__run(None)\n",
    "from pkg.worker import Worker\nHANDLERS = {'x': Worker._Worker__run}\ndef caller(key):\n    return HANDLERS[key](None)\n",
])
def test_private_alias_requires_ordinary_proved_caller_site(caller_source):
    worker = _record("pkg/worker.py", WORKER)
    caller = _record("pkg/client.py", caller_source)
    _, edges = _edges(worker, caller)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)
    assert caller["call_graph"]["calls"] or caller["call_graph"]["subscript_calls"]


def test_ordinary_public_and_dunder_methods_stay_legacy_without_new_channel():
    source = "class Worker:\n    def run(self): return 1\n    def __len__(self): return 1\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" not in worker["call_graph"]
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    Worker.run(None)\n    return Worker.__len__(None)\n")
    _, edges = _edges(worker, caller)
    assert any(dst == "Worker.run" for _, dst, *_ in edges)
    assert any(dst == "Worker.__len__" for _, dst, *_ in edges)


def test_proven_unmangled_outside_access_is_unresolved():
    worker = _record("pkg/worker.py", WORKER)
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    return Worker.__run(None)\n")
    graph, edges = _edges(worker, caller)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)
    assert graph.unresolved_calls


def test_inside_class_private_self_call_keeps_legacy_identity():
    source = WORKER + "    def caller(self):\n        return self.__run()\n"
    worker = _record("pkg/worker.py", source)
    without = {**worker, "call_graph": dict(worker["call_graph"])}
    without["call_graph"].pop("python_private_methods", None)
    _, edges = _edges(worker)
    assert any(src == "Worker.caller" and dst == "Worker.__run" for src, dst, *_ in edges)
    assert edges == _edges(without)[1]


def test_same_file_class_bearing_raw_private_route_stays_legacy_unqualified():
    # Deliberate scope boundary: a class-bearing source has no new ordinary
    # caller-site proof. Its inherited raw private route is not certified here.
    source = WORKER + "def caller():\n    return Worker.__run(None)\n"
    record = _record("pkg/worker.py", source)
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_private_methods", None)
    assert _edges(record)[1] == _edges(without)[1]


def test_all_underscore_class_name_does_not_mangle_private_method():
    source = "class ___:\n    def __run(self): return 1\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" not in worker["call_graph"]
    caller = _record("pkg/client.py", "from pkg.worker import ___\ndef caller():\n    return ___.__run(None)\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "___.__run", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


def test_reexport_class_cannot_restore_unmangled_private_access():
    worker = _record("pkg/worker.py", WORKER)
    package = _record("pkg/__init__.py", "from .worker import Worker\n")
    caller = _record("pkg/client.py", "from pkg import Worker\ndef caller():\n    return Worker.__run(None)\n")
    graph, edges = _edges(worker, package, caller)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)
    assert graph.unresolved_calls



@pytest.mark.parametrize("mutation", [
    "Worker._Worker__run = replacement",
    "Worker._Worker__run += replacement",
    "del Worker._Worker__run",
    "namespace['method'] = replacement",
    "del namespace['method']",
])
def test_owned_target_module_explicit_namespace_mutation_refuses_new_alias(mutation):
    source = WORKER + "def replace(replacement, namespace=None):\n    " + mutation + "\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" not in worker["call_graph"]
    assert any(item["name"] == "__run" for item in worker["items"])
    caller = _record("pkg/client.py", "from pkg.worker import Worker, replace\ndef caller(replacement):\n    replace(replacement)\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert any(dst == "replace" for _, dst, *_ in edges)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)


def test_nested_target_source_store_also_refuses_closed_channel_without_deleting_rawfacts():
    source = WORKER + "def unrelated():\n    class Local:\n        def update(self):\n            self.value = 1\n"
    record = _record("pkg/worker.py", source)
    assert "python_private_methods" not in record["call_graph"]
    assert any(item["name"] == "__run" for item in record["items"])
    assert any(item["name"] == "update" for item in record["items"])
    assert record["call_graph"]["classes"]


def test_harmless_local_name_assignment_keeps_private_alias_proof():
    source = WORKER + "def helper():\n    value = 2\n    return value\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" in worker["call_graph"]
    caller = _record("pkg/client.py", "from pkg.worker import Worker, helper\ndef caller():\n    helper()\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "Worker.__run", "pkg/worker.py", (4,), TIER_RESOLVED_STATIC) in edges


def test_harmless_attribute_and_subscript_loads_keep_private_alias_proof():
    source = WORKER + "def helper(obj, values):\n    return obj.info, values[0]\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" in worker["call_graph"]
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "Worker.__run", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges



@pytest.mark.parametrize("header", [
    "def holder(value=(Worker := Replacement)):",
    "def holder(*, value=(Worker := Replacement)):",
])
def test_executable_module_function_header_rebinding_refuses_private_class_proof(header):
    source = "from other import Replacement\n" + WORKER + header + "\n    pass\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" not in worker["call_graph"]
    assert any(item["name"] == "__run" for item in worker["items"])
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert not any(dst == "Worker.__run" for _, dst, *_ in edges)


def test_harmless_constant_function_header_preserves_private_class_proof():
    source = WORKER + "def holder(value=1):\n    return value\n"
    worker = _record("pkg/worker.py", source)
    assert "python_private_methods" in worker["call_graph"]
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller():\n    return Worker._Worker__run(None)\n")
    _, edges = _edges(worker, caller)
    assert ("caller", "Worker.__run", "pkg/worker.py", (3,), TIER_RESOLVED_STATIC) in edges


def test_conservative_named_expression_refusal_retains_raw_declaration_observations():
    source = WORKER + "def helper(value):\n    return (other := value)\n"
    record = _record("pkg/worker.py", source)
    assert "python_private_methods" not in record["call_graph"]
    assert any(item["name"] == "__run" for item in record["items"])
    assert record["call_graph"]["classes"]



@pytest.mark.parametrize("async_prefix", ["", "async "])
def test_self_module_qualified_inside_class_keeps_original_lexical_private_edge(async_prefix):
    source = ("import pkg.worker as w\n" + WORKER
              + "    " + async_prefix + "def caller(self):\n        return w.Worker.__run(self)\n")
    record = _record("pkg/worker.py", source)
    assert "python_private_methods" in record["call_graph"]
    assert "python_definitions" not in record["call_graph"]
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_private_methods", None)
    _, edges = _edges(record)
    assert ("Worker.caller", "Worker.__run", "pkg/worker.py", (6,), TIER_RESOLVED_STATIC) in edges
    assert edges == _edges(without)[1]


def test_same_bare_sibling_methods_do_not_gain_new_private_raw_authority():
    source = ("import pkg.worker as w\n" + WORKER
              + "    def caller(self):\n        return w.Worker.__run(self)\n"
              + "class Other:\n    def caller(self):\n        return w.Worker.__run(self)\n")
    record = _record("pkg/worker.py", source)
    without = {**record, "call_graph": dict(record["call_graph"])}
    without["call_graph"].pop("python_private_methods", None)
    _, edges = _edges(record)
    assert ("Worker.caller", "Worker.__run", "pkg/worker.py", (6,), TIER_RESOLVED_STATIC) in edges
    # Other.__run is lexically distinct. Its preexisting raw-route approximation
    # remains unchanged/unqualified, rather than receiving new alias authority.
    assert edges == _edges(without)[1]


def test_unproved_header_raw_private_route_is_legacy_only():
    worker = _record("pkg/worker.py", WORKER)
    caller = _record("pkg/client.py", "from pkg.worker import Worker\ndef caller(value=Worker.__run(None)):\n    return value\n")
    assert "python_definitions" not in caller["call_graph"]
    without = {**worker, "call_graph": dict(worker["call_graph"])}
    without["call_graph"].pop("python_private_methods", None)
    assert _edges(worker, caller)[1] == _edges(without, caller)[1]
