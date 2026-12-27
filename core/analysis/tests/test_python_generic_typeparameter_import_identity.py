"""PEP 695 body bindings cannot borrow a physical imported function target."""
import copy
from pathlib import Path
import pytest
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _ordinary_module_origins():
    root=Path(__file__).resolve().parents[3]
    assert Path(inventory.__file__).resolve()==root/"core/inventory/call_graph.py"
    assert Path(package.__file__).resolve()==root/"core/analysis/package_callgraph.py"
    # Exact SHA/runtime origins are additionally compulsory in the lead hook.


def _build(source):
    sources={"pkg/worker.py":"def run(): return 1\n", "pkg/consumer.py":source}
    files=[]
    raw_consumer=None
    for path,text in sources.items():
        raw=inventory.extract_call_graph_python(text).to_dict()
        restored=inventory.FileCallGraph.from_dict(copy.deepcopy(raw)).to_dict()
        assert restored==raw
        if path=="pkg/consumer.py":raw_consumer=raw
        files.append({"path":path,"language":"python","items":[x.to_dict() for x in PythonExtractor().extract(path,text)],"call_graph":restored})
    payload={"files":files};before=copy.deepcopy(payload)
    graph=package.build_package_callgraph(payload)
    assert payload==before
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges==graph.edges
    return raw_consumer,graph


def _target_edges(graph):
    nodes={n.node_id:n for n in graph.nodes}
    return [(nodes[e.src].name,nodes[e.dst].file_path,nodes[e.dst].name,e.lines,e.tier,e.kind) for e in graph.edges if nodes[e.dst].file_path=="pkg/worker.py" and nodes[e.dst].name=="run"]


def _unknown(source,call_line,caller="caller",chain=None):
    raw,graph=_build(source)
    chain=chain or ["run"]
    calls=[c for c in raw["calls"] if c["line"]==call_line and c["chain"]==chain]
    assert len(calls)==1 and calls[0]["caller"]==caller
    facts=[s for s in raw["scoped_import_calls"] if s["line"]==call_line and s["chain"]==chain]
    assert len(facts)==1 and facts[0]["import_target"]==""
    assert not _target_edges(graph)
    assert any(s.file_path=="pkg/consumer.py" and s.line==call_line for s in graph.unresolved_calls)


@pytest.mark.parametrize("parameter",["run","*run","**run"])
@pytest.mark.parametrize("prefix",["","async "])
def test_generic_function_body_type_parameter_is_not_imported_callee(parameter,prefix):
    _unknown("from pkg.worker import run\n"+prefix+"def caller["+parameter+"]():\n return run()\n",3)


@pytest.mark.parametrize("parameter",["run","*run","**run"])
def test_generic_class_type_scope_remains_visible_in_method(parameter):
    _unknown("from pkg.worker import run\nclass Holder["+parameter+"]:\n def caller(self):\n  return run()\n",4)


def test_generic_outer_function_type_parameter_is_captured_by_nested_body():
    _unknown("from pkg.worker import run\ndef outer[run]():\n def caller():\n  return run()\n return caller\n",4)


def test_generic_class_nested_named_function_cannot_borrow_module_import():
    _unknown("from pkg.worker import run\nclass Holder[run]:\n def outer(self):\n  def caller():\n   return run()\n  return caller\n",5)


def test_normalized_type_parameter_name_uses_authentic_ast_binding_not_raw_spelling():
    _unknown("from pkg.worker import run as K\ndef caller[K]():\n return K()\n",3,chain=["K"])


@pytest.mark.parametrize("source,line",[
    ("from pkg.worker import run\ndef caller[T]():\n return run()\n",3),
    ("from pkg.worker import run\nclass Holder[T]:\n def caller(self):\n  return run()\n",4),
    ("from pkg.worker import run as K\ndef caller[T]():\n return K()\n",3),
])
def test_unrelated_generic_parameter_preserves_real_import_body_edge(source,line):
    raw,graph=_build(source)
    # The original package schema qualifies methods by their owning class.
    # This is the explicit expected caller for this one authored fixture.
    expected_caller = {
        "from pkg.worker import run\nclass Holder[T]:\n def caller(self):\n  return run()\n": "Holder.caller",
    }.get(source, "caller")
    assert _target_edges(graph)==[(expected_caller,"pkg/worker.py","run",(line,),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]
    assert any(s["line"]==line and s["import_target"]=="pkg.worker.run" for s in raw["scoped_import_calls"])


def test_sibling_generic_shadow_does_not_poison_plain_sibling():
    source="from pkg.worker import run\ndef hidden[run]():\n return run()\ndef caller():\n return run()\n"
    raw,graph=_build(source)
    assert _target_edges(graph)==[("caller","pkg/worker.py","run",(5,),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]
    assert next(s for s in raw["scoped_import_calls"] if s["line"]==3)["import_target"]==""


def test_outer_decorator_call_remains_outer_and_generic_default_stays_original_unknown():
    source=("def outer():\n from pkg.worker import run\n @run()\n def inner[run](value=run()):\n  return run()\n run()\n")
    raw,graph=_build(source)
    # The current API resolves eager decorator+outer-body sites. Its nested
    # default caller remains raw inner and scoped-refused; no header upgrade.
    assert [(s["line"],s["caller"],s["import_target"]) for s in raw["scoped_import_calls"] if s["chain"]==["run"]]==[(3,"outer","pkg.worker.run"),(4,"inner",""),(5,"inner",""),(6,"outer","pkg.worker.run")]
    edges=_target_edges(graph)
    calls=[edge for edge in edges if edge[-1]==package.KIND_CALL]
    assert calls==[("outer","pkg/worker.py","run",(3,6),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]
    # The independent legacy decorator-application route is module-owned,
    # separate from the eager call site; retain it rather than miscount it.
    decorators=[edge for edge in edges if edge[-1]==package.KIND_DECORATOR]
    assert len(decorators)==1 and decorators[0][1:]==("pkg/worker.py","run",(4,),package.TIER_RESOLVED_STATIC,package.KIND_DECORATOR)


@pytest.mark.parametrize("pattern",["run","[ *run ]","{**run}"])
def test_already_supported_match_capture_binding_remains_unknown(pattern):
    source="def caller(value):\n from pkg.worker import run\n match value:\n  case "+pattern+":\n   run()\n"
    _unknown(source,5)


def test_nonbinding_wildcard_pattern_preserves_actual_local_import():
    source="def caller(value):\n from pkg.worker import run\n match value:\n  case _:\n   run()\n"
    raw,graph=_build(source)
    assert _target_edges(graph)==[("caller","pkg/worker.py","run",(5,),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]


def test_ordinary_parameter_and_wildcard_import_remain_conservative():
    _unknown("from pkg.worker import run\ndef caller(run):\n return run()\n",3)
    _unknown("from pkg.worker import run\nfrom external import *\ndef caller[T]():\n return run()\n",4)


@pytest.mark.parametrize("parameter", ["run", "*run", "**run"])
def test_body_local_import_takes_precedence_over_enclosing_type_parameter(parameter):
    source="def caller["+parameter+"]():\n from pkg.worker import run\n return run()\n"
    raw,graph=_build(source)
    assert _target_edges(graph)==[("caller","pkg/worker.py","run",(3,),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]
    assert raw["scoped_import_calls"][0]["import_target"]=="pkg.worker.run"


def test_body_local_import_copy_takes_precedence_over_type_parameter():
    source="def caller[copy]():\n from pkg.worker import run\n copy=run\n return copy()\n"
    raw,graph=_build(source)
    assert _target_edges(graph)==[("caller","pkg/worker.py","run",(4,),package.TIER_RESOLVED_STATIC,package.KIND_CALL)]
    assert raw["scoped_import_calls"][0]["import_target"]=="pkg.worker.run"
