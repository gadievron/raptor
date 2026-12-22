"""A descriptor spelling does not prove builtin classmethod binding."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module in (inventory, package)]
    assert actual == [root / 'core/inventory/call_graph.py',
                      root / 'core/analysis/package_callgraph.py']
    pins = tuple(os.environ.get(key) for key in (
        'ANALYSIS_CLASSMETHOD_ROOT', 'ANALYSIS_CLASSMETHOD_INVENTORY_SHA',
        'ANALYSIS_CLASSMETHOD_PACKAGE_SHA'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty classmethod diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in actual] == list(pins[1:])


def _build(class_prefix='', *, module_prefix='', body='cls.run()',
           asynchronous=False, decorated=True, parameter='cls'):
    source = (module_prefix
              + 'class Other:\n    @staticmethod\n    def run(): pass\n'
              + 'class C:\n    @staticmethod\n    def run(): pass\n'
              + ''.join('    ' + line + '\n' for line in class_prefix.splitlines())
              + ('    @classmethod\n' if decorated else '')
              + '    ' + ('async ' if asynchronous else '')
              + f'def caller({parameter}):\n'
              + ''.join('        ' + line + '\n' for line in body.splitlines()))
    raw = inventory.extract_call_graph_python(source)
    wire = raw.to_dict()
    assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
    payload = {'files': [{'path': 'pkg/model.py', 'language': 'python',
        'items': [item.to_dict() for item in PythonExtractor().extract('pkg/model.py', source)],
        'call_graph': wire}]}
    original = copy.deepcopy(payload)
    result = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(result.to_dict()).edges == result.edges
    site = next(site for site in raw.calls
                if site.chain == [parameter, 'run'] and site.caller == 'caller')
    return raw, result, site


def _targets(graph):
    nodes = {node.node_id: node for node in graph.nodes}
    callers = {node.node_id for node in graph.nodes
               if node.class_name == 'C' and node.name == 'C.caller'}
    assert len(callers) == 1, 'fixture must contain the actual C.caller node'
    assert any(node.class_name == 'C' and node.name == 'C.run'
               for node in graph.nodes), 'fixture must expose the actual C.run target'
    return [(nodes[edge.dst].class_name, nodes[edge.dst].name,
             edge.tier, tuple(edge.lines)) for edge in graph.edges
            if edge.src in callers and nodes[edge.dst].name.endswith('.run')]


_CLASS_SHADOWS = [
    'classmethod = staticmethod',
    'classmethod: object = staticmethod',
    'if True:\n    classmethod = staticmethod',
    'from builtins import staticmethod as classmethod',
    'def classmethod(function):\n    return staticmethod(function)',
    'for classmethod in (staticmethod,):\n    pass',
    'match staticmethod:\n    case classmethod:\n        pass',
    'def unused(value=(classmethod := staticmethod)):\n    pass',
    'factory = lambda value=(classmethod := staticmethod): None',
]


@pytest.mark.parametrize('class_prefix', _CLASS_SHADOWS)
@pytest.mark.parametrize('asynchronous', [False, True])
def test_original_package_api_refuses_class_shadowed_descriptor(class_prefix, asynchronous):
    _, graph, site = _build(class_prefix, asynchronous=asynchronous)
    assert _targets(graph) == []
    assert site.receiver_class == 'C', 'keep the original lexical observation'
    assert site.receiver_unbound is True
    assert any(call.chain == ('cls', 'run') and call.line == site.line
               for call in graph.unresolved_calls)


_MODULE_UNCERTAINTY = [
    'classmethod = staticmethod\n',
    'from builtins import staticmethod as classmethod\n',
    'from pkg.unspecified import *\n',
    'globals()["classmethod"] = staticmethod\n',
    'exec("classmethod = staticmethod")\n',
]


@pytest.mark.parametrize('module_prefix', _MODULE_UNCERTAINTY)
def test_module_shadow_or_opaque_namespace_cannot_supply_builtin_identity(module_prefix):
    _, graph, site = _build(module_prefix=module_prefix)
    assert _targets(graph) == []
    assert site.receiver_unbound is True


_CLASS_OPACITY = [
    'namespace = locals()\nnamespace["classmethod"] = staticmethod',
    'exec("classmethod = staticmethod")',
]


@pytest.mark.parametrize('class_prefix', _CLASS_OPACITY)
def test_opaque_class_namespace_declines_builtin_descriptor_proof(class_prefix):
    _, graph, site = _build(class_prefix)
    assert _targets(graph) == []
    assert site.receiver_unbound is True


_POSITIVE_CLASS_NEIGHBORS = [
    '',
    'ordinary = staticmethod',
    'def unused():\n    classmethod = staticmethod',
    'class Inner:\n    classmethod = staticmethod',
    'factory = lambda: (classmethod := staticmethod)',
]


@pytest.mark.parametrize('class_prefix', _POSITIVE_CLASS_NEIGHBORS)
@pytest.mark.parametrize('asynchronous', [False, True])
def test_unshadowed_builtin_and_dormant_local_neighbors_keep_real_method_edge(
        class_prefix, asynchronous):
    _, graph, site = _build(class_prefix, asynchronous=asynchronous)
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


@pytest.mark.parametrize('module_prefix', [
    'def unused():\n    classmethod = staticmethod\n',
    'def unused():\n    exec("classmethod = staticmethod")\n',
])
def test_dormant_module_function_body_does_not_shadow_decorator(module_prefix):
    _, graph, site = _build(module_prefix=module_prefix)
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


def test_caller_body_local_spelling_does_not_change_already_applied_descriptor():
    _, graph, site = _build(body='classmethod = staticmethod\ncls.run()')
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


@pytest.mark.parametrize('class_prefix', [
    'classmethod = staticmethod',
    'namespace = locals()\nnamespace["classmethod"] = staticmethod',
])
def test_direct_ordinary_self_receiver_is_not_disabled_by_descriptor_uncertainty(class_prefix):
    _, graph, site = _build(class_prefix, body='self.run()', decorated=False, parameter='self')
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


def test_negative_receiver_metadata_stays_sticky_on_round_trip():
    raw, _, site = _build('classmethod = staticmethod')
    assert site.receiver_unbound is True
    restored = inventory.FileCallGraph.from_dict(raw.to_dict())
    recovered = next(call for call in restored.calls
                     if call.chain == ['cls', 'run'] and call.caller == 'caller')
    assert recovered.receiver_unbound is True
    assert recovered.receiver_class == 'C'


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in ('ANALYSIS_CLASSMETHOD_ROOT', 'ANALYSIS_CLASSMETHOD_INVENTORY_SHA',
                'ANALYSIS_CLASSMETHOD_PACKAGE_SHA'):
        monkeypatch.delenv(key, raising=False)
    _original_origins.__wrapped__()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for key in ('ANALYSIS_CLASSMETHOD_ROOT', 'ANALYSIS_CLASSMETHOD_INVENTORY_SHA',
                'ANALYSIS_CLASSMETHOD_PACKAGE_SHA'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('ANALYSIS_CLASSMETHOD_INVENTORY_SHA', '')
    with pytest.raises(AssertionError, match='partial or empty'):
        _original_origins.__wrapped__()


_EAGER_NESTED_GLOBAL_WRITES = [
    'global classmethod\nclassmethod = staticmethod',
    'global classmethod\nif True:\n    classmethod = staticmethod',
    'global classmethod\ndel classmethod',
    'global classmethod\nclassmethod = staticmethod\ndel classmethod',
    'global classmethod\nfrom builtins import staticmethod as classmethod',
    'global classmethod\ndef classmethod(function):\n    return staticmethod(function)',
    'global classmethod\nfor classmethod in (staticmethod,):\n    pass',
    'global classmethod\nmatch staticmethod:\n    case classmethod:\n        pass',
    'global classmethod\ndef unused(value=(classmethod := staticmethod)):\n    pass',
    'class Deep:\n    global classmethod\n    classmethod = staticmethod',
]


@pytest.mark.parametrize('inner_body', _EAGER_NESTED_GLOBAL_WRITES)
@pytest.mark.parametrize('asynchronous', [False, True])
def test_eager_nested_class_global_write_cannot_supply_builtin_identity(inner_body, asynchronous):
    prefix = 'class Inner:\n' + '\n'.join('    ' + line for line in inner_body.splitlines())
    _, graph, site = _build(prefix, asynchronous=asynchronous)
    assert _targets(graph) == []
    assert site.receiver_class == 'C'
    assert site.receiver_unbound is True
    assert any(call.chain == ('cls', 'run') and call.line == site.line
               for call in graph.unresolved_calls)


_NESTED_CLASS_DEFERRED_NEIGHBORS = [
    'classmethod = staticmethod',
    'def unused():\n    global classmethod\n    classmethod = staticmethod',
    'def unused():\n    classmethod = staticmethod',
    'def unused():\n    globals()["classmethod"] = staticmethod',
    'factory = lambda: globals().__setitem__("classmethod", staticmethod)',
    'global classmethod\nobserved = classmethod',
    'class Deep:\n    classmethod = staticmethod',
    'observed = [classmethod for classmethod in (1,)]',
    'deferred = (globals().__setitem__("classmethod", staticmethod) for _ in (0,))',
    'observed = (lambda: 1)()',
    'observed = (lambda: (classmethod := staticmethod))()',
]


@pytest.mark.parametrize('inner_body', _NESTED_CLASS_DEFERRED_NEIGHBORS)
def test_nested_local_and_dormant_global_bodies_do_not_write_module_binding(inner_body):
    prefix = 'class Inner:\n' + '\n'.join('    ' + line for line in inner_body.splitlines())
    _, graph, site = _build(prefix)
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


@pytest.mark.parametrize('module_prefix', [
    'def unused():\n    class Inner:\n        global classmethod\n        classmethod = staticmethod\n',
    'def unused():\n    class Inner:\n        globals()["classmethod"] = staticmethod\n',
])
def test_class_inside_dormant_module_function_is_not_eager(module_prefix):
    _, graph, site = _build(module_prefix=module_prefix)
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False


_EAGER_NESTED_NAMESPACE_EFFECTS = [
    'globals()["classmethod"] = staticmethod',
    'exec("classmethod = staticmethod")',
    '(lambda: globals().__setitem__("classmethod", staticmethod))()',
    'updates = [globals().__setitem__("classmethod", staticmethod) for _ in (0,)]',
    'deferred = (x for x in (globals().__setitem__("classmethod", staticmethod),))',
]


@pytest.mark.parametrize('inner_body', _EAGER_NESTED_NAMESPACE_EFFECTS)
def test_eager_nested_namespace_effects_refuse_without_executing_them(inner_body):
    prefix = 'class Inner:\n' + '\n'.join('    ' + line for line in inner_body.splitlines())
    _, graph, site = _build(prefix)
    assert _targets(graph) == []
    assert site.receiver_unbound is True


def test_eager_module_class_global_write_is_not_limited_to_current_outer_class():
    module_prefix = ('class Earlier:\n'
                     '    global classmethod\n'
                     '    classmethod = staticmethod\n')
    _, graph, site = _build(module_prefix=module_prefix)
    assert _targets(graph) == []
    assert site.receiver_unbound is True


def test_eager_nested_global_write_does_not_disable_ordinary_self_context():
    prefix = 'class Inner:\n    global classmethod\n    classmethod = staticmethod'
    _, graph, site = _build(prefix, body='self.run()', decorated=False, parameter='self')
    assert _targets(graph) == [('C', 'C.run', package.TIER_RESOLVED_CONVENTION, (site.line,))]
    assert site.receiver_unbound is False
