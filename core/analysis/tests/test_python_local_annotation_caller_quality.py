"""Function-local variable annotations never acquire an eager caller: QUALITY0."""
import ast
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import python_module_callgraph as graphs

_PINS = ('ANALYSIS_LOCAL_ANNOTATION_ROOT', 'ANALYSIS_LOCAL_ANNOTATION_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(graphs.__file__).resolve()
    assert actual == root / 'core/analysis/python_module_callgraph.py'
    values = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in values):
        assert all(values), 'partial local annotation diagnostic pins'
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == values[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _observe(body, *, asynchronous=False):
    source = 'def helper():\n    return int\ndef other():\n    return int\n'
    source += ('async def outer():\n' if asynchronous else 'def outer():\n')
    source += '\n'.join('    ' + line for line in body.splitlines()) + '\n'
    graph = graphs.build_python_module_callgraph(source)
    assert graph is not None
    owner, target = graph.find('outer'), graph.find('helper')
    assert owner is not None and target is not None
    syntax = graph.function_ast('outer')
    assert isinstance(syntax, (ast.FunctionDef, ast.AsyncFunctionDef))
    assert owner.lineno == 5 and target.lineno == 1
    assert graph.import_map == {} and 'helper' not in graph.rebound_names
    assert not graph.namespace_unprovable
    return graph, owner, syntax, {node.name for node in graph.successors(owner)}


def test_original_api_local_annotation_has_no_outer_helper_call():
    _, owner, syntax, edges = _observe('value: helper()')
    assert len(syntax.body) == 1
    annotation = syntax.body[0]
    assert isinstance(annotation, ast.AnnAssign) and annotation.value is None
    assert isinstance(annotation.target, ast.Name) and annotation.target.id == 'value'
    assert isinstance(annotation.annotation, ast.Call)
    assert isinstance(annotation.annotation.func, ast.Name) and annotation.annotation.func.id == 'helper'
    assert annotation.annotation.lineno == annotation.lineno == owner.lineno + 1
    assert edges == set(), 'marked never-evaluated local annotation borrowed outer caller; actual=' + ascii(sorted(edges))


@pytest.mark.parametrize('body, expected', [
    ('value: helper() = other()', {'other'}),
    ('value: helper(); other()', {'other'}),
    ('other()\nvalue: helper()', {'other'}),
    ('value: helper()\nother()', {'other'}),
    ('value: helper(); helper()', {'helper'}),
    ('value: int = helper()', {'helper'}),
    ('value = helper()', {'helper'}),
    ('if True:\n    value: helper()\nother()', {'other'}),
], ids=['eager-RHS','same-line-other','eager-before','eager-after','same-line-same-target',
        'ordinary-annotation-eager-RHS','ordinary-assignment','nested-statement-local-annotation'])
def test_only_local_annotation_expression_is_excluded(body, expected):
    _, _, syntax, edges = _observe(body)
    if ';' in body:
        annotation, eager = syntax.body
        assert isinstance(annotation, ast.AnnAssign) and isinstance(eager, ast.Expr)
        assert annotation.lineno == eager.lineno and annotation.end_col_offset < eager.col_offset
    assert edges == expected


def test_async_local_annotation_still_has_eager_RHS():
    _, _, syntax, edges = _observe('value: helper() = other()', asynchronous=True)
    assert isinstance(syntax, ast.AsyncFunctionDef)
    assert edges == {'other'}


def test_nested_function_owns_only_its_eager_neighbor():
    graph, _, _, edges = _observe('def inner():\n    value: helper()\n    other()\ninner()')
    inner = graph.find('outer.inner')
    assert inner is not None
    assert {node.name for node in graph.successors(inner)} == {'other'}
    assert edges == {'outer.inner'}


def test_method_local_annotation_excludes_only_its_annotation():
    graph, _, _, edges = _observe('class C:\n    def method(self):\n        value: helper() = other()')
    method = graph.find('outer.C.method')
    assert method is not None and method.is_method
    assert {node.name for node in graph.successors(method)} == {'other'}
    assert edges == set()


def test_named_lambda_in_local_annotation_has_no_eager_outer_call():
    _, _, _, edges = _observe('value: (lambda parameter=helper(): parameter)')
    assert edges == set()


def test_named_lambda_outside_annotation_keeps_its_caller():
    graph, _, _, edges = _observe('run = lambda: helper()\nvalue: other()\nrun()')
    run = graph.find('outer.run')
    assert run is not None and isinstance(graph.function_ast('outer.run'), ast.Lambda)
    assert {node.name for node in graph.successors(run)} == {'helper'}
    assert edges == {'outer.run'}


def test_typealias_and_local_annotation_remain_separate_negative_scopes():
    _, _, _, edges = _observe('type Alias = helper()\nvalue: other()')
    assert edges == set()


def test_class_inside_function_retains_ordinary_annotated_RHS():
    _, _, _, edges = _observe('class C:\n    value: int = helper()\nother()')
    assert edges == {'helper', 'other'}


@pytest.mark.parametrize('prefix', ['', 'class Container:\n    '], ids=['module','class'])
def test_module_and_class_annotated_assignment_eager_RHS_stays_original(prefix):
    source = 'class Target:\n    @staticmethod\n    def helper():\n        return int\n'
    source += prefix + 'value: int = Target.helper()\n'
    graph = graphs.build_python_module_callgraph(source)
    assert graph is not None
    target = graph.find('Target.helper')
    assert target is not None and target.is_method
    assert {node.name for node in graph.successors(graph.entry)} == {'Target.helper'}


def test_same_spelled_annotation_target_keeps_local_binding_veto():
    _, _, _, edges = _observe('helper: other()\nhelper()')
    assert edges == set()


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('values', [('x', None), (None, 'x'), ('', 'x'), ('x', '')],
                         ids=['root-only','digest-only','empty-root','empty-digest'])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, values):
    for key, value in zip(_PINS, values):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match='partial local annotation'):
        _origin()
