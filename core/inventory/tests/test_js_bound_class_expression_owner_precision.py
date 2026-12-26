"""Native source owner facts; no JS program is executed."""
from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path

import pytest

import core.inventory.call_graph as graph_module
import core.inventory.extractors as extractor_module
from core.analysis.reachability import Verdict, function_called
from core.inventory.call_graph import FileCallGraph, extract_call_graph_javascript
from core.inventory.extractors import TreeSitterExtractor, extract_items
from core.testing.reachability_state import isolated_reachability_caches

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, graph_sha=None, extractor_sha=None):
    modules = ((graph_module, 'core/inventory/call_graph.py', graph_sha),
               (extractor_module, 'core/inventory/extractors.py', extractor_sha))
    for module, relative, _ in modules:
        assert Path(module.__file__).resolve() == SRC / relative
    values = (root, graph_sha, extractor_sha)
    if any(v is not None for v in values):
        assert all(v is not None for v in values), 'partial origin pin'
        assert Path(root).resolve() == SRC
        for module, _, expected in modules:
            assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv('ANALYSIS_JS_EXPR_ROOT'), os.getenv('ANALYSIS_JS_EXPR_GRAPH_SHA'),
            os.getenv('ANALYSIS_JS_EXPR_EXTRACTOR_SHA'))
    with isolated_reachability_caches():
        yield


def _observe(source):
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    encoded = graph.to_dict()
    restored = FileCallGraph.from_dict(encoded)
    inventory = {'files': [{'path': 'src/app.js', 'language': 'javascript',
                           'items': [item.to_dict() for item in items], 'call_graph': encoded}]}
    result = function_called(inventory, 'src.app.Foo.helper')
    return graph, items, restored, result


def test_bound_class_expression_has_real_owner_and_supported_consumer():
    source = ('const Foo = class {\n'
              '  run() { this.helper(); }\n'
              '  helper() { return 1; }\n'
              '};\n')
    graph, items, restored, result = _observe(source)
    cache = {}
    factory_items = extract_items('src/app.js', 'javascript', source, _tree_cache=cache)
    factory_methods = [i for i in factory_items if i.name in ('run', 'helper')]
    call = next(c for c in graph.calls if c.chain == ['this', 'helper'])
    owners = {(i.name, i.line_start): i.metadata.class_name for i in items}
    assert [(c.name, c.line, c.methods, c.nested) for c in graph.classes] == [
        ('Foo', 1, [('run', 2), ('helper', 3)], False)]
    assert (call.caller, call.line, call.receiver_class, call.receiver_type) == ('run', 2, 'Foo', None)
    assert owners == {('run', 2): 'Foo', ('helper', 3): 'Foo'}
    assert cache.get('tree') is not None
    assert [i.to_dict() for i in factory_methods] == [i.to_dict() for i in items]
    assert restored.to_dict() == graph.to_dict()
    assert result.verdict == Verdict.CALLED
    assert ('src/app.js', 2) in result.evidence


@pytest.mark.parametrize('head', ['class Foo', 'const Foo = class Internal', 'const Foo = class'],
                         ids=['declaration', 'named-expression', 'anonymous-expression'])
def test_real_class_owner_neighbors(head):
    graph, items, restored, result = _observe(head + ' {\n run(){this.helper();}\n helper(){}\n};\n')
    call = next(c for c in graph.calls if c.chain == ['this', 'helper'])
    assert call.receiver_class == 'Foo'
    assert {i.metadata.class_name for i in items} == {'Foo'}
    assert restored.to_dict() == graph.to_dict()
    assert result.verdict == Verdict.CALLED


@pytest.mark.parametrize('body,expected', [
    ('run(){this.helper();}', 'Foo'),
    ('static run(){this.helper();}', 'Foo'),
    ('run(){const f=()=>this.helper();f();}', 'Foo'),
    ('run(){function f(){this.helper();}f();}', None),
    ('run(){const f=function(){this.helper();};f();}', None),
    ('run(){const o={f(){this.helper();}};o.f();}', None),
    ('[this.helper()](){}', None),
], ids=['direct', 'static', 'lexical-arrow', 'nested-declaration', 'nested-expression',
        'object-method', 'computed-header'])
def test_expression_this_execution_context(body, expected):
    graph = extract_call_graph_javascript('const Foo=class {' + body + ' helper(){}};')
    calls = [c for c in graph.calls if c.chain == ['this', 'helper']]
    assert len(calls) == 1
    assert calls[0].receiver_class == expected
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


@pytest.mark.parametrize('expression', [
    'const Inner=class {run(){this.helper();} helper(){}};',
    'return class {run(){this.helper();} helper(){}};',
], ids=['nested-bound', 'unbound'])
def test_nested_expression_never_borrows_outer_owner(expression):
    source = 'class Outer { factory(){' + expression + '} helper(){} }'
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    calls = [c for c in graph.calls if c.chain == ['this', 'helper']]
    owners = {i.metadata.class_name for i in items if i.name == 'run'}
    assert len(calls) == 1
    assert calls[0].receiver_class is None
    assert owners == {None}
    if expression.startswith('const'):
        assert next(c for c in graph.classes if c.name == 'Inner').nested is True


@pytest.mark.parametrize('binding', ['let', 'var'], ids=['let', 'var'])
def test_mutable_expression_binding_is_not_new_positive(binding):
    source = binding + ' Foo=class {run(){this.helper();} helper(){}};'
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    assert next(c for c in graph.calls if c.chain == ['this', 'helper']).receiver_class is None
    assert {i.metadata.class_name for i in items} == {None}


def test_class_expression_heritage_keeps_enclosing_header_context():
    source = 'class Outer {factory(){return class extends this.base() {run(){this.helper();}};} base(){} }'
    graph = extract_call_graph_javascript(source)
    calls = {tuple(c.chain): c.receiver_class for c in graph.calls}
    assert calls[('this', 'base')] == 'Outer'
    assert calls[('this', 'helper')] is None


def test_distinct_bound_classes_keep_physical_owners():
    source = ('const Foo=class {run(){this.helper();} helper(){}};\n'
              'const Bar=class {run(){this.helper();} helper(){}};\n')
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    assert [(c.line, c.receiver_class) for c in graph.calls if c.chain == ['this', 'helper']] == [(1, 'Foo'), (2, 'Bar')]
    assert {(i.line_start, i.metadata.class_name) for i in items} == {(1, 'Foo'), (2, 'Bar')}


def test_plain_environment_origin():
    _origin()


@pytest.mark.parametrize('values', [(str(SRC), None, None), (None, '0', None),
                                   (None, None, '0'), (str(SRC), '0', None),
                                   (str(SRC), None, '0'), (None, '0', '0')],
                         ids=['root', 'graph', 'extractor', 'root-graph', 'root-extractor', 'two-shas'])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match='partial origin pin'):
        _origin(*values)


@pytest.mark.parametrize('prefix', ['// \u03bb\n', '// \\u0061\n', '//' + 'x' * 65536 + '\n'],
                         ids=['non-ascii-root', 'raw-unicode-escape', 'source-cap'])
def test_unverified_expression_root_retains_unknown_owner(prefix):
    source = prefix + 'const Foo=class {run(){this.helper();} helper(){}};'
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    assert next(c for c in graph.calls if c.chain == ['this', 'helper']).receiver_class is None
    assert {i.metadata.class_name for i in items} == {None}


def test_serialized_owner_facts_use_new_manual_generation():
    # Source-only cache protocol check: never import/call the builder API.
    path = SRC / 'core/inventory/builder.py'
    tree = ast.parse(path.read_text())
    values = [n.value.value for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == '_EXTRACTOR_GENERATION' for t in n.targets)
              and isinstance(n.value, ast.Constant)]
    uses = [n for n in ast.walk(tree) if isinstance(n, ast.Name)
            and isinstance(n.ctx, ast.Load) and n.id == '_EXTRACTOR_GENERATION']
    assert len(values) == 1 and isinstance(values[0], str) and values[0]
    fingerprints = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'parse_fingerprint'
                            for t in n.targets)]
    assert any(
        any(isinstance(part, ast.Constant) and part.value == '|extractor='
            for part in ast.walk(value))
        and any(isinstance(part, ast.Name) and isinstance(part.ctx, ast.Load)
                and part.id == '_EXTRACTOR_GENERATION' for part in ast.walk(value))
        for value in fingerprints
    )
    assert uses


@pytest.mark.parametrize('language', ['typescript', 'tsx'], ids=['typescript', 'tsx'])
def test_other_shared_languages_keep_legacy_expression_receiver(language):
    source = 'const Foo=class {run(){this.helper();} helper(){}};'
    graph = extract_call_graph_javascript(source, language=language)
    calls = [c for c in graph.calls if c.chain == ['this', 'helper']]
    assert [(c.name, c.nested) for c in graph.classes] == [('Foo', False)]
    assert len(calls) == 1
    assert calls[0].receiver_class is None
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
