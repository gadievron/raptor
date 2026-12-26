"""Complete JS bracket-literal targets; no JavaScript program is executed."""
import hashlib
import os
from pathlib import Path
import pytest
from core.inventory import call_graph as graph_module
from core.inventory import extractors as extractor_module
from core.inventory.call_graph import FileCallGraph, INDIRECTION_BRACKET_DISPATCH, extract_call_graph_javascript
from core.inventory.extractors import TreeSitterExtractor, extract_items
SRC = Path(__file__).resolve().parents[3]

def _origin(root=None, graph_sha=None, extractor_sha=None):
    modules = ((graph_module, 'core/inventory/call_graph.py', graph_sha), (extractor_module, 'core/inventory/extractors.py', extractor_sha))
    for module, name, _ in modules:
        assert Path(module.__file__).resolve() == SRC / name
    values = (root, graph_sha, extractor_sha)
    if any((v is not None for v in values)):
        assert all((v is not None for v in values)), 'partial bracket origin pins'
        assert Path(root).resolve() == SRC
        for module, _, expected in modules:
            assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == expected

@pytest.fixture(autouse=True)
def _real_original_modules():
    _origin(os.getenv('ANALYSIS_JS_BRACKET_ROOT'), os.getenv('ANALYSIS_JS_BRACKET_GRAPH_SHA'), os.getenv('ANALYSIS_JS_BRACKET_EXTRACTOR_SHA'))

def _observe(key):
    source = 'function target(){return 1;}\nfunction marker(){}\nconst obj={targetA(){return 2;}};\nfunction invoke(){obj[' + key + ']();marker();}\n'
    graph = extract_call_graph_javascript(source)
    items = TreeSitterExtractor('javascript').extract('src/app.js', source)
    cache = {}
    factory_items = extract_items('src/app.js', 'javascript', source, _tree_cache=cache)
    encoded = graph.to_dict()
    restored = FileCallGraph.from_dict(encoded)
    return (source, graph, items, factory_items, cache, encoded, restored)

def _assert_native_neighbors(observed):
    _source, graph, items, factory, cache, encoded, restored = observed
    assert any((c.chain == ['marker'] and c.caller == 'invoke' for c in graph.calls))
    assert {('target', 1), ('marker', 2), ('invoke', 4)} <= {(item.name, item.line_start) for item in items}
    assert cache.get('tree') is not None
    assert [item.to_dict() for item in factory
            if item.kind == extractor_module.KIND_FUNCTION] == [item.to_dict() for item in items]
    assert [item.to_dict() for item in factory
            if item.kind != extractor_module.KIND_FUNCTION] == [{
                'name': 'obj', 'kind': extractor_module.KIND_GLOBAL,
                'line_start': 3, 'line_end': 3, 'checked_by': []}]
    assert INDIRECTION_BRACKET_DISPATCH in graph.indirection
    assert restored.to_dict() == encoded

def test_escaped_literal_key_cannot_export_its_first_fragment_as_target():
    observed = _observe('"target\\x41"')
    _assert_native_neighbors(observed)
    _source, graph, _items, _factory, _cache, encoded, restored = observed
    assert graph.getattr_targets == set()
    assert 'target' not in encoded.get('getattr_targets', [])
    assert restored.getattr_targets == set()

@pytest.mark.parametrize('key', ['"target\\x41"', '"target\\u0041"', '"target\\\\A"', '"target\\"A"', '"target\\\nA"'], ids=['hex', 'unicode', 'backslash', 'quote', 'line-continuation'])
def test_escaped_keys_remain_opaque_without_partial_known_names(key):
    observed = _observe(key)
    _assert_native_neighbors(observed)
    graph = observed[1]
    assert graph.getattr_targets == set()
    assert INDIRECTION_BRACKET_DISPATCH in graph.indirection

@pytest.mark.parametrize('key,expected', [('"target"', 'target'), ("'target'", 'target'), ('"café"', 'café')], ids=['double', 'single', 'unicode-content'])
def test_complete_plain_literal_keys_preserve_existing_targets(key, expected):
    observed = _observe(key)
    _assert_native_neighbors(observed)
    assert observed[1].getattr_targets == {expected}
    assert observed[6].getattr_targets == {expected}

@pytest.mark.parametrize('key', ['name', '"target"+"A"', '`target${name}`'], ids=['dynamic', 'concatenation', 'template'])
def test_unmodeled_key_expressions_keep_opaque_dispatch(key):
    observed = _observe(key)
    _assert_native_neighbors(observed)
    assert observed[1].getattr_targets == set()

def test_ordinary_direct_call_identity_is_unchanged():
    graph = extract_call_graph_javascript('function target(){}\nfunction invoke(){target();}\n')
    assert [(c.chain, c.caller, c.line) for c in graph.calls] == [(['target'], 'invoke', 2)]
    assert graph.getattr_targets == set()
    assert INDIRECTION_BRACKET_DISPATCH not in graph.indirection

def test_ordinary_origin_without_diagnostic_pins():
    _origin()

@pytest.mark.parametrize('values', [(str(SRC), None, None), (None, '0', None), (None, None, '0')], ids=['root-only', 'graph-only', 'extractor-only'])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match='partial bracket origin pins'):
        _origin(*values)
