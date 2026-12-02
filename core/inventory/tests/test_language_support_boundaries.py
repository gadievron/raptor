"""A parsed language and a heuristic fallback make different promises."""

import pytest

from core.inventory import build_inventory
from core.inventory import extractors
from core.inventory.call_graph import _extractor_for, extract_call_graph_cpp
from core.inventory.languages import detect_language


@pytest.mark.parametrize('language,source', [
    ('rust', 'const MESSAGE: &str = "fn phantom(";\n'),
    ('swift', 'let message = "func phantom("\n'),
    ('javascript', 'const message = "function phantom(";\n'),
])
def test_clean_empty_parse_never_invents_a_regex_function(language, source):
    parser = extractors._ts_parser_for(language)
    if parser is None:
        pytest.skip(f'{language} grammar not installed')
    assert not parser.parse(source.encode()).root_node.has_error
    cache = {}
    items = extractors.extract_items('example', language, source, _tree_cache=cache)
    assert not [item for item in items if item.kind == 'function']
    assert cache['extraction']['backend'] == 'tree-sitter'






@pytest.mark.parametrize('path,language', [('worker.mts', 'typescript'), ('worker.cts', 'typescript'),
                                         ('worker.pyw', 'python'), ('worker.C', 'cpp')])
def test_supported_variants_route_to_their_existing_language(path, language):
    assert detect_language(path) == language


def test_capital_c_graph_loader_uses_cpp_not_c():
    assert _extractor_for('.C') is extract_call_graph_cpp


def test_regex_only_inventory_discloses_heuristic_support(tmp_path):
    target = tmp_path / 'source'
    target.mkdir()
    (target / 'script.sh').write_text('#!/bin/sh\nrun() { echo hello; }\nrun\n')
    inventory = build_inventory(str(target), str(tmp_path / 'out'), parallel=False)
    assert inventory['files'][0]['extraction']['backend'] == 'regex'
    assert any('shell: regex-only' in limitation for limitation in inventory['limitations'])


@pytest.mark.parametrize('language,source,names', [
    ('csharp', 'class C { int Secret { get { return Read(); } set { Write(value); } } }',
     {'C::Secret.get', 'C::Secret.set'}),
    ('swift', 'struct Api { var value: Int { get { return read() } set { write(newValue) } } }',
     {'Api::value.get', 'Api::value.set'}),
    ('kotlin', 'class Api {\nvar value: Int = 0\nget() = read()\nset(v) { write(v) }\n}\n',
     {'Api::value.get', 'Api::value.set'}),
])
def test_executable_accessors_are_independent_review_units(language, source, names):
    parser = extractors._ts_parser_for(language)
    if parser is None:
        pytest.skip(f'{language} grammar not installed')
    assert not parser.parse(source.encode()).root_node.has_error
    items = extractors.extract_items('example', language, source)
    assert {item.name for item in items if item.kind == 'function'} == names


@pytest.mark.parametrize('language,source', [
    ('ruby', 'system(ARGV[0])\n'), ('lua', 'os.execute(arg[1])\n'),
    ('java', 'class C { static { run(); } }'),
    ('javascript', 'class C { static { run(); } }'),
])
def test_non_function_execution_has_a_named_review_unit(language, source):
    parser = extractors._ts_parser_for(language)
    if parser is None:
        pytest.skip(f'{language} grammar not installed')
    assert not parser.parse(source.encode()).root_node.has_error
    items = extractors.extract_items('example', language, source)
    assert any(item.kind == 'top_level' for item in items)





def test_bare_coverage_api_cannot_mark_same_named_methods_together():
    from core.inventory import update_coverage
    inventory = {'files': [{'path': 'api.py', 'items': [
        {'name': 'read', 'kind': 'function', 'metadata': {'class_name': 'A'}, 'checked_by': []},
        {'name': 'read', 'kind': 'function', 'metadata': {'class_name': 'B'}, 'checked_by': []},
    ]}]}
    update_coverage(inventory, [{'file': 'api.py', 'function': 'read'}], 'understand:map')
    first, second = inventory['files'][0]['items']
    assert first['checked_by'] == second['checked_by'] == []
    update_coverage(inventory, [{'file': 'api.py', 'function': 'read', 'class': 'A'}], 'understand:map')
    assert first['checked_by'] == ['understand:map'] and second['checked_by'] == []


def test_refused_named_span_is_disclosed_while_other_items_survive(monkeypatch):
    if extractors._ts_parser_for('rust') is None:
        pytest.skip('Rust grammar not installed')
    original = extractors.TreeSitterExtractor._extract_function
    def refuse_one(self, node, *args, **kwargs):
        if node.child_by_field_name('name').text == b'bad':
            raise RuntimeError('metadata unavailable')
        return original(self, node, *args, **kwargs)
    monkeypatch.setattr(extractors.TreeSitterExtractor, '_extract_function', refuse_one)
    cache = {}
    items = extractors.extract_items('api.rs', 'rust', 'fn bad() {}\nfn good() {}\n', _tree_cache=cache)
    assert any(item.name == 'good' for item in items)
    assert 'functions' in cache['extraction']['failed_phases']


def test_bare_coverage_name_is_ambiguous_between_module_and_method():
    from core.inventory import update_coverage
    inventory = {'files': [{'path': 'api.py', 'items': [
        {'name': 'read', 'kind': 'function', 'checked_by': []},
        {'name': 'read', 'kind': 'function', 'metadata': {'class_name': 'Api'}, 'checked_by': []},
    ]}]}
    update_coverage(inventory, [{'file': 'api.py', 'function': 'read'}], 'understand:map')
    assert all(not item['checked_by'] for item in inventory['files'][0]['items'])




def test_ruby_module_execution_is_not_hidden_by_method_bodies():
    parser = extractors._ts_parser_for('ruby')
    if parser is None:
        pytest.skip('Ruby grammar not installed')
    source = 'module M\n system(ARGV[0])\n def f\n  hidden()\n end\nend\n'
    assert not parser.parse(source.encode()).root_node.has_error
    items = extractors.extract_items('module.rb', 'ruby', source)
    assert any(i.kind == 'top_level' for i in items)
    pure = 'module M\n def self.f\n  hidden()\n end\nend\n'
    assert not any(i.kind == 'top_level' for i in extractors.extract_items('module.rb', 'ruby', pure))




def test_bare_graph_walk_includes_recognised_shebangs(tmp_path):
    from core.inventory.call_graph import iter_call_graph_candidates, load_call_graphs
    (tmp_path / 'worker').write_text('#!/usr/bin/python3\ndef run():\n helper()\n')
    candidates = iter_call_graph_candidates(tmp_path)
    assert [relative for relative, _, _ in candidates] == ['worker']
    graph = load_call_graphs(tmp_path)['worker']
    assert any(call.chain == ['helper'] for call in graph.calls)


