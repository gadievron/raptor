"""Native Ruby call facts and source consumer; no Ruby program execution."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as producer
from core.inventory import extractors
from core.analysis import reachability
from core.testing.reachability_state import isolated_reachability_caches

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, graph_sha=None, extractor_sha=None, reach_sha=None):
    modules = ((producer, 'core/inventory/call_graph.py', graph_sha),
               (extractors, 'core/inventory/extractors.py', extractor_sha),
               (reachability, 'core/analysis/reachability.py', reach_sha))
    for module, relative, _ in modules:
        assert Path(module.__file__).resolve() == SRC / relative
    values = (root, graph_sha, extractor_sha, reach_sha)
    if any(v is not None for v in values):
        assert all(v is not None for v in values), 'partial origin pin'
        assert Path(root).resolve() == SRC
        for module, _, expected in modules:
            assert hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv('ANALYSIS_RUBY_CALL_ROOT'), os.getenv('ANALYSIS_RUBY_CALL_GRAPH_SHA'),
            os.getenv('ANALYSIS_RUBY_CALL_EXTRACTOR_SHA'), os.getenv('ANALYSIS_RUBY_CALL_REACH_SHA'))
    with isolated_reachability_caches():
        yield


def _source(body, extra=''):
    return 'def join\n  "main"\nend\n' + extra + 'def caller\n  ' + body + '\nend\ncaller()\n'


def _observe(source):
    graph = producer.extract_call_graph_ruby(source)
    cache = {}
    items = extractors.extract_items('src/app.rb', 'ruby', source, _tree_cache=cache)
    restored = producer.FileCallGraph.from_dict(graph.to_dict())
    result = reachability.function_called({'files': [{'path': 'src/app.rb', 'language': 'ruby',
        'items': [i.to_dict() for i in items], 'call_graph': graph.to_dict()}]}, 'src.app.join')
    return graph, items, cache, restored, result


def test_literal_receiver_cannot_call_the_same_file_bare_function():
    graph, items, cache, restored, result = _observe(_source('[1, 2].join(",")'))
    calls = [c for c in graph.calls if c.caller == 'caller']
    assert cache.get('tree') is not None
    assert {(i.name, i.line_start) for i in items if i.kind == 'function'} == {('join', 1), ('caller', 4)}
    assert not any(c.chain == ['join'] for c in calls)
    assert result.verdict != reachability.Verdict.CALLED
    assert restored.to_dict() == graph.to_dict()
    assert any(c.chain == ['caller'] and c.caller is None for c in graph.calls)


@pytest.mark.parametrize('body,name', [
    ('"value".upcase()', 'upcase'), ('42.abs()', 'abs'),
    ('{:key => 1}.keys()', 'keys'), ('/x/.match("x")', 'match'),
    ('nil&.join()', 'join'), ('([1, 2]).join(",")', 'join'),
], ids=['string', 'integer', 'hash', 'regex', 'safe-navigation', 'parenthesized'])
def test_unrepresentable_receiver_is_never_a_bare_callee(body, name):
    graph = producer.extract_call_graph_ruby(_source(body))
    assert not any(c.caller == 'caller' and c.chain == [name] for c in graph.calls)
    assert any(c.chain == ['caller'] for c in graph.calls)
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


@pytest.mark.parametrize('body', ['[1].join().upcase()', '([1].join()).upcase()'],
                         ids=['direct-chain', 'wrapped-chain'])
def test_unsupported_inner_receiver_does_not_lend_outer_bare_name(body):
    graph = producer.extract_call_graph_ruby(_source(body))
    calls = [c for c in graph.calls if c.caller == 'caller']
    assert not any(c.chain in (['join'], ['upcase'], ['join', 'upcase']) for c in calls)
    assert any(c.chain == ['caller'] for c in graph.calls)


def test_calls_in_refused_receiver_are_still_observed():
    source = _source('[factory()].join(",")', 'def factory\n  1\nend\n')
    graph = producer.extract_call_graph_ruby(source)
    assert any(c.chain == ['factory'] and c.caller == 'caller' for c in graph.calls)
    assert not any(c.chain == ['join'] and c.caller == 'caller' for c in graph.calls)


@pytest.mark.parametrize('body,flag', [
    ('"text".send(:upcase)', producer.INDIRECTION_REFLECT),
    ('"text".instance_eval("1")', producer.INDIRECTION_EVAL),
    ('(String).const_get(:VALUE)', producer.INDIRECTION_IMPORTLIB),
], ids=['send', 'instance-eval', 'const-get'])
def test_refused_receiver_preserves_metaprogramming_uncertainty(body, flag):
    graph = producer.extract_call_graph_ruby(_source(body, 'class String\n VALUE=1\nend\n'))
    assert flag in graph.indirection
    assert any(c.chain == ['caller'] for c in graph.calls)


def test_explicit_literal_require_cannot_mint_a_kernel_import():
    source = _source('"text".require("ghost")',
                     'class String\n def require(name)\n  nil\n end\nend\n')
    graph = producer.extract_call_graph_ruby(source)
    assert graph.imports == {}
    assert not any(c.chain == ['require'] and c.caller == 'caller' for c in graph.calls)
    assert any(c.name == 'String' and ('require', 5) in c.methods for c in graph.classes)


def test_real_bare_call_and_require_are_unchanged():
    graph, items, cache, restored, result = _observe(_source('join()', 'require "json"\n'))
    assert graph.imports == {'json': 'json'}
    assert any(c.chain == ['join'] and c.caller == 'caller' for c in graph.calls)
    assert result.verdict == reachability.Verdict.UNCERTAIN
    assert cache.get('tree') is not None and any(i.name == 'join' for i in items)
    assert restored.to_dict() == graph.to_dict()


@pytest.mark.parametrize('receiver', ['other', 'Foo', 'self', '@service', '@@shared', '$shared'],
                         ids=['identifier', 'constant', 'self', 'instance-variable', 'class-variable', 'global-variable'])
def test_existing_known_receiver_chains_are_preserved(receiver):
    source = ('class Foo\n def self.join\n  "owned"\n end\nend\n'
              'class C\n def initialize\n  @service=Foo\n  @@shared=Foo\n  $shared=Foo\n end\n'
              ' def join\n  "owned"\n end\n def caller\n  other=Foo\n  ' + receiver + '.join()\n end\nend\nC.new.caller()\n')
    graph = producer.extract_call_graph_ruby(source)
    call = next(c for c in graph.calls if c.caller == 'caller' and c.chain[-1] == 'join')
    assert call.chain == [receiver, 'join']
    assert call.receiver_class == ('C' if receiver == 'self' else None)


def test_existing_nested_identifier_chain_is_preserved():
    extra = 'class Service\n def service; self; end\n def join; \"owned\"; end\nend\n'
    graph = producer.extract_call_graph_ruby(_source('other=Service.new; other.service.join()', extra))
    assert any(c.chain == ['other', 'service', 'join'] and c.caller == 'caller' for c in graph.calls)


def test_proc_shorthand_does_not_invent_a_bare_function():
    graph = producer.extract_call_graph_ruby(_source('callback=-> { "owned" }; callback.()'))
    assert not any(c.chain == ['callback'] for c in graph.calls)
    assert any(c.chain == ['caller'] for c in graph.calls)


def test_plain_environment_origin():
    _origin()


@pytest.mark.parametrize('values', [(str(SRC), None, None, None), (None, '0', None, None),
                                   (str(SRC), '0', '0', None)], ids=['root', 'graph', 'missing-reach'])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match='partial origin pin'):
        _origin(*values)


def test_deep_known_receiver_chain_preserves_every_source_component():
    depth = 24
    expression = "service" + ".service()" * depth + ".join()"
    source = _source(expression, "class Service\n  def service; self; end\n  def join; \"known\"; end\nend\n")
    source = source.replace("def caller\n", "def caller(service = Service.new)\n")
    graph = producer.extract_call_graph_ruby(source)
    expected = ["service"] * (depth + 1) + ["join"]
    assert len(source) < 1024
    assert any(c.caller == "caller" and c.chain == expected for c in graph.calls)
    assert not any(c.caller == "caller" and c.chain == ["join"] for c in graph.calls)
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
