"""Discarded expressions remain bounded static extraction evidence."""
import hashlib

import pytest

from core.inventory import call_graph as cg


def test_python_discarded_dispatch_and_provenance():
    source = '# é\n\ndef run():\n    factory()()\n    factory().execute()\n'
    graph = cg.extract_call_graph_python(source)
    assert len(graph.unresolved_call_observations) == 2
    assert graph.unresolved_source_sha256 == hashlib.sha256(source.encode()).hexdigest()
    assert not graph.unresolved_parse_incomplete
    for site in graph.unresolved_call_observations:
        assert source.encode()[site['start_byte']:site['end_byte']] in (
            b'factory()()', b'factory().execute()')
        assert site['caller'] == 'run'
    assert cg.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    assert cg.FileCallGraph.from_dict({}).unresolved_call_observations == []


def test_python_modeled_dispatch_retained():
    graph = cg.extract_call_graph_python('getattr(obj, "execute")()\nHANDLERS[key]()\nplain()\n')
    assert not graph.unresolved_call_observations
    assert 'unresolved_call' not in graph.indirection
    assert graph.getattr_calls
    assert graph.subscript_calls


def test_python_loss_bound_and_parse_failure(monkeypatch):
    monkeypatch.setattr(cg, '_UNRESOLVED_CALL_CAP', 1)
    graph = cg.extract_call_graph_python('factory()()\nfactory()()\n')
    assert len(graph.unresolved_call_observations) == 1
    assert graph.unresolved_calls_omitted == 1
    assert cg.extract_call_graph_python('def broken(').unresolved_parse_incomplete


@pytest.mark.parametrize(('extractor', 'source'), [
    ('javascript', 'function run() { factory()(); }'),
    ('javascript', 'function run() { obj[key](); }'),
    ('typescript', 'function run(): void { factory()(); }'),
    ('tsx', 'function Run() { factory()(); return <div/>; }'),
    ('java', 'class Main { void run() { factory().execute(); } }'),
    ('c', 'void run(void) { factory()(); }'),
    ('scala', 'object Main { def run() = factory()() }'),
    ('kotlin', 'fun run() { factory()() }'),
    ('swift', 'func run() { factory()() }'),
])
def test_tree_sitter_discarded_dispatch(extractor, source):
    grammar = 'javascript' if extractor in ('typescript', 'tsx') else extractor
    pytest.importorskip('tree_sitter_' + ('typescript' if extractor in ('typescript', 'tsx') else grammar))
    if extractor in ('typescript', 'tsx'):
        graph = cg.extract_call_graph_javascript(source, extractor)
    else:
        graph = getattr(cg, 'extract_call_graph_' + extractor)(source)
    assert not graph.unresolved_parse_incomplete
    assert graph.unresolved_call_observations
    assert graph.unresolved_source_sha256 == hashlib.sha256(source.encode()).hexdigest()
    for site in graph.unresolved_call_observations:
        assert 0 <= site['start_byte'] < site['end_byte'] <= len(source.encode())


def test_javascript_literal_and_direct_calls_preserved():
    pytest.importorskip('tree_sitter_javascript')
    graph = cg.extract_call_graph_javascript('obj["execute"](); direct();')
    assert not graph.unresolved_call_observations
    assert 'execute' in graph.getattr_targets
    assert any(call.chain == ['direct'] for call in graph.calls)


def test_both_loss_namespaces_roundtrip_and_retained_budget():
    import json
    from dataclasses import replace
    source = "package owned\nfunc ͺName(){ leaf() }\nfunc Clean(){ known() }\n"
    pytest.importorskip("tree_sitter_go")
    graph = cg.extract_call_graph_go(source)
    assert graph.unresolved_calls and graph.unresolved_call_observations
    assert isinstance(graph.unresolved_calls[0], cg.UnresolvedCallSite)
    assert type(graph.unresolved_call_observations[0]) is dict
    encoded = json.loads(json.dumps(graph.to_dict()))
    restored = cg.FileCallGraph.from_dict(encoded)
    assert restored.to_dict() == encoded
    assert restored.unresolved_calls[0].caller_unknown
    assert restored.unresolved_call_observations[0]["caller_status"] == "unknown"
    assert [(call.caller, call.chain) for call in restored.calls] == [("Clean", ["known"])]
    full = cg._estimate_call_graph_bytes(restored)
    assert full > cg._estimate_call_graph_bytes(replace(restored, unresolved_calls=[]))
    assert full > cg._estimate_call_graph_bytes(replace(restored, unresolved_call_observations=[]))
    assert full > cg._estimate_call_graph_bytes(replace(restored, quality_losses={}))
    long_status = replace(restored.calls[0], caller_status="known" * 1000,
                          callee_status="known" * 1000)
    assert cg._estimate_call_graph_bytes(replace(restored, calls=[long_status])) > full


def test_preunion_cache_version_and_both_loss_absence_union():
    from core.analysis import _reach_cache
    from core.analysis.reachability import _unresolved_call_loss
    # Later semantic barriers retain the union introduced by version 29.
    assert _reach_cache._CACHE_VERSION >= 29
    assert _reach_cache._HEADER_MAGIC == (
        f"RAPTOR-REACHABILITY-CACHE-V{_reach_cache._CACHE_VERSION}\n".encode("ascii"))
    assert _unresolved_call_loss({"unresolved_calls": [{"caller_unknown": True}]})
    assert _unresolved_call_loss({"unresolved_call_observations": [{"reason": "opaque"}]})
    assert not _unresolved_call_loss({"unresolved_calls": [], "unresolved_call_observations": []})
