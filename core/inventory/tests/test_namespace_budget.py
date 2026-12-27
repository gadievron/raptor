"""Namespace output must consume the actual maintained retained graph budget."""
import json
import logging

import pytest

from core.inventory import call_graph as graph
from core.inventory.tests.test_call_graph_budget import _deep_size


@pytest.mark.parametrize('wide', [False, True], ids=['ascii', 'wide-identifier'])
def test_real_namespace_payload_trips_budget_without_losing_small_sibling(tmp_path, caplog, wide):
    pytest.importorskip('tree_sitter_cpp')
    name = ('Ω' if wide else 'x') * 400
    dense = '\n'.join(f'namespace N{i}_{name} {{ void leaf{i}() {{}} }}' for i in range(160))
    actual = graph.extract_call_graph_cpp(dense)
    assert actual.symbol_schema == 2 and actual.lookup_complete
    assert len(actual.definitions) == 160 and actual.scopes and not actual.calls
    # Independent deep-size oracle over actual parser-produced records; this
    # budget is not calculated by the estimator being tested.
    retained = _deep_size((actual.scopes, actual.definitions, actual.excluded_regions))
    assert retained > 200_000
    budget = retained // 2
    (tmp_path / 'dense.cpp').write_text(dense)
    (tmp_path / 'small.cpp').write_text('void small() {}\n')
    checklist = {'files': [{'path': 'dense.cpp', 'language': 'cpp'},
                           {'path': 'small.cpp', 'language': 'cpp'}]}
    with caplog.at_level(logging.WARNING, logger='core.inventory.call_graph'):
        kept = graph.load_call_graphs(tmp_path, checklist, max_total_bytes=budget)
    assert set(kept) == {'small.cpp'}
    assert kept['small.cpp'].definitions[0]['qualified_name'] == 'small'
    assert 'retained-byte budget' in caplog.text and 'dense.cpp' in caplog.text


@pytest.mark.parametrize('language,source', [
    ('cpp', 'namespace Outer { void leaf() {} void Caller() { leaf(); } }'),
    ('csharp', 'namespace Outer { class C { void Leaf() {} void Caller() { Leaf(); } } }'),
    ('php', '<?php namespace Outer; function leaf() {} function Caller() { leaf(); }'),
    ('ruby', 'module Outer; def leaf; end; def caller; leaf(); end; end'),
])
def test_real_symbol_graph_roundtrip_and_retained_data_are_charged(language, source):
    pytest.importorskip('tree_sitter_' + ('c_sharp' if language == 'csharp' else language))
    extractor = getattr(graph, 'extract_call_graph_' + language)
    original = extractor(source)
    assert original.scopes and original.definitions and original.calls
    assert all(call.scope_id and call.caller_definition_id for call in original.calls)
    data = json.loads(json.dumps(original.to_dict()))
    restored = graph.FileCallGraph.from_dict(data)
    assert restored.to_dict() == data
    retained = _deep_size((restored.scopes, restored.definitions, restored.excluded_regions))
    assert graph._estimate_call_graph_bytes(restored) >= retained
    assert restored.calls[0].scope_id == original.calls[0].scope_id
    assert restored.calls[0].start_byte == original.calls[0].start_byte
    assert restored.calls[0].lookup_mode == original.calls[0].lookup_mode


def test_go_unresolved_events_remain_charged_and_roundtrip():
    pytest.importorskip('tree_sitter_go')
    original = graph.extract_call_graph_go('package owned\nfunc Caller() { factory()() }\n')
    assert original.unresolved_calls and original.calls
    restored = graph.FileCallGraph.from_dict(json.loads(json.dumps(original.to_dict())))
    assert restored.to_dict() == original.to_dict()
    assert graph._estimate_call_graph_bytes(restored) > graph._estimate_call_graph_bytes(graph.FileCallGraph())
    assert graph.INDIRECTION_UNRESOLVED_CALL in restored.indirection


def test_symbol_meter_refuses_foreign_size_and_metaclass_callbacks():
    callbacks = []

    class Meta(type):
        def __eq__(cls, other):
            callbacks.append('equality')
            return False

    class Foreign(metaclass=Meta):
        def __sizeof__(self):
            callbacks.append('size')
            return 0

    with pytest.raises(TypeError, match='Unsupported nonliteral symbol metadata'):
        graph._est_symbol_payload(([{'physical': Foreign()}],))
    assert callbacks == []
