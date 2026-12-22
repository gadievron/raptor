"""Eager module defaults are observations, never their function's body edges."""
import copy
import hashlib

import pytest

from core.analysis import reachability as reach
from core.analysis import _reach_cache as cache
from core.inventory.call_graph import FileCallGraph, extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.inventory import builder
from core.testing.reachability_state import isolated_reachability_caches


def record(path, text):
    return {'path': path, 'language': 'python',
            'sha256': hashlib.sha256(text.encode()).hexdigest(),
            'items': [item.to_dict() for item in PythonExtractor().extract(path, text)],
            'call_graph': extract_call_graph_python(text).to_dict()}


def inventory(text):
    return {'files': [record('header.py', 'def run():\n    pass\n'),
                      record('body.py', 'def run():\n    pass\n'),
                      record('caller.py', text)]}


PREFIX = 'from __future__ import annotations\nimport header as annotation\nimport body as actual\n'


@pytest.fixture(autouse=True)
def owned_memory_caches(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "_CACHE_DIR", tmp_path / "owned-graph-cache")
    with isolated_reachability_caches():
        yield


def test_eager_default_is_called_without_becoming_the_named_body_callee():
    inv = inventory(PREFIX + 'def entry(value=annotation.run()):\n    actual.run()\n')
    assert reach.function_called(inv, 'header.run').verdict is reach.Verdict.CALLED, 'eager module default lost its observed imported call'
    source = reach.InternalFunction('caller.py', 'entry', 4)
    assert reach.callees_of(inv, source).definitive == (reach.InternalFunction('body.py', 'run', 1),)
    graph = inv['files'][-1]['call_graph']
    assert graph['scoped_import_calls'][0]['import_target'] == ''
    assert graph['calls'][0].get('python_eager_default_import') == 'header.run'


@pytest.mark.parametrize('definition', [
    'def entry(*, value=annotation.run()):\n    actual.run()\n',
    'async def entry(value=annotation.run()):\n    actual.run()\n',
    'def entry(annotation=annotation.run()):\n    actual.run()\n',
])
def test_supported_default_kinds_use_module_binding_not_new_parameter_binding(definition):
    inv = inventory(PREFIX + definition)
    assert reach.function_called(inv, 'header.run').verdict is reach.Verdict.CALLED
    assert reach.callees_of(inv, reach.InternalFunction('caller.py', 'entry', 4)).definitive == (reach.InternalFunction('body.py', 'run', 1),)


def test_deferred_annotation_does_not_gain_eager_observation():
    inv = inventory(PREFIX + 'def entry(value: annotation.run() = None):\n    actual.run()\n')
    assert reach.function_called(inv, 'header.run').verdict is not reach.Verdict.CALLED
    assert all('python_eager_default_import' not in call for call in inv['files'][-1]['call_graph']['calls'])


def test_formal_shadow_body_still_refuses_flat_import_binding():
    inv = inventory(PREFIX + 'def entry(annotation):\n    annotation.run()\n')
    assert reach.function_called(inv, 'header.run').verdict is not reach.Verdict.CALLED
    assert reach.InternalFunction('header.py', 'run', 1) not in reach.callees_of(inv, reach.InternalFunction('caller.py', 'entry', 4)).definitive


@pytest.mark.parametrize('text', [
    PREFIX + 'annotation = object()\ndef entry(value=annotation.run()):\n    actual.run()\n',
    PREFIX + 'def outer():\n    def entry(value=annotation.run()):\n        actual.run()\n',
    PREFIX + 'class Owner:\n    def entry(value=annotation.run()):\n        actual.run()\n',
    PREFIX + 'def entry(value=lambda: annotation.run()):\n    actual.run()\n',
])
def test_written_nested_class_and_deferred_lambda_contexts_have_no_new_positive_fact(text):
    graph = inventory(text)['files'][-1]['call_graph']
    assert all('python_eager_default_import' not in call for call in graph['calls'])


@pytest.mark.parametrize('damage', ['missing', 'empty', 'wrong-type', 'oversize', 'wrong-target', 'wrong-row', 'loss'])
def test_missing_mismatched_and_incomplete_positive_data_fail_closed(damage):
    inv = inventory(PREFIX + 'def entry(value=annotation.run()):\n    actual.run()\n')
    graph = inv['files'][-1]['call_graph']
    if damage == 'missing':
        graph['calls'][0].pop('python_eager_default_import', None)
    elif damage == 'empty':
        graph['calls'][0]['python_eager_default_import'] = ''
    elif damage == 'wrong-type':
        graph['calls'][0]['python_eager_default_import'] = ['header.run']
    elif damage == 'oversize':
        graph['calls'][0]['python_eager_default_import'] = 'x' * 4097
    elif damage == 'wrong-target':
        graph['calls'][0]['python_eager_default_import'] = 'other.run'
    elif damage == 'wrong-row':
        graph['scoped_import_calls'][0]['line'] += 1
    else:
        graph['scoped_import_loss'] = True
    assert reach.function_called(inv, 'header.run').verdict is not reach.Verdict.CALLED


def test_real_serialization_preserves_positive_default_and_body_negative_separately():
    inv = inventory(PREFIX + 'def entry(value=annotation.run()):\n    actual.run()\n')
    graph = inv['files'][-1]['call_graph']
    restored = FileCallGraph.from_dict(copy.deepcopy(graph)).to_dict()
    assert restored['calls'][0].get('python_eager_default_import') == 'header.run'
    assert restored['scoped_import_calls'][0]['import_target'] == ''
    inv['files'][-1]['call_graph'] = restored
    assert reach.function_called(inv, 'header.run').verdict is reach.Verdict.CALLED
    assert reach.callees_of(inv, reach.InternalFunction('caller.py', 'entry', 4)).definitive == (reach.InternalFunction('body.py', 'run', 1),)


def test_generator_default_body_stays_deferred_but_first_iterable_is_eager():
    deferred = inventory(PREFIX + 'def entry(value=(annotation.run() for x in range(1))):\n    actual.run()\n')
    assert reach.function_called(deferred, 'header.run').verdict is not reach.Verdict.CALLED
    assert all('python_eager_default_import' not in call for call in deferred['files'][-1]['call_graph']['calls'] if call['chain'] == ['annotation', 'run'])
    eager = inventory(PREFIX + 'def entry(value=(x for x in annotation.run())):\n    actual.run()\n')
    assert reach.function_called(eager, 'header.run').verdict is reach.Verdict.CALLED
    assert reach.callees_of(eager, reach.InternalFunction('caller.py', 'entry', 4)).definitive == (reach.InternalFunction('body.py', 'run', 1),)


def test_new_optional_call_slot_and_payload_are_charged_by_existing_estimator():
    import sys
    from core.inventory.call_graph import CallSite, _est_call_sites
    target = 'package_' + 'π' * 2048 + '.run'
    empty = CallSite(1, ['annotation', 'run'], caller='entry')
    bound = CallSite(1, ['annotation', 'run'], caller='entry', python_eager_default_import=target)
    assert _est_call_sites([bound]) - _est_call_sites([empty]) >= sys.getsizeof(target)
    assert _est_call_sites([empty]) >= sys.getsizeof(empty)


def test_functional_producer_generation_changes_the_existing_reach_cache_identity():
    marker = 'python-eager-default-import-observation-v1'
    generation = builder._EXTRACTOR_GENERATION
    tokens = generation.split(';')
    assert tokens.count(marker) == 1, 'eager-default stored facts require one producer invalidator'
    legacy = ';'.join(token for token in tokens if token != marker)
    inv = inventory(PREFIX + 'def entry(value=annotation.run()):\n    actual.run()\n')
    inv['parse_fingerprint'] = 'fixture|extractor=' + legacy
    old = cache.compute_fingerprint(inv)
    inv['parse_fingerprint'] = 'fixture|extractor=' + generation
    new = cache.compute_fingerprint(inv)
    assert old is not None and new is not None and old != new
    assert cache.compute_fingerprint(inv) == new
