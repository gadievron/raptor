"""Opaque edges cannot supply negative reachability authority."""
from core.analysis import _reach_cache as cache
from core.analysis.reachability import (
    InternalFunction, Verdict, _get_or_build_index, callers_of, callees_of,
    entry_reachability, forward_closure, function_called, reverse_closure,
)
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import extract_items
from core.testing.reachability_state import isolated_reachability_caches


def inventory(*sources):
    return {'files': [
        {'path': path, 'language': 'python',
         'call_graph': extract_call_graph_python(source).to_dict(),
         'items': [item.to_dict() for item in extract_items(path, 'python', source)]}
        for path, source in sources
    ]}


def test_nameless_loss_blocks_negative_and_preserves_positive():
    with isolated_reachability_caches():
        inv = inventory(('opaque.py', 'factory()()\n'))
        assert function_called(inv, 'unmentioned.execute').verdict == Verdict.UNCERTAIN
        inv = inventory(('opaque.py', 'factory()()\n'),
                        ('direct.py', 'import unmentioned\nunmentioned.execute()\n'))
        assert function_called(inv, 'unmentioned.execute').verdict == Verdict.CALLED


def test_unresolved_files_roundtrip_without_invented_callers():
    with isolated_reachability_caches():
        inv = inventory(('opaque.py', 'factory()()\n'),
                        ('hidden.py', 'def _hidden():\n    pass\n'))
        target = InternalFunction('hidden.py', '_hidden', 1)
        assert entry_reachability(inv, target) == 'uncertain'
        result = callers_of(inv, target)
        assert result.unresolved_files == ('opaque.py',)
        assert not result.all_callers
        # Incoming loss elsewhere does not taint this source's own outgoing view.
        assert callees_of(inv, target).unresolved_files == ()
        assert reverse_closure(inv, target).unresolved_files == ('opaque.py',)
        assert forward_closure(inv, [target]).unresolved_files == ('opaque.py',)
        index = _get_or_build_index(inv, exclude_test_files=True)
        restored = cache._index_from_jsonable(cache._index_to_jsonable(index))
        assert restored.unresolved_files == {'opaque.py'}


def test_fingerprint_tracks_unresolved_schema():
    inv = inventory(('opaque.py', 'factory()()\n'))
    inv['files'][0]['sha256'] = 'a' * 64
    current = cache.compute_fingerprint(inv)
    inv['files'][0]['call_graph']['unresolved_call_schema'] = 0
    assert cache.compute_fingerprint(inv) != current


def test_actual_entry_path_wins_over_disconnected_loss():
    with isolated_reachability_caches():
        inv = inventory(('opaque.py', 'factory()()\n'),
                        ('hidden.py', 'def _hidden():\n    pass\n\ndef main():\n    _hidden()\n'))
        target = InternalFunction('hidden.py', '_hidden', 1)
        assert entry_reachability(inv, target) == 'reachable'


def test_parse_failure_blocks_negative():
    with isolated_reachability_caches():
        inv = inventory(('broken.py', 'def broken('))
        assert function_called(inv, 'unmentioned.execute').verdict == Verdict.UNCERTAIN


def test_outgoing_loss_reports_the_actual_opaque_source():
    with isolated_reachability_caches():
        inv = inventory(('opaque.py', 'def opaqueCaller():\n    factory()()\n'),
                        ('hidden.py', 'def _hidden():\n    pass\n'))
        source = InternalFunction('opaque.py', 'opaqueCaller', 1)
        assert callees_of(inv, source).unresolved_files == ('opaque.py',)
        assert callees_of(inv, InternalFunction('hidden.py', '_hidden', 1)).unresolved_files == ()
