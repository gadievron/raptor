"""Portable inventory gaps retain distinct first owners during path-resolution overlap."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, local
from types import SimpleNamespace

import pytest

from core.audit.assessment_publication import AssessmentOwners
from core.audit.gaps import compute_gaps, _gap_keys, hoist_pins
from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.refutation_source import capture_source_identity
from core.inventory import build_inventory


@pytest.fixture
def actual_url_origins(tmp_path):
    raw = (b'class URL:\n'
           b'    def __init__(self, value):\n'
           b'        self.value = value\n'
           b'\n'
           b'    def replace(self, value):\n'
           b'        return URL(value)\n')
    target = tmp_path / 'source'
    path = target / 'starlette/datastructures.py'
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    output = tmp_path / 'inventory'
    inventory = build_inventory(str(target), str(output), parallel=False)
    gaps = compute_gaps(inventory, [], out_dir=output)
    pins = ['starlette/datastructures.py:URL.__init__',
            'starlette/datastructures.py:URL.replace']
    ordered = hoist_pins(gaps, pins, checklist=inventory)
    chosen = [next(gap for gap in ordered if pin in _gap_keys(gap)) for pin in pins]
    assert [(gap['line_start'], gap['line_end']) for gap in chosen] == [(2, 3), (5, 6)]
    assert all(gap.get('pinned') for gap in chosen)
    identity = capture_source_identity(target, 'starlette/datastructures.py')
    assert identity is not None
    origins = [KnowledgeOrigin('first-owner-race', gap['file'], gap['name'],
                               gap['line_start'], gap['line_end'], identity)
               for gap in chosen]
    out = tmp_path / 'audit'
    out.mkdir()
    return SimpleNamespace(target_path=target, out_dir=out), origins


@pytest.mark.parametrize('same_occurrence', [False, True])
def test_first_owner_overlap_keeps_each_distinct_occurrence(actual_url_origins, monkeypatch, same_occurrence):
    config, origins = actual_url_origins
    if same_occurrence:
        origins = [origins[0], origins[0]]
    registry = AssessmentOwners()
    rendezvous = Barrier(2, timeout=5)
    thread_state = local()
    original_resolve = Path.resolve

    def resolve(path, *args, **kwargs):
        # Both starts must finish their first metadata snapshot before either
        # path resolution returns. No model, callback authority or target runs.
        if path == config.target_path and not getattr(thread_state, 'waited', False):
            thread_state.waited = True
            rendezvous.wait()
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'resolve', resolve)
    with ThreadPoolExecutor(max_workers=2) as workers:
        pending = [workers.submit(registry.begin, origin, f'attempt-{index}', config,
                                  primary_input_required=True)
                   for index, origin in enumerate(origins)]
        owners = [future.result(timeout=10) for future in pending]
    live = [owner for owner in owners if owner is not None]
    assert len(live) == (1 if same_occurrence else 2)
    assert len(registry.current) == len(live)
    for owner in live:
        assert registry.current[owner.occurrence] is owner
        assert config._assessment_publication_owners[owner.occurrence] is owner
        assert owner.primary_input_required is True


def test_map_replacement_during_path_resolution_still_refuses(actual_url_origins, monkeypatch):
    config, origins = actual_url_origins
    registry = AssessmentOwners()
    original_resolve = Path.resolve
    replacement = {}

    def resolve(path, *args, **kwargs):
        if path == config.target_path:
            config._assessment_publication_owners = replacement
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'resolve', resolve)
    assert registry.begin(origins[0], 'changed-map', config, primary_input_required=True) is None
    assert registry.current == {}
    assert config._assessment_publication_owners is replacement


def test_non_dictionary_owner_namespace_still_refuses(actual_url_origins):
    config, origins = actual_url_origins
    registry = AssessmentOwners()
    foreign = object()
    config._assessment_publication_owners = foreign
    assert registry.begin(origins[0], 'foreign-map', config, primary_input_required=True) is None
    assert registry.current == {}
    assert config._assessment_publication_owners is foreign


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
