"""Actual source-policy builder controls, without live runtime custody grants.

Keep the maintained required/unsupported lists intact. Temporary copies are
source-byte fixtures only: no optional module is imported or installed and no
runtime factory, SDK, accounting owner or native backend is activated here.
"""
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[3]
HOOKS = "core/audit/knowledge_resume_runtime_hooks.py"
FULL = "core/audit/full_member_requests.py"
SOURCE_COUNT = 182
ABSENCE_COUNT = 20
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_AGGREGATE_BYTES = 16 * 1024 * 1024


class BoundedSources:
    """One bounded pass through the actual fixed source list, no retained FDs."""

    def __init__(self, names):
        self.names = frozenset(names)
        self.reads = []
        self.total = 0

    def __call__(self, root, name, maximum):
        assert name in self.names
        assert name not in self.reads and len(self.reads) < SOURCE_COUNT
        assert maximum == MAX_SOURCE_BYTES
        remaining = MAX_AGGREGATE_BYTES - self.total
        limit = min(maximum, remaining)
        with (root / name).open("rb") as stream:
            raw = stream.read(limit + 1)
        assert len(raw) <= limit, "selected source exceeds per-file or aggregate budget"
        self.total += len(raw)
        self.reads.append(name)
        return raw


@pytest.fixture
def policy_sources():
    # Import the actual builder, not an extracted/recompiled function view.
    from core.audit import knowledge_resume_normal as normal

    required = normal._CORE_REQUIRED_POLICY_NAMES
    unsupported = normal._CORE_UNSUPPORTED_POLICY_NAMES
    assert type(required) is tuple and len(required) == SOURCE_COUNT
    assert type(unsupported) is tuple and len(unsupported) == ABSENCE_COUNT
    assert len(set(required)) == SOURCE_COUNT and len(set(unsupported)) == ABSENCE_COUNT
    assert HOOKS in required and FULL in unsupported
    assert set(required).isdisjoint(unsupported)
    for name in (*required, *unsupported):
        path = Path(name)
        assert not path.is_absolute() and ".." not in path.parts
    yield normal, required, unsupported
    assert normal._CORE_REQUIRED_POLICY_NAMES is required
    assert normal._CORE_UNSUPPORTED_POLICY_NAMES is unsupported


@pytest.fixture
def copied_sources(policy_sources, tmp_path):
    _, required, unsupported = policy_sources
    root = tmp_path / "selected-source-bytes"
    reader = BoundedSources(required)
    for name in required:
        raw = reader(ROOT, name, MAX_SOURCE_BYTES)
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            assert stream.write(raw) == len(raw)
    assert reader.reads == list(required)
    assert all(not (root / name).exists() for name in unsupported)
    return root


def _build(normal, required, root):
    reader = BoundedSources(required)
    policy = {"max_model_calls": 2}
    material = normal._selected_policy_material(
        SimpleNamespace(_knowledge_checkpoint_policy="bc63-core-v1"),
        root, reader, policy,
    )
    assert reader.reads == list(required)
    assert material[3] is policy
    return material


def test_actual_policy_binds_every_selected_source_and_absent_family(policy_sources):
    normal, required, unsupported = policy_sources
    material = _build(normal, required, ROOT)
    fresh = BoundedSources(required)
    expected = [(name, hashlib.sha256(fresh(ROOT, name, MAX_SOURCE_BYTES)).hexdigest())
                for name in required]
    assert material[0] == "knowledge-request-consumption-policy-bc63-core-v1"
    assert material[1] == expected and len(material[1]) == SOURCE_COUNT
    assert material[2] == [[name, "ABSENT_UNIMPLEMENTED_FAMILY"] for name in unsupported]
    assert len(material[2]) == ABSENCE_COUNT
    assert dict(material[1])[HOOKS] == dict(expected)[HOOKS]


def test_complete_source_copy_refuses_present_full_family_before_reads(
        policy_sources, copied_sources):
    normal, required, _ = policy_sources
    marker = copied_sources / FULL
    with marker.open("xb") as stream:
        stream.write(b"unsupported-family presence fixture; never imported\n")
    reader = BoundedSources(required)
    with pytest.raises(ValueError, match="^resume_core_unsupported_policy_family_present$"):
        normal._selected_policy_material(
            SimpleNamespace(_knowledge_checkpoint_policy="bc63-core-v1"),
            copied_sources, reader, {},
        )
    assert reader.reads == [] and reader.total == 0


def test_complete_source_copy_tracks_changed_hooks_bytes(policy_sources, copied_sources):
    normal, required, _ = policy_sources
    before = _build(normal, required, copied_sources)
    hooks = copied_sources / HOOKS
    with hooks.open("ab") as stream:
        stream.write(b"\n# owned policy source-byte change\n")
    after = _build(normal, required, copied_sources)
    assert before[0] == after[0] and before[2] == after[2]
    assert before[3] == after[3]
    changed = [name for (name, old), (same, new) in zip(before[1], after[1], strict=True)
               if name == same and old != new]
    assert changed == [HOOKS]
    fresh = BoundedSources(required)
    assert dict(after[1])[HOOKS] == hashlib.sha256(
        fresh(copied_sources, HOOKS, MAX_SOURCE_BYTES)).hexdigest()
