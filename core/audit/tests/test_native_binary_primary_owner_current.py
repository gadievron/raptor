"""Original owner-current identities; DATA shape never grants native proof."""
from copy import copy
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.audit import orchestrator as orch, original_panel_handoff as panel
from core.audit import ordinary_primary_publication as publication
from core.audit.assessment_publication import AssessmentOwners
from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.refutation_source import capture_source_identity
from core.audit.tests import test_original_native_binary_pipeline as original
from core.audit.tests.test_original_native_binary_pipeline import (
    caps, owned_executable_bytes as owned_executable_bytes,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.parametrize('line', [1, 0, -1, False, True])
def test_actual_public_source_owner_keeps_positive_source_line_requirement(tmp_path, line):
    # Actual original public owner factory, not a fabricated native receipt.
    (tmp_path / 'unit.c').write_text('int f(void) { return 0; }\n')
    identity = capture_source_identity(tmp_path, 'unit.c')
    assert identity is not None
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'out')
    registry = AssessmentOwners()
    origin = KnowledgeOrigin(uuid4().hex, 'unit.c', 'f', line, line, identity)
    owner = registry.begin(origin, uuid4().hex, config)
    assert owner is not None and owner.occurrence == ('unit.c', 'f', line)
    assert panel.original_assessment_owner_current(owner) is (type(line) is int and line > 0)
    if type(line) is int and line > 0:
        duplicate = copy(owner)
        assert duplicate is not owner and duplicate.occurrence == owner.occurrence
        assert not panel.original_assessment_owner_current(duplicate)
        registry.current[owner.occurrence] = duplicate
        assert not panel.original_assessment_owner_current(owner)
        registry.current[owner.occurrence] = owner
        assert panel.original_assessment_owner_current(owner)
        config._assessment_publication_owners[owner.occurrence] = duplicate
        assert not panel.original_assessment_owner_current(owner)
        config._assessment_publication_owners[owner.occurrence] = owner
        assert panel.original_assessment_owner_current(owner)
    registry.close()
    assert not panel.original_assessment_owner_current(owner)


def test_actual_public_source_owner_retired_reader_tracks_membership_only(tmp_path):
    # The rejournal pass runs after the registry closes normally; its
    # retired-custody reader grants on occurrence membership alone, so it
    # must survive close() while refusing every membership break and every
    # foreign shape exactly like its live sibling.
    (tmp_path / 'unit.c').write_text('int f(void) { return 0; }\n')
    identity = capture_source_identity(tmp_path, 'unit.c')
    assert identity is not None
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'out')
    registry = AssessmentOwners()
    origin = KnowledgeOrigin(uuid4().hex, 'unit.c', 'f', 1, 1, identity)
    owner = registry.begin(origin, uuid4().hex, config)
    assert owner is not None
    assert panel.original_assessment_owner_retired_current(owner)
    duplicate = copy(owner)
    assert duplicate is not owner and duplicate.occurrence == owner.occurrence
    assert not panel.original_assessment_owner_retired_current(duplicate)
    registry.close()
    # Normal close retires the live reader but preserves membership custody.
    assert not panel.original_assessment_owner_current(owner)
    assert panel.original_assessment_owner_retired_current(owner)
    registry.current[owner.occurrence] = duplicate
    assert not panel.original_assessment_owner_retired_current(owner)
    registry.current[owner.occurrence] = owner
    assert panel.original_assessment_owner_retired_current(owner)
    config._assessment_publication_owners[owner.occurrence] = duplicate
    assert not panel.original_assessment_owner_retired_current(owner)
    del config._assessment_publication_owners[owner.occurrence]
    assert not panel.original_assessment_owner_retired_current(owner)
    config._assessment_publication_owners[owner.occurrence] = owner
    assert panel.original_assessment_owner_retired_current(owner)
    assert not panel.original_assessment_owner_retired_current(None)
    assert not panel.original_assessment_owner_retired_current(object())


def test_owner_registry_close_preserves_completions_until_retirement():
    # close() revokes liveness and clears the transient maps but keeps the
    # completion custody the rejournal pass re-proves its appends against;
    # retire_primary_completions() performs the deferred clear and detach.
    registry = AssessmentOwners()
    completion = SimpleNamespace(outcome=SimpleNamespace())
    completion.outcome._primary_completion = completion
    detached = SimpleNamespace(outcome=SimpleNamespace())
    registry.primary_completions[('unit.c', 'f', 1)] = completion
    registry.primary_completions[('unit.c', 'g', 2)] = detached
    registry.primary_processing[('unit.c', 'f', 1)] = completion
    registry.primary_publications[('unit.c', 'f', 1)] = completion
    registry.published[('unit.c', 'f', 1)] = completion
    registry.close()
    assert registry.active is False
    assert not registry.primary_processing
    assert not registry.primary_publications
    assert not registry.published
    assert registry.primary_completions[('unit.c', 'f', 1)] is completion
    assert completion.outcome._primary_completion is completion
    registry.retire_primary_completions()
    assert not registry.primary_completions
    assert not hasattr(completion.outcome, '_primary_completion')
    assert not hasattr(detached.outcome, '_primary_completion')
    # Retirement is idempotent on an already-cleared registry.
    registry.retire_primary_completions()
    assert not registry.primary_completions


def test_retire_rejournal_completions_tolerates_ownerless_config(tmp_path):
    # The owner map is created lazily by AssessmentOwners.begin, so a run
    # that never began an assessment owner reaches the call-site retirement
    # with no map on the config; retirement must be a silent no-op that
    # does not materialize the map either.
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'out')
    assert '_assessment_publication_owners' not in vars(config)
    orch._retire_rejournal_completions(config)
    assert '_assessment_publication_owners' not in vars(config)


@pytest.mark.slow
def test_genuine_original_binary_initial_owner_and_newer_owner_refusals(
        sdk_clients, tmp_path, owned_executable_bytes):
    with original.binary_case(sdk_clients, tmp_path, owned_executable_bytes, abi='unknown') as case:
        runtime, config, bundle, gap, checklist, module, read = case
        outcome, result, receipts = original.invoke(runtime, config, bundle, gap, checklist)
        receipt, = receipts
        owner = receipt.owner
        assert owner is runtime._assessment_owners.current[owner.occurrence]
        assert owner is config._assessment_publication_owners[owner.occurrence]
        assert owner.occurrence == (gap['file'], gap['name'], 0)
        assert owner.occurrence[0].startswith('binary:')
        assert panel.original_assessment_owner_current(owner)
        completion = publication.require_original_completion_or_publication(outcome)
        assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
        duplicate = copy(owner)
        assert duplicate is not owner and duplicate.occurrence == owner.occurrence
        assert not panel.original_assessment_owner_current(duplicate)
        for changed in (('unit.c', owner.occurrence[1], 0),
                        (owner.occurrence[0], owner.occurrence[1], -1)):
            invalid = replace(owner, occurrence=changed)
            assert not panel.original_assessment_owner_current(invalid)
        registry = owner.registry
        registry.current[owner.occurrence] = duplicate
        assert not panel.original_assessment_owner_current(owner)
        registry.current[owner.occurrence] = owner
        assert panel.original_assessment_owner_current(owner)
        config._assessment_publication_owners[owner.occurrence] = duplicate
        assert not panel.original_assessment_owner_current(owner)
        config._assessment_publication_owners[owner.occurrence] = owner
        assert panel.original_assessment_owner_current(owner)
        # A genuine new owner start retires the old token. Never restore the
        # old slot or pretend it publishes a new binary assessment.
        newer = registry.begin(receipt.origin, uuid4().hex, config, primary_input_required=True)
        assert newer is not None and newer is not owner
        assert newer.generation == owner.generation + 1
        assert not panel.original_assessment_owner_current(owner)
        assert registry.current[owner.occurrence] is newer
        assert config._assessment_publication_owners[owner.occurrence] is newer
        assert not publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
        assert len(bundle.state['requests']) == 1
        paid, = bundle.client._attempt_reservation_store.reported()
        committed_review = completion.pending.entry.review_claims['review']
        assert committed_review['attempt_id'] == owner.attempt_id
        assert committed_review['origin']['pass_id'] == owner.pass_id == receipt.origin.pass_id
        assert paid['work_id'] == 'review:' + owner.pass_id
        assert paid['beneficiaries'] == [owner.pass_id]
        # Stored attempt_id is the primary-owner association; the invoice id
        # is client-minted and joins through reported_attempt_ids.
        from core.audit.original_binary_archive import load_original_binary_archives
        saved, omitted = load_original_binary_archives(config.out_dir)
        assert omitted == 0 and len(saved) == 1
        assert saved[0]['attempt_id'] == owner.attempt_id
        assert saved[0]['reported_attempt_ids'] == [paid['attempt_id']]
        assert bundle.client._attempt_reservation_store.pending() == []
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        assert bundle.client.reported_spend_usd > 0
        assert module.current() and read.current()
        caps(bundle)


def test_binary_input_layout_pins_survive_annotation_materialization():
    # The interpreter caches lazily-computed annotations into the class
    # __dict__ on the first __annotations__ read; the import-time layout
    # snapshots must already contain that cache so an unchanged class never
    # reads as drifted afterwards.
    from core.audit import original_binary_input as binary_input
    assert binary_input._layouts_current()
    for cls, _fields, _descriptor, _c_layout in binary_input._LAYOUTS:
        try:
            type.__getattribute__(cls, '__annotations__')
        except AttributeError:
            pass
    assert binary_input._layouts_current()


def test_binary_input_layout_pins_survive_slotnames_materialization():
    # copyreg caches __slotnames__ into the class __dict__ on the first
    # copy/pickle of an instance; the import-time layout snapshots must
    # already contain that cache so an unchanged class never reads as
    # drifted afterwards. Static builtin types refuse the cache write (inside
    # _slotnames) and can never gain the key.
    import copyreg
    from core.audit import original_binary_input as binary_input
    assert binary_input._layouts_current()
    for cls, _fields, _descriptor, _c_layout in binary_input._LAYOUTS:
        copyreg._slotnames(cls)
    assert binary_input._layouts_current()
