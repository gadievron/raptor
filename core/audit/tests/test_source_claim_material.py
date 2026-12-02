"""Existing source/history producers; no fabricated original G or ACK."""
from copy import deepcopy
from dataclasses import replace

import pytest

from core.audit.source_claim_material import (
    SOURCE_CLAIM_MATERIAL_FIELD, SOURCE_CLAIM_MATERIAL_POLICY,
    project_source_claim_material,
)
from core.audit.source_outcome_claims import reduce_source_outcome_claims
from .test_prepared_claim_context import case  # noqa: F401 -- dependent original fixture
from .test_prepared_claim_pipeline import pipeline_case, run  # noqa: F401 -- original fixture
from .test_source_outcome_claims import inputs


def test_actual_preparation_state_projects_into_fresh_original_history(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    original = deepcopy(values["history"])
    transition = reduce_source_outcome_claims(**values)
    material = project_source_claim_material(values["history"], transition)
    assert values["history"] == original
    assert material is not values["history"]
    packet = material[SOURCE_CLAIM_MATERIAL_FIELD]
    assert packet["policy_version"] == SOURCE_CLAIM_MATERIAL_POLICY == "source-claim-material-v1"
    assert packet["claims"][0]["state"] == "supported"
    assert packet["claims"][0]["accepted_event_ids"] == [values["snapshot"].facts[0].event_id]
    assert packet["claims"][0]["intake_pass_id"] == c.revision.pass_id != packet["origin_pass_id"]
    assert material["intakes"] == original["intakes"]
    assert material["review"] == original["review"]
    assert len(c.calls) == 1
    with pytest.raises(ValueError, match="source_claim_material_already_present"):
        project_source_claim_material(material, transition)


def test_actual_invalidated_raw_result_projects_unresolved_not_old_support(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    assert inputs(c)["snapshot"].states[0].state == "supported"
    next((c.out / "prepared-smt-results").glob("*.json")).write_text("{}")
    values = inputs(c)
    transition = reduce_source_outcome_claims(**values)
    material = project_source_claim_material(values["history"], transition)
    state = material[SOURCE_CLAIM_MATERIAL_FIELD]["claims"][0]
    assert state["state"] == "unresolved"
    assert state["accepted_event_ids"] == []
    assert len(c.calls) == 1


@pytest.mark.parametrize("fault", ["origin", "revision", "intake-pass", "omit", "promote"])
def test_changed_projection_cannot_adopt_another_claim_or_silently_omit(pipeline_case, fault):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    transition = reduce_source_outcome_claims(**values)
    claim = transition.claims[0]
    if fault == "origin":
        transition = replace(transition, origin_pass_id="another-owner")
    elif fault == "revision":
        transition = replace(transition, claims=(replace(claim, revision_id="another-revision"),))
    elif fault == "intake-pass":
        transition = replace(transition, claims=(replace(claim, intake_pass_id="another-intake"),))
    elif fault == "omit":
        transition = replace(transition, claims=())
    else:
        transition = replace(transition, claims=(replace(claim, state=replace(claim.state, state="finding")),))
    with pytest.raises(ValueError, match="source_claim_material_"):
        project_source_claim_material(values["history"], transition)
    assert len(c.calls) == 1
