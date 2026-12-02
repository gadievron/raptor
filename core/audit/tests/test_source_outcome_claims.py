"""Actual preparation/history producers; transition DATA is not an ACK or G."""
from dataclasses import replace

import pytest

from core.audit.knowledge_requests import KnowledgeOrigin
from core.audit.review_claims import begin_review, record_intake
from core.audit.source_outcome_claims import reduce_source_outcome_claims
from .test_prepared_claim_context import case  # noqa: F401 -- original dependent fixture
from .test_prepared_claim_pipeline import pipeline_case, run  # noqa: F401 -- original fixture


def inputs(c):
    source = c.anchor.source
    origin = KnowledgeOrigin("review-owner-pass", "unit.c", "Read", 1, 1, source)
    history = record_intake(begin_review(origin, "original-attempt"), [c.revision])
    return dict(snapshot=c.pipeline.source_claim_snapshot(), history=history,
                occurrence=("unit.c", "Read", 1), source=source,
                origin_pass_id=origin.pass_id, owner_pass_id=origin.pass_id)


def test_real_source_fact_is_selected_by_intake_revision_not_owner_uuid(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    transition = reduce_source_outcome_claims(**values)
    assert transition.unavailable_reason == ""
    assert len(transition.claims) == 1
    row = transition.claims[0]
    assert row.claim_id == c.revision.claim_id
    assert row.revision_id == c.revision.revision_id
    assert row.intake_pass_id == c.revision.pass_id != transition.origin_pass_id
    assert row.state.state == "supported"
    assert row.state.accepted_event_ids == (values["snapshot"].facts[0].event_id,)
    assert len(c.calls) == 1
    # No publication/native owner/token is created by this pure DTO reduction.
    assert not hasattr(transition, "acknowledgement")


@pytest.mark.parametrize("field", ["claim_id", "revision_id", "occurrence", "source"])
def test_run_level_support_cannot_transfer_to_different_claim_or_source(pipeline_case, field):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    snapshot = values["snapshot"]
    original = snapshot.contexts[0]
    changes = {"claim_id": "another-claim", "revision_id": "another-revision",
               "occurrence": ("unit.c", "Other", 1),
               "source": replace(original.source, sha256="0" * 64)}
    context = replace(original, **{field: changes[field]})
    values["snapshot"] = replace(snapshot, contexts=(context,),
                                 facts=(replace(snapshot.facts[0], context=context),))
    result = reduce_source_outcome_claims(**values)
    assert result.claims[0].state.state == "unresolved"
    assert result.claims[0].state.accepted_event_ids == ()
    assert len(c.calls) == 1


def test_duplicate_intake_identity_is_unresolved_not_support(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    rows = values["history"]["intakes"][0]["claims"]
    rows.append(dict(rows[0]))
    result = reduce_source_outcome_claims(**values)
    assert result.claims[0].state.state == "unresolved"
    assert result.claims[0].state.accepted_event_ids == ()


def test_incomplete_history_and_mismatched_owner_do_not_consume_support(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    values = inputs(c)
    values["history"]["complete"] = False
    result = reduce_source_outcome_claims(**values)
    assert result.claims == ()
    assert result.unavailable_reason == "source_outcome_claim_history_incomplete"
    with pytest.raises(ValueError, match="source_outcome_claim_identity_invalid"):
        reduce_source_outcome_claims(**{**values, "owner_pass_id": "another-owner"})
    assert len(c.calls) == 1


def test_snapshot_states_are_not_reused_after_actual_raw_result_change(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    assert inputs(c)["snapshot"].states[0].state == "supported"
    next((c.out / "prepared-smt-results").glob("*.json")).write_text("{}")
    values = inputs(c)
    result = reduce_source_outcome_claims(**values)
    assert result.claims[0].state.state == "unresolved"
    assert result.claims[0].state.accepted_event_ids == ()
    assert len(c.calls) == 1


def test_native_pin_equal_fresh_dtos_and_dictionary_order_without_instance_ids():
    from dataclasses import dataclass
    from core.coverage.ordinary_commit import _capture_g_layout
    from core.audit.source_outcome_claims import native_source_claim_data_pin

    @dataclass
    class Data:
        payload: object

    layout = (_capture_g_layout(Data, ("payload",)),)
    left = Data({"a": [1, True, None], "b": ("text", 2.5)})
    right = Data({"b": ("text", 2.5), "a": [1, True, None]})
    assert left is not right
    assert native_source_claim_data_pin(left, layout) == native_source_claim_data_pin(right, layout)
    right.payload["a"][0] = 2
    assert native_source_claim_data_pin(left, layout) != native_source_claim_data_pin(right, layout)


def test_native_pin_reads_enrolled_original_slots_and_distinguishes_float_bits():
    from dataclasses import dataclass
    from core.coverage.ordinary_commit import _capture_g_layout
    from core.audit.source_outcome_claims import native_source_claim_data_pin

    @dataclass(slots=True)
    class Data:
        value: object

    layout = (_capture_g_layout(Data, ("value",)),)
    assert native_source_claim_data_pin(Data(0.0), layout) != native_source_claim_data_pin(Data(-0.0), layout)
    assert native_source_claim_data_pin(Data(True), layout) != native_source_claim_data_pin(Data(1), layout)
    assert native_source_claim_data_pin(Data([1]), layout) != native_source_claim_data_pin(Data((1,)), layout)


def test_native_pin_foreign_type_and_key_reject_without_callbacks():
    from core.audit.source_outcome_claims import native_source_claim_data_pin
    calls = []

    class Meta(type):
        def __eq__(self, other):
            calls.append("metaclass equality")
            return False

    class Foreign(metaclass=Meta):
        def __getattribute__(self, name):
            calls.append("getter")
            return object.__getattribute__(self, name)

    foreign = Foreign()
    with pytest.raises(ValueError, match="source_claim_pin_foreign_type"):
        native_source_claim_data_pin(foreign, ())
    with pytest.raises(ValueError, match="source_claim_pin_foreign_key"):
        native_source_claim_data_pin({foreign: 1}, ())
    assert calls == []


@pytest.mark.parametrize("value", [lambda: [0] * 1025, lambda: "x" * 65537,
                                    lambda: 1 << 4097])
def test_native_pin_bounds_are_refusals(value):
    from core.audit.source_outcome_claims import native_source_claim_data_pin
    with pytest.raises(ValueError, match="source_claim_pin_.*bound"):
        native_source_claim_data_pin(value(), ())


def test_native_pin_cycles_and_changed_dictionary_fields_refuse():
    from dataclasses import dataclass
    from core.coverage.ordinary_commit import _capture_g_layout
    from core.audit.source_outcome_claims import native_source_claim_data_pin
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(ValueError, match="source_claim_pin_cycle"):
        native_source_claim_data_pin(cyclic, ())

    @dataclass
    class Data:
        value: object

    layout = (_capture_g_layout(Data, ("value",)),)
    value = Data(1)
    vars(value)["extra"] = "changed"
    with pytest.raises(ValueError, match="source_claim_pin_data_dictionary"):
        native_source_claim_data_pin(value, layout)
