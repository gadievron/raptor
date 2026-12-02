"""Pure pre-seal per-claim material projection; not a G or ACK producer.

Only the original processing producer may adopt this history before its FIRST
material capture. Never apply it after sealing or journal acknowledgement.
Unsupported claims remain unresolved; legacy status/body and billing are not
inputs to this function and cannot be rewritten by it.
"""
from .review_claims import read_history
from .source_claim_reduction import SourceClaimState
from .source_outcome_claims import (
    OutcomeClaimState, SourceOutcomeClaimTransition, _plain_history,
)

SOURCE_CLAIM_MATERIAL_POLICY = "source-claim-material-v1"
SOURCE_CLAIM_MATERIAL_FIELD = "source_claim_material"


def project_source_claim_material(history, transition):
    """Return fresh bounded history with exact per-occurrence state DATA.

    Original producer custody must independently authenticate the input and
    reducer, repeat source/dependencies/history after the last delegate, and
    seal this very returned material. Public construction of these DTOs never
    authenticates a review, a checker execution, G or a collector ACK.
    """
    if (type(transition) is not SourceOutcomeClaimTransition
            or type(transition.occurrence) is not tuple or len(transition.occurrence) != 3
            or type(transition.occurrence[0]) is not str
            or type(transition.occurrence[1]) is not str
            or type(transition.occurrence[2]) is not int or transition.occurrence[2] <= 0
            or type(transition.origin_pass_id) is not str or not transition.origin_pass_id
            or type(transition.claims) is not tuple or len(transition.claims) > 64
            or type(transition.unavailable_reason) is not str
            or len(transition.unavailable_reason) > 65536
            or not _plain_history(history)):
        raise ValueError("source_claim_material_inputs_invalid")
    decoded = read_history(history)
    if decoded is None:
        raise ValueError("source_claim_material_history_unavailable")
    # Never overwrite a previous producer's material or refresh an old result.
    if SOURCE_CLAIM_MATERIAL_FIELD in decoded:
        raise ValueError("source_claim_material_already_present")
    review = decoded.get("review")
    origin = review.get("origin") if type(review) is dict else None
    if (type(origin) is not dict or origin.get("pass_id") != transition.origin_pass_id
            or (origin.get("file"), origin.get("function"), origin.get("line_start"))
                != transition.occurrence):
        raise ValueError("source_claim_material_origin_mismatch")
    references = {}
    for intake in decoded["intakes"]:
        if "review" in intake and intake["review"] != review:
            raise ValueError("source_claim_material_contributor_unmapped")
        for claim in intake["claims"]:
            ref = claim["reference"]
            if (any(type(ref.get(key)) is not str or not ref[key]
                    for key in ("claim_id", "revision_id", "pass_id", "file", "function"))
                    or type(ref.get("line_start")) is not int):
                raise ValueError("source_claim_material_reference_invalid")
            key = (ref["claim_id"], ref["revision_id"])
            if key in references:
                raise ValueError("source_claim_material_reference_ambiguous")
            references[key] = ref
    rows = []
    seen = set()
    for claim in transition.claims:
        if (type(claim) is not OutcomeClaimState or type(claim.state) is not SourceClaimState
                or type(claim.claim_id) is not str or type(claim.revision_id) is not str
                or type(claim.intake_pass_id) is not str):
            raise ValueError("source_claim_material_state_invalid")
        key = (claim.claim_id, claim.revision_id)
        state = claim.state
        if (key in seen or key not in references
                or references[key]["pass_id"] != claim.intake_pass_id
                or references[key].get("file") != transition.occurrence[0]
                or references[key].get("function") != transition.occurrence[1]
                or references[key].get("line_start") != transition.occurrence[2]
                or type(state.claim_id) is not str or type(state.revision_id) is not str
                or (state.claim_id, state.revision_id) != key
                or type(state.state) is not str or state.state not in ("supported", "unresolved")
                or type(state.reason) is not str or len(state.reason) > 65536
                or type(state.accepted_event_ids) is not tuple or len(state.accepted_event_ids) > 1024
                or type(state.missing_obligations) is not tuple or len(state.missing_obligations) > 256
                or any(type(item) is not str or not item or len(item) > 65536
                       for item in (*state.accepted_event_ids, *state.missing_obligations))
                or state.state == "supported" and (state.missing_obligations or not state.accepted_event_ids)
                or transition.unavailable_reason and state.state != "unresolved"
                or decoded["complete"] is not True and state.state != "unresolved"):
            raise ValueError("source_claim_material_state_correspondence_changed")
        seen.add(key)
        rows.append({"claim_id": claim.claim_id, "revision_id": claim.revision_id,
                     "intake_pass_id": claim.intake_pass_id, "state": state.state,
                     "reason": state.reason, "accepted_event_ids": list(state.accepted_event_ids),
                     "missing_obligations": list(state.missing_obligations)})
    if transition.unavailable_reason:
        if rows:
            raise ValueError("source_claim_material_unavailable_with_states")
    elif seen != set(references):
        raise ValueError("source_claim_material_claims_omitted")
    decoded[SOURCE_CLAIM_MATERIAL_FIELD] = {
        "version": 1, "policy_version": SOURCE_CLAIM_MATERIAL_POLICY,
        "role": "per-claim-state-data-original-processing-seal-required",
        "occurrence": list(transition.occurrence), "origin_pass_id": transition.origin_pass_id,
        "unavailable_reason": transition.unavailable_reason,
        "claims": rows,
        "effect_scope": "function-entry-source-integer-overflow-model",
        "limitation": "No whole-function safety, native-execution or legacy-status authority."}
    result = read_history(decoded)
    if result is None:
        raise ValueError("source_claim_material_history_byte_bound")
    return result
