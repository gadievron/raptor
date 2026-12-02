"""Bounded source facts from the existing preparation consumer, never a G issuer.

The preparation API has no original-controller/unit/collector-ACK capability.
This boundary exposes its real narrow reduction without granting publication.
"""
from dataclasses import dataclass

from .claim_adjudication import ClaimContext, ClaimContract, FactEvent, reduce_claims
from .prepared_claim_context import CONTRACT_ID, OBLIGATION
from .refutation_source import SourceIdentity

MAX_OBSERVATIONS = 1024
MAX_TEXT_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class SourceClaimState:
    claim_id: str
    revision_id: str
    state: str
    reason: str
    accepted_event_ids: tuple[str, ...]
    missing_obligations: tuple[str, ...]


@dataclass(frozen=True)
class SourceClaimSnapshot:
    contexts: tuple[ClaimContext, ...] = ()
    facts: tuple[FactEvent, ...] = ()
    states: tuple[SourceClaimState, ...] = ()
    unavailable_reason: str = ""

    @property
    def publication_limitation(self) -> str:
        # No caller-supplied marker can supply the missing live capability.
        return "original_controller_unit_and_collector_ack_binding_unavailable"


def _bounded_inputs(contexts, facts, contracts, availability):
    if not all(type(rows) is list and len(rows) <= MAX_OBSERVATIONS
               for rows in (contexts, facts, availability)) or type(contracts) is not dict:
        return False
    if any(type(key) is not str for key in contracts) or set(contracts) - {CONTRACT_ID}:
        return False
    expected = ClaimContract("smt", "check-overflow-v1", frozenset({OBLIGATION}))
    if contracts and (type(contracts[CONTRACT_ID]) is not ClaimContract
                      or contracts[CONTRACT_ID] != expected):
        return False
    total = 0

    def text(value):
        nonlocal total
        if type(value) is not str or len(value) > 65536:
            return False
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        total += len(encoded)
        return total <= MAX_TEXT_BYTES

    for context in contexts:
        if (type(context) is not ClaimContext or type(context.contract) is not str
                or context.contract != CONTRACT_ID
                or type(context.source) is not SourceIdentity
                or type(context.source.version) is not tuple or len(context.source.version) > 16
                or any(type(n) is not int for n in context.source.version)
                or type(context.dependencies) is not tuple or len(context.dependencies) > 256
                or type(context.assumptions) is not tuple or len(context.assumptions) > 256
                or type(context.occurrence) is not tuple or len(context.occurrence) != 3
                or type(context.occurrence[2]) is not int):
            return False
        if not all(text(value) for value in (
                context.claim_id, context.revision_id, context.contract, context.source.sha256,
                *context.dependencies, *context.assumptions, *context.occurrence[:2])):
            return False
        if context.parent_revision_id is not None and not text(context.parent_revision_id):
            return False
    for fact in facts:
        if (type(fact) is not FactEvent
                or not _bounded_inputs([fact.context], [], {}, [])
                or not any(fact.context == c for c in contexts)):
            return False
        if not all(text(value) for value in (
                fact.event_id, fact.obligation, fact.adapter, fact.contract_version,
                fact.execution, fact.semantic, fact.request_id,
                fact.executed_request_id, fact.raw_reference)):
            return False
    for row in availability:
        if type(row) is not dict or any(type(key) is not str for key in row):
            return False
        reference = row.get("claim_reference")
        if reference is not None and (type(reference) is not dict
                or any(type(key) is not str for key in reference)
                or not all(text(reference.get(name)) for name in ("claim_id", "revision_id"))):
            return False
    return True


def capture_source_claims(pipeline) -> SourceClaimSnapshot:
    """Fresh original pipeline reads, durable bytes and current epoch each time.

    Only the existing source-entry-overflow adapter is admitted. Other claims
    stay unresolved. This does not stage inputs, execute analysis, change an
    assessment, issue a receipt, or reuse a previously accepted verdict.
    """
    from .prepared_claim_pipeline import PreparedClaimPipeline

    if type(pipeline) is not PreparedClaimPipeline:
        return SourceClaimSnapshot(unavailable_reason="original_preparation_consumer_required")
    with pipeline._lock:
        if len(pipeline._observed) > MAX_OBSERVATIONS:
            return SourceClaimSnapshot(unavailable_reason="source_claim_observation_budget")
    before = PreparedClaimPipeline.shadow_inputs(pipeline)
    if not _bounded_inputs(*before):
        return SourceClaimSnapshot(unavailable_reason="source_claim_input_shape_or_budget")
    contexts, facts, contracts, availability = before
    unadmitted = [tuple(row["claim_reference"][name] for name in ("claim_id", "revision_id"))
                  for row in availability if row.get("claim_reference") is not None]
    reduced = reduce_claims(contexts, facts, contracts=contracts, unadmitted_claims=unadmitted)
    # Repeat current source/dependencies, executed-request and retained raw-result
    # checks after reduction; a stale earlier read is never a new baseline.
    after = PreparedClaimPipeline.shadow_inputs(pipeline)
    if not _bounded_inputs(*after) or after != before:
        return SourceClaimSnapshot(unavailable_reason="source_claim_inputs_changed_during_reduction")
    states = tuple(SourceClaimState(
        row["claim_id"], row["revision_id"], row["state"], row.get("reason", ""),
        tuple(row["accepted_event_ids"]), tuple(row["missing_obligations"]))
        for row in reduced["claims"])
    return SourceClaimSnapshot(tuple(contexts), tuple(facts), states)
