"""Queries over expansion observations, with no source reachability authority."""
from __future__ import annotations

from dataclasses import dataclass

from core.inventory.expanded_graph import ExpandedCallObservation, ExpandedGraphObservations


@dataclass(frozen=True)
class ExpandedCallQuery:
    """Positive observations only; an empty result cannot establish absence."""

    observations: tuple[ExpandedCallObservation, ...]
    status: str
    loss: tuple[tuple[str, int], ...]
    can_establish_absence: bool = False
    build_context_verified: bool = False


def _observed_callers(evidence: ExpandedGraphObservations, callee_chain: tuple[str, ...]) -> ExpandedCallQuery:
    """Find exact expanded callee spellings, retaining attribution and loss."""
    return ExpandedCallQuery(
        tuple(row for row in evidence.observations if row.callee_chain == callee_chain),
        evidence.status, evidence.loss,
    )


def _observed_callees(evidence: ExpandedGraphObservations, *, file: str, caller: str) -> ExpandedCallQuery:
    """Find calls attributed to a candidate source caller, never definitive edges."""
    return ExpandedCallQuery(
        tuple(row for row in evidence.observations
              if row.candidate_source_caller is not None
              and row.candidate_source_caller.file == file
              and row.candidate_source_caller.name == caller),
        evidence.status, evidence.loss,
    )
