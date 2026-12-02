"""Expanded observations never acquire definitive source graph authority."""
from core.analysis.expanded_graph import _observed_callees, _observed_callers
from core.inventory.expanded_graph import ExpandedGraphObservations


def test_empty_failed_query_retains_loss_and_never_proves_absence():
    evidence = ExpandedGraphObservations(
        "refused", "", None, None, "", loss=(("source_snapshot_mismatch", 1),))
    for result in (_observed_callers(evidence, ("dangerous",)),
                   _observed_callees(evidence, file="a.c", caller="f")):
        assert result.observations == ()
        assert result.status == "refused"
        assert result.loss == evidence.loss
        assert not result.can_establish_absence
        assert not result.build_context_verified
