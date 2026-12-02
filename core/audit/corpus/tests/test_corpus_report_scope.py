"""A function warning is not proof that the labelled mechanism was found."""

from core.audit.corpus import corpus_metrics as metrics
from core.audit.corpus.run_corpus import _format_summary


def _row():
    return dict(function_id="worker.c:process", expected="finding",
                actual="suspicious", bug_class="aliasing", match=True,
                hypothesis="Potential unrelated NULL dereference",
                expected_mechanism="", cost_usd=0.0, duration_s=0.0)


def test_status_metrics_stay_visible_without_claiming_bug_correspondence():
    row = _row()
    aggregate, classes, skipped = metrics.compute_metrics([row])
    assert aggregate.tp == 1
    assert aggregate.recall == 1.0
    text = metrics.format_report(aggregate, classes, skipped=skipped)
    assert "Aggregate: P=100% R=100%" in text
    assert "function-status matching" in text
    assert "does not establish detection of the labelled vulnerability mechanism" in text
    assert row["actual"] == "suspicious"


def test_real_corpus_summary_discloses_absent_mechanism_expectations():
    row = _row()
    text, gates = _format_summary([row], wall_s=1.0, model="offline-test")
    assert not gates
    assert "All gates passed." in text
    assert "Mechanism attribution (0 label(s) with expectations)" in text
    assert "no expected_mechanism on label" in text
    assert "function-status matching" in text
    assert row["expected_mechanism"] == ""
