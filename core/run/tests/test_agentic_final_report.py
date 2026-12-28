"""The closing summary of /agentic states only what was really done."""

from types import SimpleNamespace

import pytest

from core.orchestration.joern_scan import JoernScanOutcome
from core.run.tests.test_agentic_entrypoint_hardening import _import_agentic

_COUNTS = {"deps_analysed": 3, "vuln_findings": 2, "hygiene_findings": 1,
           "supply_chain_findings": 0}


def test_missed_joern_start_is_stated_at_the_end(capsys):
    """Joern may fail to start on a busy host; the run goes on without it."""
    module = _import_agentic()
    message = "joern scan phase failed: Joern server failed to start within 120s"
    metrics = JoernScanOutcome(errors=[message], degraded=True).metrics()
    assert module._joern_phase(metrics) == {
        "enabled": True, "completed": False, "findings": 0, "errors": [message]}
    module._print_joern_tick(metrics)
    assert "\u26a0 Joern scan incomplete" in capsys.readouterr().out


def test_joern_success_and_absence(capsys):
    module = _import_agentic()
    module._print_joern_tick(JoernScanOutcome().metrics())
    assert capsys.readouterr().out.strip() == "\u2713 Scanned with Joern"
    module._print_joern_tick({})
    assert capsys.readouterr().out == ""
    assert module._joern_phase({})["enabled"] is False


def test_default_sca_run_is_reported():
    """Only the deep phase was counted, so an ordinary run read as disabled."""
    assert _import_agentic()._sca_phase(True, _COUNTS, None) == {
        "enabled": True, "completed": True, **_COUNTS, "llm_reviews": 0, "triage_run": False}


def test_deep_sca_result_wins():
    deep = SimpleNamespace(**{**_COUNTS, "deps_analysed": 9}, llm_reviews_run=4, triage_run=True)
    phase = _import_agentic()._sca_phase(True, _COUNTS, deep)
    assert (phase["deps_analysed"], phase["llm_reviews"], phase["triage_run"]) == (9, 4, True)


@pytest.mark.parametrize("ran", [True, False])
def test_sca_without_a_result_is_not_completed(ran):
    phase = _import_agentic()._sca_phase(ran, {}, None)
    assert (phase["enabled"], phase["completed"], phase["deps_analysed"]) == (ran, False, 0)


@pytest.mark.parametrize(("analysis", "orchestration", "line"), [
    ({"processed": 3, "analyzed": 3}, None, "\u2713 Analysed vulnerabilities"),
    ({"processed": 3, "analyzed": 0},
     {"orchestration": {"findings_analysed": 2}}, "\u2713 Analysed vulnerabilities"),
    ({"processed": 0, "analyzed": 0}, None, "\u2713 No findings to analyse"),
    # The envelope probe refused the model: findings were prepared, none analysed.
    ({"processed": 3, "analyzed": 0}, None, "\u26a0 Vulnerabilities were not analysed"),
    ({"processed": 3, "analyzed": 0},
     {"orchestration": {"findings_analysed": 0}}, "\u26a0 Vulnerabilities were not analysed"),
    ({}, None, "\u26a0 Vulnerabilities were not analysed"),
])
def test_tick_needs_an_analysed_finding(analysis, orchestration, line):
    assert _import_agentic()._analysis_tick(analysis, orchestration).strip().startswith(line)
