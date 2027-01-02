"""A refused or failed step after the analysis does not cost the report."""
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.reporting.outcome import left_out
from core.reporting.steps import RunSteps
from core.sandbox.errors import SandboxSetupError
from packages.llm_analysis.orchestrator import orchestrate
from packages.llm_analysis.tests.test_orchestrator import (  # noqa: F401 — the fixture acts by itself
    _clear_prep_caches, _isolated_defense_telemetry, _make_cc_result, _make_finding, _make_prep_report)

REFUSED = SandboxSetupError("bind source would expose protected key custody", "move the tool")
VALIDATION = "packages.llm_analysis.dataflow_validation.run_validation_pass"


def _orchestrate(tmp_path, *, steps, answer=None, content=None, validation=None):
    """Two findings; *answer* and *content* take the call and may raise."""
    from core.llm.config import LLMConfig, ModelConfig
    from core.security.envelope_probe import ProbeResult

    model = ModelConfig(provider="anthropic", model_name="analysis-test")
    config = LLMConfig(primary_model=model, fallback_models=[], max_cost_per_scan=0)
    findings = [_make_finding("finding-001", "py/one", "a.py", 3), _make_finding("finding-002", "py/two", "b.py", 9)]
    prep = tmp_path / "report.json"
    prep.write_text(json.dumps(_make_prep_report(findings)))
    calls = []

    def respond(**payload):
        return SimpleNamespace(cost=0, tokens_used=0, duration=0, model="analysis-test", resolved_model=None, **payload)

    def structured(*args, **kwargs):
        calls.append("analysis")
        if answer:
            answer(len(calls))
        return respond(result={**_make_cc_result("x"), "exploit_code": None, "patch_code": None})

    def generate(*args, **kwargs):
        if content:
            content()
        return respond(content="# generated")

    with patch("core.llm.client.LLMClient") as client_cls, \
         patch("core.security.envelope_probe.probe_envelope_compatibility",
               return_value=ProbeResult(compatible=True, valid_json=True, correct_verdict=True,
                                        nonce_leaked=False, raw_response="{}")), \
         patch("packages.llm_analysis.prefilter.make_prefilter_fn", return_value=None), \
         patch("packages.llm_analysis.tasks.PatchTask._gate_patch", return_value=None), \
         patch("core.llm.cc_adapter.resolve_claude_cli", side_effect=AssertionError("no other way is tried")), \
         patch(VALIDATION, side_effect=validation, return_value=None):
        client = client_cls.return_value
        client.config, client.short_circuits, client.scorecard = config, 0, None
        client.get_fired_models.return_value = []
        client.generate_structured.side_effect = structured
        client.generate.side_effect = generate
        merged = orchestrate(prep_report_path=prep, repo_path=tmp_path, out_dir=tmp_path / "out",
                             llm_config=config, max_parallel=1, deep_validate_disabled=True, steps=steps)
    return merged, calls


def _refuse(*_args, **_kwargs):
    raise REFUSED


def _written(tmp_path):
    return json.loads((tmp_path / "out" / "orchestrated_report.json").read_text())


@pytest.mark.parametrize("error", [REFUSED, ValueError("broken")])
def test_the_data_flow_check_fails(tmp_path, error):
    steps = RunSteps()
    _orchestrate(tmp_path, steps=steps, validation=error)
    report = _written(tmp_path)
    assert [row["is_exploitable"] for row in report["results"]] == [True, True]
    assert all(row["patch_code"] == "# generated" for row in report["results"])
    assert not any("dataflow_validation" in row for row in report["results"])
    (what,) = report["orchestration"]["steps_not_done"]
    assert what.startswith("The data flow check did not finish")


def test_writing_exploits_and_patches_is_refused(tmp_path):
    steps = RunSteps()
    _orchestrate(tmp_path, steps=steps, content=_refuse)
    report = _written(tmp_path)
    assert [row["is_exploitable"] for row in report["results"]] == [True, True]
    assert not any(row.get("patch_code") for row in report["results"])
    assert {gap.what.split(" did not")[0] for gap in steps.gaps} == {"Writing the exploits", "Writing the patches"}


def test_an_analysis_that_stops_keeps_the_answers_it_has(tmp_path):
    def second_is_refused(number):
        if number == 2:
            raise REFUSED
    steps = RunSteps()
    _merged, _calls = _orchestrate(tmp_path, steps=steps, answer=second_is_refused)
    rows = _written(tmp_path)["results"]
    assert len(rows) == 2 and sum(row.get("is_exploitable") is True for row in rows) == 1
    (unanswered,) = [row for row in rows if row.get("is_exploitable") is not True]
    assert unanswered.get("error") and unanswered.get("is_true_positive") is None
    assert steps.gaps[0].what.startswith("The analysis of the findings did not finish")


def test_a_refused_analysis_is_not_tried_another_way(tmp_path):
    steps = RunSteps()
    _merged, calls = _orchestrate(tmp_path, steps=steps, answer=_refuse)
    assert calls == ["analysis"]
    assert all(row.get("error") for row in _written(tmp_path)["results"])


def test_a_refusal_that_concerns_the_run_starts_no_later_step(tmp_path):
    steps, generated = RunSteps(), []
    _orchestrate(tmp_path, steps=steps, content=lambda: generated.append(1),
                 validation=SandboxSetupError("no confirmation", setup_category="!"))
    assert not generated and steps.final is not None
    assert [row["is_exploitable"] for row in _written(tmp_path)["results"]] == [True, True]


def test_a_caller_without_a_list_is_told_after_the_report(tmp_path):
    with pytest.raises(SandboxSetupError):
        _orchestrate(tmp_path, steps=None, validation=REFUSED)
    assert len(_written(tmp_path)["results"]) == 2


@pytest.mark.parametrize("doubtful", [True, False])
def test_a_missing_second_opinion_is_in_the_report(tmp_path, monkeypatch, doubtful):
    """With models of one maker nobody else checks a doubtful answer."""
    monkeypatch.setattr("packages.llm_analysis.orchestrator._resolve_cross_family_checker", lambda *_a, **_k: None)
    monkeypatch.setattr("core.llm.response_validation.validate_structured_response",
                        lambda data, _schema: SimpleNamespace(data=data, quality=0.5 if doubtful else 1.0))
    _orchestrate(tmp_path, steps=RunSteps())
    rows = _written(tmp_path)["results"]
    assert [row.get("second_opinion_missing", False) for row in rows] == [doubtful] * 2
    gaps, notes = left_out(rows)
    assert gaps == [] and len(notes) == doubtful
    assert all(note.startswith("2 doubtful answers of the model were not checked") for note in notes)
