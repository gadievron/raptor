"""Synthetic tuning controls preserve the product's scoring scenarios."""
from pathlib import Path

import pytest

from packages.sca import risk
from packages.sca.calibration import refit
from packages.sca.calibration._apply_refit import RefitApplyError, apply_refit_to_risk_py
from packages.sca.calibration.tests.test_refit_joint_gate import _tiny_corpus


REFERENCE_CONSTANTS = {
    "_KEV_FLOOR": 96.8, "_KEV_MULTIPLIER": 1.9326,
    "_EXPLOIT_EVIDENCE_FLOOR": 87.846, "_EXPLOIT_EVIDENCE_MULTIPLIER": 1.7423,
    "_SSVC_ACTIVE_FLOOR": 96.8, "_SSVC_ACTIVE_MULTIPLIER": 1.452,
    "_SSVC_POC_FLOOR": 79.86, "_SSVC_POC_MULTIPLIER": 1.4399,
    "_SSVC_AUTOMATABLE_BONUS": 1.331,
    "_EPSS_FLOOR_MULTIPLIER": 0.4392, "_EPSS_RANGE_MULTIPLIER": 0.4593,
    "_REACH_NOT_REACHABLE_MAX_REDUCTION": 0.4134,
    "_REACH_NOT_EVALUATED_MULTIPLIER": 0.6135,
    "_EXPO_FLOOR_MULTIPLIER": 0.45, "_EXPO_RANGE_MULTIPLIER": 0.5,
    "_DEPTH_DECAY_BASE": 0.77,
}


@pytest.fixture(autouse=True)
def _reference_numeric_profile(monkeypatch):
    for name, value in REFERENCE_CONSTANTS.items():
        monkeypatch.setattr(risk, name, value)


def _reference_target(path):
    import re
    text = Path(risk.__file__).read_text()
    for name, value in REFERENCE_CONSTANTS.items():
        text, count = re.subn(r"^" + name + r" = [^\n]+$", f"{name} = {value!r}", text, flags=re.MULTILINE)
        assert count == 1
    path.write_text(text)


LATEST_VECTOR = {
    "_EXPLOIT_EVIDENCE_FLOOR": 96.6306,
    "_EXPLOIT_EVIDENCE_MULTIPLIER": 1.9165,
    "_EPSS_FLOOR_MULTIPLIER": 0.4831,
    "_EPSS_RANGE_MULTIPLIER": 0.4134,
    "_REACH_NOT_REACHABLE_MAX_REDUCTION": 0.3721,
    "_REACH_NOT_EVALUATED_MULTIPLIER": 0.5522,
    "_EXPO_FLOOR_MULTIPLIER": 0.495,
    "_DEPTH_DECAY_BASE": 0.847,
}


@pytest.mark.parametrize("overrides, rule", [
    (LATEST_VECTOR, "unreachable_kev_reduction"),
    ({**LATEST_VECTOR, "_REACH_NOT_REACHABLE_MAX_REDUCTION": 0.6}, "heuristic_kev_haircut"),
])
def test_tuning_vector_must_preserve_actual_score_scenarios(monkeypatch, overrides, rule):
    def no_status_reads():
        raise AssertionError("admission must not read calibration reports")

    monkeypatch.setattr(risk, "_calibration_status", no_status_reads)
    ok, reason = risk.is_admissible({**risk.current_constants(), **overrides})
    assert not ok and rule in reason


def test_composition_rechecks_individually_admissible_changes():
    current = risk.current_constants()
    first = {"_REACH_NOT_REACHABLE_MAX_REDUCTION": 0.395}
    second = {"_EXPO_FLOOR_MULTIPLIER": 0.47}
    assert risk.is_admissible({**current, **first}) == (True, None)
    assert risk.is_admissible({**current, **second}) == (True, None)
    ok, reason = risk.is_admissible({**current, **first, **second})
    assert not ok and "unreachable_kev_reduction" in reason


@pytest.mark.parametrize("search", [refit.grid_search_refit, refit.joint_grid_search_refit])
def test_search_refuses_inadmissible_live_baseline(tmp_path, monkeypatch, search):
    _tiny_corpus(tmp_path)
    monkeypatch.setattr(risk, "_REACH_NOT_REACHABLE_MAX_REDUCTION", 0.0)
    with pytest.raises(ValueError, match="current risk constants are inadmissible"):
        search(tmp_path, min_samples=1)


@pytest.mark.parametrize("joint", [False, True])
def test_search_reports_the_same_admissible_values_that_apply_persists(tmp_path, monkeypatch, joint):
    _tiny_corpus(tmp_path)
    current = risk.current_constants()
    observed = []

    def metric(samples, *, overrides=None):
        values = {**current, **(overrides or {})}
        assert risk.is_admissible(values) == (True, None)
        assert all(value == round(value, 4) for value in values.values())
        observed.append(values)
        # Reward a smaller reduction, including values that admission must
        # exclude before this metric can see them.
        gain = current["_REACH_NOT_REACHABLE_MAX_REDUCTION"] - values["_REACH_NOT_REACHABLE_MAX_REDUCTION"]
        return (0.5 + gain, 0.5, 0.5)

    monkeypatch.setattr(refit, "_search_metric", metric)
    kwargs = {"min_samples": 1, "improvement_threshold": 0.001}
    if joint:
        kwargs.update(restarts=1, seed=7)
    report = (refit.joint_grid_search_refit if joint else refit.grid_search_refit)(tmp_path, **kwargs)
    assert observed and report.status == "proposed"
    proposed = {row.name: row.proposed for row in report.per_constant if row.changed}
    assert proposed and risk.is_admissible({**current, **proposed}) == (True, None)
    target = tmp_path / "risk.py"
    _reference_target(target)
    assert apply_refit_to_risk_py(proposed, target) == len(proposed)
    import ast
    literals = {node.targets[0].id: node.value.value for node in ast.parse(target.read_text()).body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)
                and node.targets[0].id in proposed}
    assert literals == proposed


def test_apply_refuses_constraints_created_by_rounding(tmp_path):
    proposed = {"_EXPLOIT_EVIDENCE_MULTIPLIER": 1.93259}
    assert risk.is_admissible({**risk.current_constants(), **proposed}) == (True, None)
    target = tmp_path / "risk.py"
    _reference_target(target)
    before = target.read_bytes()
    with pytest.raises(RefitApplyError, match="exploit_evidence_strictly_below_kev"):
        apply_refit_to_risk_py(proposed, target)
    assert target.read_bytes() == before


def test_apply_checks_target_values_instead_of_imported_defaults(tmp_path):
    target = tmp_path / "risk.py"
    _reference_target(target)
    text = target.read_text().replace("_KEV_MULTIPLIER = 1.9326", "_KEV_MULTIPLIER = 1.9")
    target.write_text(text)
    before = target.read_bytes()
    proposed = {"_EXPLOIT_EVIDENCE_MULTIPLIER": 1.91}
    assert risk.is_admissible({**risk.current_constants(), **proposed}) == (True, None)
    with pytest.raises(RefitApplyError, match="exploit_evidence_strictly_below_kev"):
        apply_refit_to_risk_py(proposed, target)
    assert target.read_bytes() == before


def test_joint_never_scores_rejected_single_search_composition(tmp_path, monkeypatch):
    _tiny_corpus(tmp_path)
    current = risk.current_constants()

    def metric(samples, *, overrides=None):
        values = {**current, **(overrides or {})}
        assert risk.is_admissible(values) == (True, None)
        gain = (current["_REACH_NOT_REACHABLE_MAX_REDUCTION"] - values["_REACH_NOT_REACHABLE_MAX_REDUCTION"]
                + values["_EXPO_FLOOR_MULTIPLIER"] - current["_EXPO_FLOOR_MULTIPLIER"])
        return (0.5 + gain, 0.5, 0.5)

    monkeypatch.setattr(refit, "_search_metric", metric)
    single = refit.grid_search_refit(tmp_path, min_samples=1, max_delta=0.05, improvement_threshold=0.001)
    assert single.status == "rejected" and single.proposed_values == {}
    assert sum(row.changed for row in single.per_constant) == 2
    assert any("joint composition rejected" in note for note in single.notes)
    joint = refit.joint_grid_search_refit(tmp_path, min_samples=1, max_delta=0.05,
                                         improvement_threshold=0.001, restarts=1, seed=7)
    assert joint.single_pass_metric == (0.5, 0.5, 0.5)
    assert joint.status == "proposed"
    assert risk.is_admissible({**current, **joint.proposed_values}) == (True, None)


@pytest.mark.parametrize("assignment", [
    '_KEV_MULTIPLIER = float("3")',
    '_KEV_MULTIPLIER: float = 3.0',
    '_KEV_MULTIPLIER = 1.9\n_KEV_MULTIPLIER = float("3")',
])
def test_apply_refuses_unsupported_unproposed_target_constants(tmp_path, assignment):
    target = tmp_path / "risk.py"
    target.write_text(assignment + "\n_DEPTH_DECAY_BASE = 0.77\n")
    before = target.read_bytes()
    with pytest.raises(RefitApplyError):
        apply_refit_to_risk_py({"_DEPTH_DECAY_BASE": 0.7}, target)
    assert target.read_bytes() == before


@pytest.mark.parametrize("search", [refit.grid_search_refit, refit.joint_grid_search_refit])
def test_baseline_precision_cannot_differ_from_persisted_vector(tmp_path, monkeypatch, search):
    _tiny_corpus(tmp_path)
    monkeypatch.setattr(risk, "_KEV_MULTIPLIER", 1.93261)
    with pytest.raises(ValueError, match="four decimal places"):
        search(tmp_path, min_samples=1)
